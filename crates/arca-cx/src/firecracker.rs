use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arca_fc_agent::{CxNetwork, Request};
use arca_mvm_engine::class::{self, ClassKey};
use arca_mvm_engine::helper::{
    API_SOCKET, Command, Helper, POOL_USERS, Subnet, VSOCK_SOCKET, key_ok, tap_name,
};
use arca_mvm_engine::{BOOT_WAIT, LaunchError, api, cold_boot_with, new_identity, root_of};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::{SpawnRequest, lock};

const CX_BOOT: &str = "8250.nr_uarts=0 reboot=k panic=1 pci=off nomodule i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda ro ip=off quiet arca.role=cx";
const READY_WAIT: Duration = Duration::from_secs(10);
const DAEMON_PORT: u16 = 7700;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogClass {
    pub rootfs_ref: String,
    pub gen_id: String,
    pub gen_sha256: String,
    pub rootfs: String,
    pub vcpus: u32,
    pub ram_mib: u32,
    pub max_scratch_mib: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PoolConfig {
    pub tenant: String,
    pub subnet: String,
    pub uid_range: u32,
    pub dns: Vec<Ipv4Addr>,
    pub kernel: String,
    pub helper: Vec<String>,
    #[serde(default)]
    pub egress: Vec<Ipv4Addr>,
    pub classes: Vec<CatalogClass>,
}

pub(crate) struct Class {
    pub key: ClassKey,
    restore_key: String,
}

#[derive(Deserialize)]
struct KeyReply {
    key: String,
    digest: String,
    present: bool,
}

pub type HealthProbe = dyn Fn(SocketAddr) -> bool + Send + Sync;

pub struct Firecracker {
    pub(crate) pool: String,
    pub(crate) config: PoolConfig,
    pub(crate) subnet: Subnet,
    pub(crate) live_slots: u32,
    pub(crate) helper: Arc<dyn Helper>,
    pub(crate) building: Mutex<()>,
    classes: Mutex<Vec<Option<Arc<Class>>>>,
    probe: Arc<HealthProbe>,
}

impl Firecracker {
    pub fn new(
        pool: String,
        config: PoolConfig,
        helper: Arc<dyn Helper>,
    ) -> Result<Self, LaunchError> {
        let subnet = Subnet::parse(&config.subnet).map_err(LaunchError)?;
        let slot_count = subnet.slots().min(POOL_USERS);
        let class_count = u32::try_from(config.classes.len()).unwrap_or(u32::MAX);
        if pool.len() > 26
            || class_count == 0
            || class_count >= slot_count
            || config.dns.is_empty()
            || !crate::label(&config.tenant)
        {
            return Err(LaunchError(
                "invalid CX pool capacity, tenant or DNS settings".into(),
            ));
        }
        let net = Command::CxNetUp {
            pool: pool.clone(),
            subnet,
            users: config.uid_range,
            dns_only: false,
            egress: config.egress.clone(),
            host_destinations: vec![],
        };
        Command::parse(&net.args()).map_err(LaunchError)?;
        let mut classes = BTreeSet::new();
        for class in &config.classes {
            if !crate::pinned_ref(&class.rootfs_ref)
                || !crate::generation(&class.gen_id)
                || !crate::sha256_ref(&class.gen_sha256)
                || class.max_scratch_mib == 0
                || class.max_scratch_mib > class.ram_mib
                || !classes.insert((
                    &class.rootfs_ref,
                    &class.gen_id,
                    &class.gen_sha256,
                    class.vcpus,
                    class.ram_mib,
                ))
            {
                return Err(LaunchError("invalid or duplicate CX catalog class".into()));
            }
            let key = Command::Key {
                pool: pool.clone(),
                kernel: config.kernel.clone(),
                rootfs: class.rootfs.clone(),
                cpus: class.vcpus,
                mib: u64::from(class.ram_mib),
                boot: "0000000000000000".into(),
            };
            Command::parse(&key.args()).map_err(LaunchError)?;
        }
        let classes = Mutex::new(vec![None; config.classes.len()]);
        Ok(Self {
            pool,
            config,
            subnet,
            live_slots: slot_count - class_count,
            helper,
            building: Mutex::new(()),
            classes,
            probe: Arc::new(alex_healthy),
        })
    }

    pub fn with_health_probe(mut self, probe: Arc<HealthProbe>) -> Self {
        self.probe = probe;
        self
    }

    pub(crate) fn net_up(&self) -> Result<(), LaunchError> {
        self.helper.run(&Command::CxNetUp {
            pool: self.pool.clone(),
            subnet: self.subnet,
            users: self.config.uid_range,
            dns_only: false,
            egress: self.config.egress.clone(),
            host_destinations: vec![],
        })?;
        Ok(())
    }

    pub(crate) fn fleet_classes(&self) -> Vec<crate::FleetClass> {
        let Ok(cache) = self.classes.try_lock() else {
            return Vec::new();
        };
        self.config
            .classes
            .iter()
            .zip(cache.iter())
            .filter_map(|(row, class)| {
                let class = class.as_ref()?;
                let (_, digest) = row.rootfs_ref.rsplit_once("@sha256:")?;
                Some(crate::FleetClass {
                    key: class.key,
                    image: digest.get(..12)?.to_owned(),
                    cpus: row.vcpus,
                    ram_mib: row.ram_mib,
                    running: 0,
                })
            })
            .collect()
    }

    pub(crate) fn catalog_index(&self, request: &SpawnRequest) -> Option<usize> {
        let network = if self.config.egress.is_empty() {
            CxNetwork::Airgapped
        } else {
            CxNetwork::EgressAllowlist
        };
        if request.network_policy != network {
            return None;
        }
        self.config.classes.iter().position(|class| {
            class.rootfs_ref == request.rootfs_ref
                && class.gen_id == request.gen_id
                && class.gen_sha256 == request.gen_sha256
                && class.vcpus == request.resources.vcpus
                && class.ram_mib == request.resources.mem_mib
                && request.resources.scratch_mib <= class.max_scratch_mib
        })
    }

    pub(crate) fn class(
        &self,
        index: usize,
        cancelled: impl Fn() -> bool,
    ) -> Result<Arc<Class>, LaunchError> {
        if let Some(class) = lock(&self.classes)[index].clone() {
            return Ok(class);
        }
        let _building = lock(&self.building);
        if let Some(class) = lock(&self.classes)[index].clone() {
            return Ok(class);
        }
        let class = Arc::new(self.prepare_class(index, cancelled)?);
        lock(&self.classes)[index] = Some(class.clone());
        Ok(class)
    }

    fn prepare_class(
        &self,
        index: usize,
        cancelled: impl Fn() -> bool,
    ) -> Result<Class, LaunchError> {
        if cancelled() {
            return Err(LaunchError("CX spawn cancelled".into()));
        }
        let class = &self.config.classes[index];
        // The helper hashes the rootfs, kernel, host and boot fingerprint.
        let boot = format!("{CX_BOOT}\0{}\0cx-readonly-v1", arca_fc_agent::VERSION);
        let digest = Sha256::digest(boot);
        let boot = digest[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let reply = self.helper.run(&Command::Key {
            pool: self.pool.clone(),
            kernel: self.config.kernel.clone(),
            rootfs: class.rootfs.clone(),
            cpus: class.vcpus,
            mib: u64::from(class.ram_mib),
            boot,
        })?;
        let reply: KeyReply = serde_json::from_str(&reply)
            .map_err(|_| LaunchError("invalid class key reply".into()))?;
        let restore_key = key_ok(&reply.key).map_err(LaunchError)?;
        let digest = arca_fc_agent::unhex(&reply.digest)
            .and_then(|bytes| bytes.try_into().ok())
            .filter(|_: &[u8; 32]| reply.digest.starts_with(&restore_key))
            .ok_or_else(|| LaunchError("invalid class digest reply".into()))?;
        let slot = self.live_slots + index as u32;
        let name = format!("{}-cxb-{slot:04x}", self.pool);
        // A failed End can leave the dedicated build slot occupied. Confirm its
        // cleanup before reusing the slot or letting a live restore start.
        self.end(&name)?;
        if !reply.present {
            let result = (|| {
                let root = root_of(&self.helper.run(&Command::JailBoot {
                    pool: self.pool.clone(),
                    name: name.clone(),
                    key: restore_key.clone(),
                    kernel: self.config.kernel.clone(),
                    rootfs: class.rootfs.clone(),
                    subnet: self.subnet,
                    slot,
                    users: self.config.uid_range,
                    // The root file is only read.
                    require_reflinks: false,
                })?)?;
                let socket = root.join(API_SOCKET);
                api::wait_socket(&socket, READY_WAIT)?;
                cold_boot_with(
                    class.vcpus,
                    u64::from(class.ram_mib),
                    CX_BOOT,
                    &tap_name(&self.pool, slot),
                    None,
                    |path, mut body| {
                        if path == "/drives/rootfs" {
                            body["is_read_only"] = true.into();
                        }
                        api::call(&socket, "PUT", path, Some(&body)).map(|_| ())
                    },
                )?;
                class::snapshot_when_ready(&root, BOOT_WAIT, cancelled)?;
                self.helper.run(&Command::Keep {
                    pool: self.pool.clone(),
                    name: name.clone(),
                    key: restore_key.clone(),
                })?;
                Ok(())
            })();
            let ended = self.end(&name);
            result.and(ended)?;
        }
        Ok(Class {
            key: ClassKey::from_digest(digest),
            restore_key,
        })
    }

    pub(crate) fn create(
        &self,
        name: &str,
        index: usize,
        class: &Arc<Class>,
        slot: u32,
    ) -> Result<PathBuf, LaunchError> {
        let reply = self.helper.run(&Command::JailRestore {
            pool: self.pool.clone(),
            name: name.into(),
            key: class.restore_key.clone(),
            subnet: self.subnet,
            slot,
            users: self.config.uid_range,
            require_reflinks: false,
        });
        if let Err(error) = &reply {
            // Both the root helper and fake end their diagnostic with this text.
            let missing = format!("pool {} has no snapshot {}", self.pool, class.restore_key);
            if error.0.ends_with(&missing) {
                let mut classes = lock(&self.classes);
                // An older restore can finish after a replacement with the same key.
                if classes[index]
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, class))
                {
                    classes[index] = None;
                }
                return Err(LaunchError("CX class snapshot missing".into()));
            }
        }
        root_of(&reply?)
    }

    pub(crate) fn restore(&self, root: &Path, slot: u32) -> Result<(), LaunchError> {
        class::restore(root, &tap_name(&self.pool, slot))
    }

    pub(crate) fn identify(&self, root: &Path, name: &str, slot: u32) -> Result<(), LaunchError> {
        let dns = self
            .config
            .dns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let identity = new_identity(name, self.subnet, slot, &dns)?;
        let deadline = Instant::now() + READY_WAIT;
        while Instant::now() < deadline {
            if let Ok((answer, _)) = api::agent_with_deadline(
                &root.join(VSOCK_SOCKET),
                &Request::Hello,
                Duration::from_millis(250),
            ) && answer.ready == Some(true)
            {
                return self.agent(root, &Request::Identity(identity));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(LaunchError(
            "restored CX supervisor did not become ready".into(),
        ))
    }

    pub(crate) fn agent(&self, root: &Path, request: &Request) -> Result<(), LaunchError> {
        api::agent_with_deadline(&root.join(VSOCK_SOCKET), request, READY_WAIT)
            .map(|_| ())
            .map_err(|_| LaunchError("CX guest exchange failed".into()))
    }

    pub(crate) fn ready(&self, root: &Path, slot: u32, cancelled: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + READY_WAIT;
        while !cancelled() && Instant::now() < deadline {
            if self.healthy(root) && (self.probe)(self.endpoint(slot)) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        false
    }

    pub(crate) fn healthy(&self, root: &Path) -> bool {
        api::agent_with_deadline(
            &root.join(VSOCK_SOCKET),
            &Request::CxHealth {},
            Duration::from_millis(250),
        )
        .is_ok_and(|(answer, _)| answer.ready == Some(true))
    }

    pub(crate) fn endpoint(&self, slot: u32) -> SocketAddr {
        SocketAddr::from((self.subnet.guest(slot), DAEMON_PORT))
    }

    pub(crate) fn end(&self, name: &str) -> Result<(), LaunchError> {
        self.helper
            .run(&Command::End {
                pool: self.pool.clone(),
                name: name.into(),
            })
            .map(|_| ())
    }
}

fn alex_healthy(addr: SocketAddr) -> bool {
    fn check(addr: SocketAddr) -> std::io::Result<bool> {
        let timeout = Duration::from_millis(250);
        let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        stream.write_all(
            b"GET /_alex/healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        let mut status = [0; 13];
        stream.read_exact(&mut status)?;
        Ok(matches!(&status, b"HTTP/1.1 200 " | b"HTTP/1.0 200 "))
    }
    check(addr).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without them the guest kernel looks 0.4 seconds long for a mouse that Firecracker does not have.
    #[test]
    fn a_cx_guest_boots_with_the_keyboard_options_of_the_other_guests() {
        let mut options = arca_mvm_engine::BOOT_ARGS
            .split_whitespace()
            .filter(|option| option.starts_with("i8042."))
            .peekable();
        assert!(options.peek().is_some());
        for option in options {
            assert!(CX_BOOT.split(' ').any(|word| word == option), "{option}");
        }
    }
}
