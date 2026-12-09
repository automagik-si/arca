//! Admission, secret-free class snapshots and identity for OCI workloads.

use std::collections::BTreeSet;
use std::fs::File;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use arca_fc_agent::{Request, Response};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::api::{self, WorkloadRole};
use crate::class;
use crate::helper::{
    Command, Helper, POOL_USERS, Subnet, VSOCK_SOCKET, WorkloadData, WorkloadImage, key_ok,
    tap_name,
};
use crate::image::BuiltImage;
use crate::{LaunchError, new_identity, root_of};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub subnet: String,
    pub uid_range: u32,
    pub dns: Vec<Ipv4Addr>,
    pub egress: Vec<Ipv4Addr>,
    pub kernel: String,
    pub supervisor: String,
    pub scratch: String,
    pub helper: Vec<String>,
    pub max_instances: u32,
}

#[derive(Clone, Copy)]
pub struct Resources {
    pub cpu: u32,
    pub memory_mib: u64,
}

impl Resources {
    pub const fn new(cpu: u32, memory_mib: u64) -> Self {
        Self { cpu, memory_mib }
    }
}

pub struct Pool {
    name: String,
    settings: Settings,
    subnet: Subnet,
    helper: Arc<dyn Helper>,
    slots: Mutex<Slots>,
    build: Mutex<()>,
}

#[derive(Default)]
struct Slots {
    used: BTreeSet<u32>,
    orphaned: BTreeSet<u32>,
}

pub struct Instance {
    slot: u32,
    name: String,
    address: Ipv4Addr,
    vsock: std::path::PathBuf,
}

#[derive(Deserialize)]
struct KeyReply {
    key: String,
    present: bool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Pool {
    pub fn new(
        name: String,
        settings: Settings,
        helper: Arc<dyn Helper>,
    ) -> Result<Self, LaunchError> {
        let subnet = Subnet::parse(&settings.subnet).map_err(LaunchError)?;
        let pool = Self {
            name,
            settings,
            subnet,
            helper,
            slots: Mutex::default(),
            build: Mutex::new(()),
        };
        if pool.settings.max_instances == 0
            || pool.settings.max_instances >= subnet.slots().min(POOL_USERS)
            || pool.settings.dns.is_empty()
            || pool
                .settings
                .dns
                .iter()
                .any(|ip| !pool.settings.egress.contains(ip))
        {
            return Err(LaunchError(
                "invalid workload pool budget or DNS allowlist".into(),
            ));
        }
        Command::parse(&pool.network(false).args()).map_err(LaunchError)?;
        Command::parse(
            &pool
                .key(Resources::new(1, 128), "0000000000000000".into())
                .args(),
        )
        .map_err(LaunchError)?;
        Ok(pool)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn network(&self, dns_only: bool) -> Command {
        Command::CxNetUp {
            pool: self.name.clone(),
            subnet: self.subnet,
            users: self.settings.uid_range,
            egress: self.settings.egress.clone(),
            dns_only,
        }
    }

    /// The node exclusively owns the configured pool. Reap leftovers before admitting work.
    pub fn start(&self, dns_only: bool) -> Result<(), LaunchError> {
        self.helper.run(&self.network(dns_only))?;
        self.sweep()
    }

    pub fn sweep(&self) -> Result<(), LaunchError> {
        let existing = self.helper.run(&Command::List {
            pool: self.name.clone(),
        })?;
        for name in serde_json::from_str::<Vec<String>>(&existing)
            .map_err(|_| LaunchError("invalid workload jail listing".into()))?
        {
            self.end(&name)?;
        }
        Ok(())
    }

    fn key(&self, resources: Resources, boot: String) -> Command {
        Command::Key {
            pool: self.name.clone(),
            kernel: self.settings.kernel.clone(),
            rootfs: self.settings.supervisor.clone(),
            cpus: resources.cpu,
            mib: resources.memory_mib,
            boot,
        }
    }

    pub fn activate(
        &self,
        image: &BuiltImage,
        role: WorkloadRole,
        resources: Resources,
        volume: Option<(&str, u64)>,
        deadline: Instant,
    ) -> Result<Instance, LaunchError> {
        remaining(deadline)?;
        let slot = {
            let mut allocated = lock(&self.slots);
            let orphaned: Vec<_> = allocated.orphaned.iter().copied().collect();
            for slot in orphaned {
                if self.end(&self.slot_name(slot)).is_ok() {
                    allocated.orphaned.remove(&slot);
                    allocated.used.remove(&slot);
                }
            }
            remaining(deadline)?;
            let slot = (0..self.settings.max_instances)
                .find(|slot| !allocated.used.contains(slot))
                .ok_or_else(|| LaunchError("the workload pool is full".into()))?;
            allocated.used.insert(slot);
            slot
        };
        let name = self.slot_name(slot);
        let result = self.restore(image, role, resources, volume, slot, &name, deadline);
        if result.is_err() {
            let _ = self.release_slot(slot, &name, true);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn restore(
        &self,
        built: &BuiltImage,
        role: WorkloadRole,
        resources: Resources,
        volume: Option<(&str, u64)>,
        slot: u32,
        name: &str,
        deadline: Instant,
    ) -> Result<Instance, LaunchError> {
        let image = WorkloadImage::parse(
            built
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default(),
        )
        .map_err(LaunchError)?;
        self.helper.publish_workload(
            &image,
            File::open(&built.path).map_err(|err| LaunchError(err.to_string()))?,
        )?;
        let key = self.prepare(&image, role, resources, deadline)?;
        remaining(deadline)?;
        let data = match volume {
            Some((volume, bytes)) => {
                let provision = Command::WorkloadVolume {
                    pool: self.name.clone(),
                    name: volume.into(),
                    bytes,
                };
                self.helper.run(&provision)?;
                WorkloadData::Persistent(volume.into())
            }
            None => self.scratch(),
        };
        let root = root_of(&self.helper.run(&Command::JailRestore {
            pool: self.name.clone(),
            name: name.into(),
            key,
            subnet: self.subnet,
            slot,
            users: self.settings.uid_range,
        })?)?;
        self.attach(name, image.clone(), data)?;
        class::restore_workload(&root, &tap_name(&self.name, slot), &image)?;
        let instance = Instance {
            slot,
            name: name.into(),
            address: self.subnet.guest(slot),
            vsock: root.join(VSOCK_SOCKET),
        };
        let dns: Vec<_> = self.settings.dns.iter().map(ToString::to_string).collect();
        let identity = new_identity(name, self.subnet, slot, &dns)?;
        instance.call(&Request::Identity(identity), deadline)?;
        Ok(instance)
    }

    fn prepare(
        &self,
        image: &WorkloadImage,
        role: WorkloadRole,
        resources: Resources,
        deadline: Instant,
    ) -> Result<String, LaunchError> {
        let _building = lock(&self.build);
        remaining(deadline)?;
        let input = format!(
            "arca-workload-v1/{role:?}/{}/{}",
            arca_fc_agent::VERSION,
            image.name()
        );
        let digest = Sha256::digest(input.as_bytes());
        let boot = digest[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let reply = self.helper.run(&self.key(resources, boot))?;
        let reply: KeyReply = serde_json::from_str(&reply)
            .map_err(|_| LaunchError("invalid workload snapshot key".into()))?;
        let key = key_ok(&reply.key).map_err(LaunchError)?;
        let slot = self.settings.max_instances;
        let name = format!("{}-build", self.name);
        if !reply.present {
            self.end(&name)?;
            let result = (|| {
                let root = root_of(&self.helper.run(&Command::JailBoot {
                    pool: self.name.clone(),
                    name: name.clone(),
                    key: key.clone(),
                    kernel: self.settings.kernel.clone(),
                    rootfs: self.settings.supervisor.clone(),
                    subnet: self.subnet,
                    slot,
                    users: self.settings.uid_range,
                })?)?;
                self.attach(&name, image.clone(), self.scratch())?;
                api::boot_workload(
                    &root,
                    resources.cpu,
                    resources.memory_mib,
                    &tap_name(&self.name, slot),
                    role,
                    image,
                )?;
                class::snapshot_when_ready(&root, remaining(deadline)?, || {
                    Instant::now() >= deadline
                })?;
                self.helper.run(&Command::Keep {
                    pool: self.name.clone(),
                    name: name.clone(),
                    key: key.clone(),
                })?;
                Ok(())
            })();
            let ended = self.end(&name);
            result.and(ended)?;
        }
        Ok(key)
    }

    fn attach(
        &self,
        name: &str,
        image: WorkloadImage,
        data: WorkloadData,
    ) -> Result<(), LaunchError> {
        self.helper
            .run(&Command::JailImage {
                pool: self.name.clone(),
                name: name.into(),
                image,
                data,
            })
            .map(|_| ())
    }

    fn scratch(&self) -> WorkloadData {
        WorkloadData::Scratch(self.settings.scratch.clone())
    }

    pub fn release(&self, instance: &Instance) -> Result<(), LaunchError> {
        self.release_slot(instance.slot, &instance.name, false)
    }

    /// A failed one-shot run leaves its slot reserved until cleanup succeeds.
    pub fn discard(&self, instance: Instance) -> Result<(), LaunchError> {
        self.release_slot(instance.slot, &instance.name, true)
    }

    fn release_slot(
        &self,
        slot: u32,
        name: &str,
        orphan_if_failed: bool,
    ) -> Result<(), LaunchError> {
        let ending = self.end(name);
        let mut slots = lock(&self.slots);
        if ending.is_ok() {
            slots.used.remove(&slot);
        } else if orphan_if_failed {
            slots.orphaned.insert(slot);
        }
        ending
    }

    fn slot_name(&self, slot: u32) -> String {
        format!("{}-run-{slot:04x}", self.name)
    }

    fn end(&self, name: &str) -> Result<(), LaunchError> {
        let command = Command::End {
            pool: self.name.clone(),
            name: name.into(),
        };
        Command::parse(&command.args()).map_err(LaunchError)?;
        self.helper.run(&command).map(|_| ())
    }
}

impl Instance {
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    pub fn call(
        &self,
        request: &Request,
        deadline: Instant,
    ) -> Result<(Response, Option<Vec<u8>>), LaunchError> {
        api::agent_with_deadline(
            &self.vsock,
            request,
            remaining(deadline)?.min(api::CALL_TIMEOUT),
        )
    }
}

pub fn remaining(deadline: Instant) -> Result<Duration, LaunchError> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        return Err(LaunchError(
            "workload activation or execution deadline expired".into(),
        ));
    }
    Ok(duration)
}
