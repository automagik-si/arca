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
    #[serde(default)]
    pub public_egress: bool,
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

fn public_dns(address: &Ipv4Addr) -> bool {
    // NetUp's destination drops plus IPv4 space reserved for special use.
    !matches!(
        address.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 0, 0..=8 | 11..=255]
            | [192, 0, 2, _]
            | [192, 88, 99, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

impl Pool {
    pub fn new(
        name: String,
        settings: Settings,
        role: WorkloadRole,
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
            || (!pool.settings.public_egress
                && pool
                    .settings
                    .dns
                    .iter()
                    .any(|ip| !pool.settings.egress.contains(ip)))
        {
            return Err(LaunchError(
                "invalid workload pool budget or DNS allowlist".into(),
            ));
        }
        if pool.settings.public_egress {
            if matches!(role, WorkloadRole::Function) {
                return Err(LaunchError(
                    "publicEgress is only available for workload apps".into(),
                ));
            }
            if !pool.settings.egress.is_empty() || !pool.settings.dns.iter().all(public_dns) {
                return Err(LaunchError(
                    "publicEgress requires an empty egress allowlist and public IPv4 DNS servers"
                        .into(),
                ));
            }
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
        if self.settings.public_egress && !dns_only {
            return Command::AppNetUp {
                pool: self.name.clone(),
                subnet: self.subnet,
                users: self.settings.uid_range,
            };
        }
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

    /// Ends `slot` if a failed run left it orphaned when its [`Pool::discard`] failed. A slot that is no longer
    /// orphaned was already ended, by a later activation's cleanup, and may serve another run now: it is left alone.
    pub fn end_orphan(&self, slot: u32) -> Result<(), LaunchError> {
        let mut slots = lock(&self.slots);
        if !slots.orphaned.contains(&slot) {
            return Ok(());
        }
        self.end(&self.slot_name(slot))?;
        slots.orphaned.remove(&slot);
        slots.used.remove(&slot);
        Ok(())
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

    /// The pool slot this instance runs in, which [`Pool::end_orphan`] takes once a [`Pool::discard`] of it failed.
    pub fn slot(&self) -> u32 {
        self.slot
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::ExecHelper;
    use serde_json::{Value, json};

    fn settings() -> Value {
        json!({
            "subnet": "10.218.0.0/28", "uidRange": 21, "dns": ["1.1.1.1"], "egress": [],
            "kernel": "vmlinux", "supervisor": "workload.ext4", "scratch": "empty.ext4",
            "helper": ["true"], "maxInstances": 2, "publicEgress": true
        })
    }

    fn open(settings: Value, role: WorkloadRole) -> Result<Pool, LaunchError> {
        let settings: Settings = serde_json::from_value(settings).unwrap();
        let helper = Arc::new(ExecHelper::new(settings.helper.clone()).unwrap());
        Pool::new("apps".into(), settings, role, helper)
    }

    #[test]
    fn public_egress_uses_app_net_up_for_apps() {
        let pool = open(settings(), WorkloadRole::App).unwrap();
        let network = pool.network(false);
        assert_eq!(
            network,
            Command::AppNetUp {
                pool: "apps".into(),
                subnet: Subnet::parse("10.218.0.0/28").unwrap(),
                users: 21,
            }
        );
        assert_eq!(Command::parse(&network.args()).unwrap(), network);
        assert!(matches!(
            pool.network(true),
            Command::CxNetUp { dns_only: true, .. }
        ));
    }

    #[test]
    fn public_egress_requires_an_app_with_only_public_dns() {
        assert!(open(settings(), WorkloadRole::Function).is_err());

        let mut mixed = settings();
        mixed["egress"] = json!(["1.1.1.1"]);
        assert!(open(mixed, WorkloadRole::App).is_err());

        let mut missing_dns = settings();
        missing_dns["dns"] = json!([]);
        assert!(open(missing_dns, WorkloadRole::App).is_err());

        for dns in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.2.53",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            let mut config = settings();
            config["dns"] = json!(["1.1.1.1", dns]);
            assert!(open(config, WorkloadRole::App).is_err(), "accepted {dns}");
        }
    }

    #[test]
    fn omitted_and_disabled_public_egress_keep_the_static_commands() {
        let mut config = settings();
        config["dns"] = json!(["192.0.2.53"]);
        config["egress"] = config["dns"].clone();
        config.as_object_mut().unwrap().remove("publicEgress");
        let omitted = open(config.clone(), WorkloadRole::App).unwrap();
        config["publicEgress"] = json!(false);
        let disabled = open(config.clone(), WorkloadRole::Function).unwrap();
        for dns_only in [false, true] {
            let expected = Command::CxNetUp {
                pool: "apps".into(),
                subnet: Subnet::parse("10.218.0.0/28").unwrap(),
                users: 21,
                egress: vec!["192.0.2.53".parse().unwrap()],
                dns_only,
            };
            assert_eq!(omitted.network(dns_only), expected);
            assert_eq!(disabled.network(dns_only), expected);
            assert_eq!(Command::parse(&expected.args()).unwrap(), expected);
        }
        config["egress"] = json!([]);
        assert!(open(config, WorkloadRole::App).is_err());
    }
}
