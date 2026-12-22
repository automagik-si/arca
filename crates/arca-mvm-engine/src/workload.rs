//! Admission, secret-free class snapshots and identity for OCI workloads.

use std::collections::BTreeMap;
use std::fs::File;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use arca_fc_agent::{Request, Response};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::api::{self, WorkloadRole};
use crate::class;
use crate::helper::{
    Command, Helper, HostDestination, POOL_USERS, Subnet, VSOCK_SOCKET, WorkloadData,
    WorkloadImage, key_ok, tap_name,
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
    #[serde(default)]
    pub host_destinations: Vec<HostDestination>,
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

/// The pool's slots. Each allocation of a slot gets a generation of its own, so a run's [`OrphanToken`] names that run
/// and never a later one that reuses the slot.
#[derive(Default)]
struct Slots {
    /// Allocated slots and the generation of the run holding each.
    used: BTreeMap<u32, u64>,
    /// Slots whose failed run could not be torn down, with that run's generation.
    orphaned: BTreeMap<u32, u64>,
    /// The last generation handed out.
    generation: u64,
}

/// One run of a pool slot whose teardown failed: [`Pool::end_orphan`] takes it to end that run, and only that run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrphanToken {
    slot: u32,
    generation: u64,
}

/// An activation that failed. If the run it began could not be torn down either, `orphan` names it: the slot stays
/// reserved until [`Pool::end_orphan`] ends it.
#[derive(Debug)]
pub struct ActivationError {
    pub error: LaunchError,
    pub orphan: Option<OrphanToken>,
}

impl From<LaunchError> for ActivationError {
    fn from(error: LaunchError) -> Self {
        Self {
            error,
            orphan: None,
        }
    }
}

pub struct Instance {
    slot: u32,
    generation: u64,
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

/// Whether an app's network lets it ask this DNS server.
pub fn public_dns(address: &Ipv4Addr) -> bool {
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
        if !pool.settings.host_destinations.is_empty() && matches!(role, WorkloadRole::Function) {
            return Err(LaunchError(
                "hostDestinations is only available for workload apps".into(),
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

    pub fn remove_volume(&self, name: String) -> Result<(), LaunchError> {
        self.helper
            .run(&Command::WorkloadVolumeRemove {
                pool: self.name.clone(),
                name,
            })
            .map(|_| ())
    }

    fn network(&self, dns_only: bool) -> Command {
        let host_destinations = if dns_only {
            Vec::new()
        } else {
            self.settings.host_destinations.clone()
        };
        if self.settings.public_egress && !dns_only {
            return Command::AppNetUp {
                pool: self.name.clone(),
                subnet: self.subnet,
                users: self.settings.uid_range,
                host_destinations,
            };
        }
        Command::CxNetUp {
            pool: self.name.clone(),
            subnet: self.subnet,
            users: self.settings.uid_range,
            egress: self.settings.egress.clone(),
            dns_only,
            host_destinations,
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
        until: Until<'_>,
    ) -> Result<Instance, ActivationError> {
        until.left()?;
        let run = {
            let mut allocated = lock(&self.slots);
            let orphaned: Vec<_> = allocated.orphaned.keys().copied().collect();
            for slot in orphaned {
                if self.end(&self.slot_name(slot)).is_ok() {
                    allocated.orphaned.remove(&slot);
                    allocated.used.remove(&slot);
                }
            }
            until.left()?;
            let slot = (0..self.settings.max_instances)
                .find(|slot| !allocated.used.contains_key(slot))
                .ok_or_else(|| LaunchError("the workload pool is full".into()))?;
            allocated.generation += 1;
            let generation = allocated.generation;
            allocated.used.insert(slot, generation);
            OrphanToken { slot, generation }
        };
        let name = self.slot_name(run.slot);
        self.restore(image, role, resources, volume, run, &name, until)
            .map_err(|error| ActivationError {
                error,
                // A restore that failed after its jail was made leaves that jail if its end fails too: the caller
                // gets the run, so it can end it later rather than lose it.
                orphan: self.release_slot(run, &name, true).is_err().then_some(run),
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn restore(
        &self,
        built: &BuiltImage,
        role: WorkloadRole,
        resources: Resources,
        volume: Option<(&str, u64)>,
        OrphanToken { slot, generation }: OrphanToken,
        name: &str,
        until: Until<'_>,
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
        let key = self.prepare(&image, role, resources, until)?;
        until.left()?;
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
        until.left()?;
        let root = root_of(&self.helper.run(&Command::JailRestore {
            pool: self.name.clone(),
            name: name.into(),
            key,
            subnet: self.subnet,
            slot,
            users: self.settings.uid_range,
            // The supervisor's root file is small and only read.
            require_reflinks: false,
        })?)?;
        self.attach(name, image.clone(), data)?;
        class::restore_workload(&root, &tap_name(&self.name, slot), &image)?;
        let instance = Instance {
            slot,
            generation,
            name: name.into(),
            address: self.subnet.guest(slot),
            vsock: root.join(VSOCK_SOCKET),
        };
        let dns: Vec<_> = self.settings.dns.iter().map(ToString::to_string).collect();
        let identity = new_identity(name, self.subnet, slot, &dns)?;
        instance.call(&Request::Identity(identity), until.deadline)?;
        Ok(instance)
    }

    fn prepare(
        &self,
        image: &WorkloadImage,
        role: WorkloadRole,
        resources: Resources,
        until: Until<'_>,
    ) -> Result<String, LaunchError> {
        // Another app's first start may hold this for minutes.
        let _building = loop {
            until.left()?;
            match self.build.try_lock() {
                Ok(building) => break building,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
            }
        };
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
                    require_reflinks: false,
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
                class::snapshot_when_ready(&root, until.left()?, || until.left().is_err())?;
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
        self.release_slot(instance.token(), &instance.name, false)
    }

    /// A failed one-shot run leaves its slot reserved until cleanup succeeds.
    pub fn discard(&self, instance: Instance) -> Result<(), LaunchError> {
        self.release_slot(instance.token(), &instance.name, true)
    }

    /// Ends the run `orphan` names if its slot is still orphaned by that run, after its [`Pool::discard`] or its
    /// activation's cleanup failed. A run already ended, by a later activation's cleanup, is done: its slot may serve
    /// another run now, even one orphaned in turn, and that run is left alone.
    pub fn end_orphan(&self, orphan: OrphanToken) -> Result<(), LaunchError> {
        let mut slots = lock(&self.slots);
        if slots.orphaned.get(&orphan.slot) != Some(&orphan.generation) {
            return Ok(());
        }
        self.end(&self.slot_name(orphan.slot))?;
        slots.orphaned.remove(&orphan.slot);
        slots.used.remove(&orphan.slot);
        Ok(())
    }

    fn release_slot(
        &self,
        run: OrphanToken,
        name: &str,
        orphan_if_failed: bool,
    ) -> Result<(), LaunchError> {
        let ending = self.end(name);
        let mut slots = lock(&self.slots);
        if ending.is_ok() {
            slots.used.remove(&run.slot);
        } else if orphan_if_failed {
            slots.orphaned.insert(run.slot, run.generation);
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

    /// This run of its pool slot, which [`Pool::end_orphan`] takes once a [`Pool::discard`] of it failed.
    pub fn token(&self) -> OrphanToken {
        OrphanToken {
            slot: self.slot,
            generation: self.generation,
        }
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

/// How long an activation may go on: up to its deadline, and no further once `cancelled` holds.
#[derive(Clone, Copy)]
pub struct Until<'a> {
    pub deadline: Instant,
    pub cancelled: &'a dyn Fn() -> bool,
}

impl Until<'_> {
    fn left(&self) -> Result<Duration, LaunchError> {
        if (self.cancelled)() {
            return Err(LaunchError("the start was cancelled".into()));
        }
        remaining(self.deadline)
    }
}

impl From<Instant> for Until<'_> {
    fn from(deadline: Instant) -> Self {
        Self {
            deadline,
            cancelled: &|| false,
        }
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
                host_destinations: vec![],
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
                host_destinations: vec![],
            };
            assert_eq!(omitted.network(dns_only), expected);
            assert_eq!(disabled.network(dns_only), expected);
            assert_eq!(Command::parse(&expected.args()).unwrap(), expected);
        }
        config["egress"] = json!([]);
        assert!(open(config, WorkloadRole::App).is_err());
    }

    #[test]
    fn host_destinations_default_empty_and_flow_to_app_networks_only() {
        let parsed: Settings = serde_json::from_value(settings()).unwrap();
        assert!(parsed.host_destinations.is_empty());

        let expected = vec![
            HostDestination {
                address: "10.218.0.1".parse().unwrap(),
                port: 8765,
            },
            HostDestination {
                address: "100.64.0.1".parse().unwrap(),
                port: 9000,
            },
        ];

        let mut public = settings();
        public["hostDestinations"] = json!([
            { "address": "10.218.0.1", "port": 8765 },
            { "address": "100.64.0.1", "port": 9000 }
        ]);
        let public_pool = open(public, WorkloadRole::App).unwrap();
        assert_eq!(
            public_pool.network(false),
            Command::AppNetUp {
                pool: "apps".into(),
                subnet: Subnet::parse("10.218.0.0/28").unwrap(),
                users: 21,
                host_destinations: expected.clone(),
            }
        );
        assert!(matches!(
            public_pool.network(true),
            Command::CxNetUp {
                dns_only: true,
                ref host_destinations,
                ..
            } if host_destinations.is_empty()
        ));

        let mut static_egress = settings();
        static_egress["publicEgress"] = json!(false);
        static_egress["dns"] = json!(["192.0.2.53"]);
        static_egress["egress"] = json!(["192.0.2.53"]);
        static_egress["hostDestinations"] = json!([
            { "address": "10.218.0.1", "port": 8765 },
            { "address": "100.64.0.1", "port": 9000 }
        ]);
        let static_pool = open(static_egress.clone(), WorkloadRole::App).unwrap();
        assert_eq!(
            static_pool.network(false),
            Command::CxNetUp {
                pool: "apps".into(),
                subnet: Subnet::parse("10.218.0.0/28").unwrap(),
                users: 21,
                egress: vec!["192.0.2.53".parse().unwrap()],
                dns_only: false,
                host_destinations: expected,
            }
        );
        assert_eq!(
            static_pool.network(true),
            Command::CxNetUp {
                pool: "apps".into(),
                subnet: Subnet::parse("10.218.0.0/28").unwrap(),
                users: 21,
                egress: vec!["192.0.2.53".parse().unwrap()],
                dns_only: true,
                host_destinations: vec![],
            }
        );

        let err = open(static_egress, WorkloadRole::Function)
            .err()
            .expect("function pool must reject hostDestinations");
        assert_eq!(
            err.0,
            "hostDestinations is only available for workload apps"
        );
    }

    #[test]
    fn host_destinations_reject_invalid_entries_and_unknown_fields() {
        for invalid in [
            json!([{ "address": "10.218.0.1", "port": 0 }]),
            json!([{ "address": "127.0.0.1", "port": 8080 }]),
            json!([{ "address": "169.254.169.254", "port": 80 }]),
            json!([{ "address": "8.8.8.8", "port": 443 }]),
            json!([{ "address": "100.100.100.100", "port": 53 }]),
            json!([
                { "address": "10.218.0.1", "port": 8765 },
                { "address": "10.218.0.1", "port": 8765 }
            ]),
        ] {
            let mut config = settings();
            config["hostDestinations"] = invalid.clone();
            assert!(
                open(config, WorkloadRole::App).is_err(),
                "accepted invalid hostDestinations: {invalid}"
            );
        }

        let mut unknown = settings();
        unknown["hostDestinations"] =
            json!([{ "address": "10.218.0.1", "port": 8765, "protocol": "tcp" }]);
        assert!(serde_json::from_value::<Settings>(unknown).is_err());
    }

    /// An app pool on a fake helper in `dir`, and an image its activations restore.
    fn fake_pool(dir: &std::path::Path) -> (Pool, Arc<crate::fake::FakeHelper>, BuiltImage) {
        std::fs::create_dir_all(dir).unwrap();
        let helper = Arc::new(crate::fake::FakeHelper::new(dir));
        let settings: Settings = serde_json::from_value(settings()).unwrap();
        let pool = Pool::new("apps".into(), settings, WorkloadRole::App, helper.clone()).unwrap();
        let image = BuiltImage {
            path: dir.join(format!("{}.v1.erofs", "a".repeat(64))),
            format: crate::image::ImageFormat::Erofs,
        };
        std::fs::write(&image.path, "").unwrap();
        (pool, helper, image)
    }

    fn activate(pool: &Pool, image: &BuiltImage) -> Result<Instance, ActivationError> {
        pool.activate(
            image,
            WorkloadRole::App,
            Resources::new(1, 128),
            None,
            (Instant::now() + Duration::from_secs(5)).into(),
        )
    }

    #[test]
    fn a_cancelled_activation_ends_at_once_and_leaves_nothing() {
        let dir = std::env::temp_dir().join(format!("arca-cancel-act-{}", std::process::id()));
        let (pool, helper, image) = fake_pool(&dir);
        let cancelled_after = |wait: Duration| {
            let asked = Instant::now();
            let refusal = pool
                .activate(
                    &image,
                    WorkloadRole::App,
                    Resources::new(1, 128),
                    None,
                    Until {
                        deadline: asked + Duration::from_secs(60),
                        cancelled: &|| asked.elapsed() >= wait,
                    },
                )
                .err()
                .expect("the activation is refused");
            assert!(asked.elapsed() < Duration::from_secs(5));
            assert!(refusal.orphan.is_none());
        };
        // While another app's first start is building, and while the app's own supervisor does not come up.
        let building = lock(&pool.build);
        cancelled_after(Duration::from_millis(50));
        drop(building);
        helper.not_ready(u32::MAX);
        cancelled_after(Duration::from_millis(300));
        assert!(helper.jails().is_empty());
        helper.not_ready(0);
        activate(&pool, &image).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_stale_orphan_token_never_touches_the_run_that_reused_its_slot() {
        let dir = std::env::temp_dir().join(format!("arca-orphan-reuse-{}", std::process::id()));
        let (pool, helper, image) = fake_pool(&dir);
        // App A's run cannot be torn down: its slot is orphaned.
        let a = activate(&pool, &image).unwrap();
        let token_a = a.token();
        helper.fail_ends(1);
        assert!(pool.discard(a).is_err());
        // The next activation's sweep ends A's run and reuses its slot for app B, whose teardown fails too.
        let b = activate(&pool, &image).unwrap();
        let token_b = b.token();
        assert_eq!(token_b.slot, token_a.slot);
        assert_ne!(token_b, token_a);
        helper.fail_ends(1);
        assert!(pool.discard(b).is_err());
        let left = helper.jails();
        assert_eq!(left.len(), 1);
        // A's run is gone, so its token is done: it neither fails on B's teardown nor ends B's run.
        helper.fail_ends(1);
        let ends = helper.commands().len();
        pool.end_orphan(token_a).unwrap();
        assert_eq!(helper.commands().len(), ends);
        assert_eq!(helper.jails(), left);
        helper.disarm();
        pool.end_orphan(token_b).unwrap();
        assert!(helper.jails().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_activation_whose_restore_and_cleanup_fail_hands_back_its_run() {
        let dir = std::env::temp_dir().join(format!("arca-orphan-restore-{}", std::process::id()));
        let (pool, helper, image) = fake_pool(&dir);
        let warm = activate(&pool, &image).unwrap();
        pool.release(&warm).unwrap();
        // The snapshot load fails once the jail is made, and so does that jail's end.
        helper.fail_restores(1);
        helper.fail_ends(1);
        let Err(failed) = activate(&pool, &image) else {
            panic!("the activation succeeded");
        };
        let orphan = failed.orphan.expect("the run left behind is handed back");
        assert_eq!(helper.jails().len(), 1);
        pool.end_orphan(orphan).unwrap();
        assert!(helper.jails().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
