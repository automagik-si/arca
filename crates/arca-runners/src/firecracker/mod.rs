//! Adapts the Firecracker engine to the runner pool's launcher interface.

pub mod fake;

use std::path::PathBuf;
use std::time::Duration;

use arca_fc_agent::Start;
use arca_mvm_engine::{Engine, PoolSettings};

pub use arca_mvm_engine::{
    BOOT_ARGS, BOOT_WAIT, GUEST_CID, MACHINE_ENDED, Place, READY_WAIT, SNAPSHOT_WAIT, Waits, api,
    boot_digest, cold_boot, cold_boot_with, helper, with_log,
};

use crate::config::FirecrackerConfig;
use crate::guest_script::GUEST_SCRIPT;
use crate::launcher::{LaunchError, Launcher, MachineSpec, RunnerStart};
use crate::secret::Secret;

/// The Firecracker launcher of one runner pool.
pub struct FirecrackerLauncher(Engine);

impl FirecrackerLauncher {
    pub fn new(
        helper: Box<dyn helper::Helper>,
        pool: &str,
        config: &FirecrackerConfig,
        classes: &[(u32, u64)],
    ) -> Result<Self, LaunchError> {
        Self::with_waits(helper, pool, config, classes, Waits::default())
    }

    pub fn with_waits(
        helper: Box<dyn helper::Helper>,
        pool: &str,
        config: &FirecrackerConfig,
        classes: &[(u32, u64)],
        waits: Waits,
    ) -> Result<Self, LaunchError> {
        Self::with_kept(helper, pool, config, classes, waits, &[])
    }

    /// As [`Self::with_waits`], but the jails in `kept`, those of the jobs an earlier run of the daemon left, go on
    /// running, each in its slot. Every other jail of the pool is ended ([`Engine::with_kept`]).
    pub fn with_kept(
        helper: Box<dyn helper::Helper>,
        pool: &str,
        config: &FirecrackerConfig,
        classes: &[(u32, u64)],
        waits: Waits,
        kept: &[(String, Place)],
    ) -> Result<Self, LaunchError> {
        let settings = PoolSettings {
            uid_range: config.uid_range,
            kernel: &config.kernel,
            rootfs: &config.rootfs,
            subnet: &config.subnet,
            dns: &config.dns,
        };
        Engine::with_kept(helper, pool, &settings, classes, waits, kept).map(Self)
    }

    pub fn wait_classes(&self, timeout: Duration) -> bool {
        self.0.wait_classes(timeout)
    }

    pub fn agent_socket(&self, name: &str) -> Option<PathBuf> {
        self.0.agent_socket(name)
    }
}

#[deny(clippy::missing_trait_methods)]
impl Launcher for FirecrackerLauncher {
    fn kind(&self) -> Option<&'static str> {
        Some("firecracker")
    }

    fn create(&self, spec: &MachineSpec) -> Result<(), LaunchError> {
        if spec.disk_gib.is_some() {
            return Err(LaunchError(
                "the Firecracker launcher keeps the root file's size: a class's diskGiB is not supported".to_string(),
            ));
        }
        self.0.create(&spec.name, spec.cpu, spec.memory_mib)
    }

    fn ready(&self, name: &str) -> Result<bool, LaunchError> {
        self.0.ready(name)
    }

    fn start_runner(
        &self,
        name: &str,
        jit: &Secret,
        start: &RunnerStart,
    ) -> Result<(), LaunchError> {
        self.0.start(
            name,
            Start {
                script: GUEST_SCRIPT.to_string(),
                jit: jit.expose().to_string(),
                runner_dir: start.runner_dir.clone(),
                work_folder: start.work_folder.clone(),
            },
        )
    }

    fn runner_exited(&self, name: &str, wait: Duration) -> Result<Option<i64>, LaunchError> {
        self.0.runner_exited(name, wait)
    }

    fn collect_logs(&self, name: &str) -> Result<Option<Vec<u8>>, LaunchError> {
        self.0.collect_logs(name)
    }

    fn destroy(&self, name: &str) -> Result<(), LaunchError> {
        self.0.destroy(name)
    }

    fn class_ready(&self, cpu: u32, memory_mib: u64) -> bool {
        self.0.class_ready(cpu, memory_mib)
    }

    fn existing(&self) -> Result<Vec<String>, LaunchError> {
        self.0.existing()
    }

    fn place(&self, name: &str) -> Option<Place> {
        self.0.place(name)
    }

    fn memory_used_mib(&self, name: &str) -> Option<u64> {
        self.0.memory_used_mib(name)
    }

    fn disk_free_mib(&self) -> Option<u64> {
        self.0.store_free_mib()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher::AnyLauncher;

    #[test]
    fn reports_firecracker_launcher_kind() {
        let dir = std::env::temp_dir().join(format!("arca-fc-kind-{}", std::process::id()));
        let helper = fake::FakeHelper::new(&dir);
        let config = serde_json::from_value(serde_json::json!({
            "kernel": "vmlinux",
            "rootfs": "rootfs.ext4",
            "subnet": format!("{}/24", std::net::Ipv4Addr::new(10, 0, 0, 0)),
        }))
        .unwrap();
        let launcher = FirecrackerLauncher::new(Box::new(helper), "acme", &config, &[]).unwrap();
        assert_eq!(launcher.kind(), Some("firecracker"));
        assert_eq!(
            AnyLauncher::Firecracker(launcher).kind(),
            Some("firecracker")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
