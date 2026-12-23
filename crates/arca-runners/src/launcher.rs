//! The job machine, behind a trait: the controller asks for a machine of a size, hands it one runner configuration,
//! waits for its runner to exit, reads its logs and destroys it. How the machine is made is the launcher's: an Incus
//! virtual machine ([`crate::incus::IncusLauncher`]) or a Firecracker microVM restored from its class's snapshot
//! ([`crate::firecracker::FirecrackerLauncher`]); a pool's config picks one, and [`AnyLauncher`] holds either.
//!
//! The calls block: the controller makes them on tokio's blocking threads.

use std::time::Duration;

use crate::secret::Secret;

/// One machine to make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineSpec {
    /// Unique among the pool's machines; also the runner's name on GitHub.
    pub name: String,
    pub cpu: u32,
    pub memory_mib: u64,
    pub disk_gib: Option<u64>,
}

/// What the runner was given to start with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerStart {
    /// The runner's own folder in the image.
    pub runner_dir: String,
    /// The work folder the runner's configuration names; the guest makes it the runner user's.
    pub work_folder: String,
}

pub use arca_mvm_engine::{LaunchError, Place};

/// A maker of job machines.
pub trait Launcher: Send + Sync + 'static {
    /// Stable launcher kind for job records, when known.
    fn kind(&self) -> Option<&'static str> {
        None
    }

    /// Makes the machine and starts it. On return it is booting.
    fn create(&self, spec: &MachineSpec) -> Result<(), LaunchError>;

    /// Whether the machine has booted far enough to be handed its runner.
    fn ready(&self, name: &str) -> Result<bool, LaunchError>;

    /// Hands the machine its one runner configuration and starts the runner.
    fn start_runner(
        &self,
        name: &str,
        jit: &Secret,
        start: &RunnerStart,
    ) -> Result<(), LaunchError>;

    /// Waits up to `wait` for the runner to exit. `Some(code)` once it has.
    fn runner_exited(&self, name: &str, wait: Duration) -> Result<Option<i64>, LaunchError>;

    /// The runner's packed output and diagnostics, when the machine has them.
    fn collect_logs(&self, name: &str) -> Result<Option<Vec<u8>>, LaunchError>;

    /// Stops and deletes the machine. One that is gone is not an error.
    fn destroy(&self, name: &str) -> Result<(), LaunchError>;

    /// Whether the launcher can make a machine of this class size now. A launcher that prepares each class first
    /// (the Firecracker launcher's snapshot) says no until it has: the pool counts no room for that class meanwhile.
    fn class_ready(&self, _cpu: u32, _memory_mib: u64) -> bool {
        true
    }

    /// The pool's machines that exist now, whatever made them: at start, every one with no record is left over.
    fn existing(&self) -> Result<Vec<String>, LaunchError>;

    /// Where a machine of this launcher is, for one a later run of the daemon can take up. `None` for a name it does
    /// not run, and for every name of a launcher that cannot take machines up: no record is kept of those.
    fn place(&self, _name: &str) -> Option<Place> {
        None
    }

    /// The host memory a machine holds that cannot be reclaimed, in MiB, when the launcher can read it.
    fn memory_used_mib(&self, _name: &str) -> Option<u64> {
        None
    }

    /// The free space where the machines' disks are, in MiB, when the launcher can read it.
    fn disk_free_mib(&self) -> Option<u64> {
        None
    }
}

/// The launcher a pool's config picked.
pub enum AnyLauncher {
    Incus(Box<crate::incus::IncusLauncher>),
    Firecracker(crate::firecracker::FirecrackerLauncher),
}

impl AnyLauncher {
    fn inner(&self) -> &dyn Launcher {
        match self {
            Self::Incus(launcher) => launcher.as_ref(),
            Self::Firecracker(launcher) => launcher,
        }
    }
}

/// Every method is forwarded: one left to the trait's default would answer for the Firecracker launcher too.
#[deny(clippy::missing_trait_methods)]
impl Launcher for AnyLauncher {
    fn kind(&self) -> Option<&'static str> {
        self.inner().kind()
    }

    fn create(&self, spec: &MachineSpec) -> Result<(), LaunchError> {
        self.inner().create(spec)
    }

    fn ready(&self, name: &str) -> Result<bool, LaunchError> {
        self.inner().ready(name)
    }

    fn start_runner(
        &self,
        name: &str,
        jit: &Secret,
        start: &RunnerStart,
    ) -> Result<(), LaunchError> {
        self.inner().start_runner(name, jit, start)
    }

    fn runner_exited(&self, name: &str, wait: Duration) -> Result<Option<i64>, LaunchError> {
        self.inner().runner_exited(name, wait)
    }

    fn collect_logs(&self, name: &str) -> Result<Option<Vec<u8>>, LaunchError> {
        self.inner().collect_logs(name)
    }

    fn destroy(&self, name: &str) -> Result<(), LaunchError> {
        self.inner().destroy(name)
    }

    fn class_ready(&self, cpu: u32, memory_mib: u64) -> bool {
        self.inner().class_ready(cpu, memory_mib)
    }

    fn existing(&self) -> Result<Vec<String>, LaunchError> {
        self.inner().existing()
    }

    fn place(&self, name: &str) -> Option<Place> {
        self.inner().place(name)
    }

    fn memory_used_mib(&self, name: &str) -> Option<u64> {
        self.inner().memory_used_mib(name)
    }

    fn disk_free_mib(&self) -> Option<u64> {
        self.inner().disk_free_mib()
    }
}
