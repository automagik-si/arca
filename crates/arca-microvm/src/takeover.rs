//! Fences the old writer before attaching storage and starting the replacement workspace.

use std::{
    fmt,
    path::{Path, PathBuf},
    time::Instant,
};

use arca_fc_agent::{Identity, Request, WorkspaceStart};
use arca_runners::firecracker::helper::{
    Command, Helper, WorkspaceCommand, WorkspaceNetwork, workspace::validate_block_device_path,
};
use arca_runners::launcher::LaunchError;
use arca_storage::{NodeId, StorageBackend, StorageError, VolumeId};
use arca_witness::SignedLease;

use crate::Inspection;
use crate::snapshot::{
    FirecrackerApi, UnixFirecracker, helper_response, restore_from_snapshot_with, snapshot_ready,
};

pub struct TakeoverPlan {
    pub workspace_id: String,
    pub volume_id: VolumeId,
    pub dead_node: Option<NodeId>,
    pub lease: SignedLease,
    pub kernel: String,
    pub rootfs: String,
    pub snapshot_key: Option<String>,
    pub network: WorkspaceNetwork,
    pub identity: Identity,
    pub settings: WorkspaceStart,
}

#[derive(Debug)]
pub struct TakeoverTiming {
    pub fence_ms: u64,
    pub storage_attach_ms: u64,
    pub vm_launch_ms: u64,
    pub agent_ready_ms: u64,
    pub total_ms: u64,
    pub used_snapshot: bool,
}

#[derive(Debug)]
pub struct TakeoverOutcome {
    pub root: PathBuf,
    pub device: PathBuf,
    pub timing: TakeoverTiming,
}

#[derive(Debug)]
pub enum TakeoverError {
    Storage(StorageError),
    FenceTargetMismatch,
    Launch(LaunchError),
    RollbackFailed {
        cause: Box<TakeoverError>,
        rollback: TakeoverRollback,
    },
}

#[derive(Debug)]
pub struct TakeoverRollback {
    pub kill: Option<LaunchError>,
    pub clean: Option<LaunchError>,
    pub demote: Option<StorageError>,
}

impl TakeoverRollback {
    fn stop_jail(
        command: &impl Fn(WorkspaceCommand) -> Result<String, LaunchError>,
        id: &str,
    ) -> Self {
        Self {
            kill: command(WorkspaceCommand::Kill(id.into())).err(),
            clean: command(WorkspaceCommand::Clean(id.into())).err(),
            demote: None,
        }
    }

    fn jail_cleanup_failed(&self) -> bool {
        self.kill.is_some() || self.clean.is_some()
    }
}

impl From<LaunchError> for TakeoverError {
    fn from(error: LaunchError) -> Self {
        Self::Launch(error)
    }
}

impl fmt::Display for TakeoverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "takeover storage: {error}"),
            Self::FenceTargetMismatch => {
                f.write_str("the requested dead node differs from the witness fence target")
            }
            Self::Launch(error) => write!(f, "takeover launch: {error}"),
            Self::RollbackFailed { cause, rollback } => {
                write!(f, "{cause}; rollback failed")?;
                if let Some(error) = &rollback.kill {
                    write!(f, "; killing the jail: {error}")?;
                }
                if let Some(error) = &rollback.clean {
                    write!(f, "; cleaning the jail: {error}")?;
                }
                if rollback.jail_cleanup_failed() {
                    f.write_str(
                        "; storage demotion skipped because the jail may still hold the device",
                    )?;
                }
                if let Some(error) = &rollback.demote {
                    write!(f, "; demoting storage: {error}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for TakeoverError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(error) => Some(error),
            Self::Launch(error) => Some(error),
            Self::RollbackFailed { cause, .. } => Some(cause.as_ref()),
            Self::FenceTargetMismatch => None,
        }
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub fn execute_takeover(
    storage: &dyn StorageBackend,
    helper: &dyn Helper,
    plan: TakeoverPlan,
) -> Result<TakeoverOutcome, TakeoverError> {
    execute_takeover_with(storage, helper, plan, &UnixFirecracker, crate::start::guest)
}

pub fn execute_takeover_with(
    storage: &dyn StorageBackend,
    helper: &dyn Helper,
    plan: TakeoverPlan,
    vm: &dyn FirecrackerApi,
    mut guest: impl FnMut(&Path, &Request) -> Result<(), LaunchError>,
) -> Result<TakeoverOutcome, TakeoverError> {
    let started = Instant::now();
    if plan.lease.fence_target_node_id.as_deref() != plan.dead_node.as_ref().map(NodeId::as_str) {
        return Err(TakeoverError::FenceTargetMismatch);
    }
    let fence_ms = if let Some(peer) = &plan.dead_node {
        storage
            .fence_peer(&plan.volume_id, peer, &plan.lease)
            .map_err(TakeoverError::Storage)?;
        elapsed_ms(started)
    } else {
        0
    };
    let attach_started = Instant::now();
    let device = storage
        .attach_primary(&plan.volume_id, &plan.lease)
        .map_err(TakeoverError::Storage)?;
    let storage_attach_ms = elapsed_ms(attach_started);
    let id = plan.workspace_id;
    let command = |command| helper.run(&Command::Workspace(command));
    let launch = (|| -> Result<_, TakeoverError> {
        let vm_started = Instant::now();
        validate_block_device_path(&device).map_err(LaunchError)?;
        let snapshot = plan
            .snapshot_key
            .filter(|key| snapshot_ready(helper, key).unwrap_or(false));
        let restored = snapshot
            .map(|key| {
                let answer = command(WorkspaceCommand::Restore {
                    id: id.clone(),
                    key,
                    device: device.clone(),
                    network: plan.network.clone(),
                })?;
                let root = helper_response::<Inspection>(&answer)?.root;
                restore_from_snapshot_with(vm, &root, &id)?;
                Ok::<_, LaunchError>(root)
            })
            .transpose();
        let cold_boot = || {
            let answer = command(WorkspaceCommand::BootDevice {
                id: id.clone(),
                kernel: plan.kernel,
                rootfs: plan.rootfs,
                device: device.clone(),
                network: plan.network,
            })?;
            let root = helper_response::<Inspection>(&answer)?.root;
            crate::boot::boot_with(vm, &root, &id, &plan.identity)?;
            Ok::<_, LaunchError>(root)
        };
        let (root, used_snapshot) = match restored {
            Ok(Some(root)) => (root, true),
            Ok(None) => (cold_boot()?, false),
            Err(cause) => {
                let rollback = TakeoverRollback::stop_jail(&command, &id);
                if rollback.jail_cleanup_failed() {
                    return Err(TakeoverError::RollbackFailed {
                        cause: Box::new(cause.into()),
                        rollback,
                    });
                }
                let root = cold_boot().map_err(|cold_error| {
                    LaunchError(format!(
                        "snapshot restore failed: {cause}; cold boot failed: {cold_error}"
                    ))
                })?;
                (root, false)
            }
        };
        let vm_launch_ms = elapsed_ms(vm_started);
        let agent_started = Instant::now();
        for request in [
            Request::Hello,
            Request::Identity(plan.identity),
            Request::WorkspaceStart(plan.settings),
            Request::WorkspaceReady,
        ] {
            guest(&root, &request)?;
        }
        Ok((
            root,
            TakeoverTiming {
                fence_ms,
                storage_attach_ms,
                vm_launch_ms,
                agent_ready_ms: elapsed_ms(agent_started),
                total_ms: elapsed_ms(started),
                used_snapshot,
            },
        ))
    })();
    match launch {
        Ok((root, timing)) => Ok(TakeoverOutcome {
            root,
            device,
            timing,
        }),
        Err(error @ TakeoverError::RollbackFailed { .. }) => Err(error),
        Err(cause) => {
            let mut rollback = TakeoverRollback::stop_jail(&command, &id);
            if !rollback.jail_cleanup_failed() {
                rollback.demote = storage.demote_secondary(&plan.volume_id).err();
            }
            if rollback.jail_cleanup_failed() || rollback.demote.is_some() {
                return Err(TakeoverError::RollbackFailed {
                    cause: Box::new(cause),
                    rollback,
                });
            }
            Err(cause)
        }
    }
}
