//! Fences the old writer before attaching storage and starting the replacement workspace.

use std::{
    fmt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use arca_fc_agent::{Identity, Request, WorkspaceStart, WorkspaceStartFailure};
use arca_mvm_engine::LaunchError;
use arca_mvm_engine::api;
use arca_mvm_engine::helper::{
    Command, Helper, VSOCK_SOCKET, WorkspaceCommand, WorkspaceNetwork,
    workspace::{ExternalLaunchError, validate_block_device_path},
};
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
    pub snapshot_fallback: Option<String>,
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

#[derive(Debug, Default)]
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
        let kill = command(WorkspaceCommand::Kill(id.into())).and_then(|answer| {
            if answer.trim() == "true" {
                command(WorkspaceCommand::Wait(id.into()))?;
            }
            Ok(())
        });
        Self {
            kill: kill.err(),
            clean: command(WorkspaceCommand::Clean(id.into(), Default::default())).err(),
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

pub enum TakeoverAgentError {
    BeforeMount(LaunchError),
    Unclassified(LaunchError),
}

impl From<LaunchError> for TakeoverAgentError {
    fn from(error: LaunchError) -> Self {
        Self::Unclassified(error)
    }
}

impl TakeoverAgentError {
    fn into_launch(self) -> LaunchError {
        match self {
            Self::BeforeMount(error) | Self::Unclassified(error) => error,
        }
    }
}

fn takeover_guest(root: &Path, request: &Request) -> Result<(), TakeoverAgentError> {
    if !matches!(request, Request::WorkspaceStart(_)) {
        return crate::start::guest(root, request).map_err(Into::into);
    }
    let (answer, _) = api::agent_reply(&root.join(VSOCK_SOCKET), request, Duration::from_secs(30))?;
    if answer.ok {
        return Ok(());
    }
    let error = LaunchError(format!(
        "the guest agent refused: {}",
        answer.error.unwrap_or_default()
    ));
    match answer.workspace_start_failure {
        Some(WorkspaceStartFailure::BeforeMount) => Err(TakeoverAgentError::BeforeMount(error)),
        None => Err(error.into()),
    }
}

fn start_agent(
    guest: &mut impl FnMut(&Path, &Request) -> Result<(), TakeoverAgentError>,
    root: &Path,
    identity: &Identity,
    settings: &WorkspaceStart,
) -> Result<(), TakeoverAgentError> {
    for request in [Request::Hello, Request::Identity(identity.clone())] {
        guest(root, &request)
            .map_err(|error| TakeoverAgentError::BeforeMount(error.into_launch()))?;
    }
    guest(root, &Request::WorkspaceStart(settings.clone()))?;
    guest(root, &Request::WorkspaceReady).map_err(|error| error.into_launch().into())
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
    execute_takeover_with(storage, helper, plan, &UnixFirecracker, takeover_guest)
}

pub fn execute_takeover_with(
    storage: &dyn StorageBackend,
    helper: &dyn Helper,
    plan: TakeoverPlan,
    vm: &dyn FirecrackerApi,
    mut guest: impl FnMut(&Path, &Request) -> Result<(), TakeoverAgentError>,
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
    let mut jail_may_exist = false;
    let launch_external = |cmd, jail: &mut bool| {
        let result = helper.launch_external(cmd);
        *jail = !matches!(result, Err(ExternalLaunchError::Refused(_)));
        result.map_err(ExternalLaunchError::into_inner)
    };
    let launch = (|| -> Result<_, TakeoverError> {
        validate_block_device_path(&device).map_err(LaunchError)?;
        let mut launch_agent = |root: PathBuf, vm_started| {
            let vm_launch_ms = elapsed_ms(vm_started);
            let agent_started = Instant::now();
            start_agent(&mut guest, &root, &plan.identity, &plan.settings)?;
            Ok::<_, TakeoverAgentError>((root, vm_launch_ms, elapsed_ms(agent_started)))
        };
        let mut restore = |key| {
            let vm_started = Instant::now();
            let root = (|| {
                let answer = launch_external(
                    WorkspaceCommand::Restore {
                        id: id.clone(),
                        key,
                        device: device.clone(),
                        network: plan.network.clone(),
                    },
                    &mut jail_may_exist,
                )?;
                let root = helper_response::<Inspection>(&answer)?.root;
                restore_from_snapshot_with(vm, &root, &id)?;
                Ok::<_, LaunchError>(root)
            })()
            .map_err(|cause| {
                TakeoverAgentError::BeforeMount(LaunchError(format!(
                    "snapshot restore failed: {cause}"
                )))
            })?;
            launch_agent(root, vm_started).map_err(|error| match error {
                TakeoverAgentError::BeforeMount(cause) => {
                    TakeoverAgentError::BeforeMount(LaunchError(format!(
                        "snapshot agent failed before mounting data: {cause}"
                    )))
                }
                other => other,
            })
        };
        let snapshot_fallback = match plan.snapshot_key {
            Some(key) => match snapshot_ready(helper, &key) {
                Ok(true) => match restore(key) {
                    Ok((root, vm_launch_ms, agent_ready_ms)) => {
                        return Ok((root, vm_launch_ms, agent_ready_ms, None));
                    }
                    Err(TakeoverAgentError::Unclassified(error)) => return Err(error.into()),
                    Err(TakeoverAgentError::BeforeMount(cause)) => {
                        if !jail_may_exist {
                            return Err(cause.into());
                        }
                        let rollback = TakeoverRollback::stop_jail(&command, &id);
                        if rollback.jail_cleanup_failed() {
                            return Err(TakeoverError::RollbackFailed {
                                cause: Box::new(cause.into()),
                                rollback,
                            });
                        }
                        cause.0
                    }
                },
                Ok(false) => "the requested snapshot is unavailable".into(),
                Err(error) => format!("snapshot readiness check failed: {error}"),
            },
            None => "no snapshot was requested".into(),
        };
        let vm_started = Instant::now();
        let cold_boot = (|| {
            let answer = launch_external(
                WorkspaceCommand::BootDevice {
                    id: id.clone(),
                    kernel: plan.kernel,
                    rootfs: plan.rootfs,
                    device: device.clone(),
                    network: plan.network,
                },
                &mut jail_may_exist,
            )?;
            let root = helper_response::<Inspection>(&answer)?.root;
            crate::boot::boot_with(
                vm,
                &root,
                &id,
                &plan.identity,
                arca_mvm_engine::helper::WorkspaceStorage::Rbd,
            )?;
            Ok::<_, LaunchError>(root)
        })()
        .map_err(|error| LaunchError(format!("{snapshot_fallback}; cold boot failed: {error}")))?;
        let (root, vm_launch_ms, agent_ready_ms) =
            launch_agent(cold_boot, vm_started).map_err(TakeoverAgentError::into_launch)?;
        Ok((root, vm_launch_ms, agent_ready_ms, Some(snapshot_fallback)))
    })();
    match launch {
        Ok((root, vm_launch_ms, agent_ready_ms, snapshot_fallback)) => Ok(TakeoverOutcome {
            root,
            device,
            timing: TakeoverTiming {
                fence_ms,
                storage_attach_ms,
                vm_launch_ms,
                agent_ready_ms,
                total_ms: elapsed_ms(started),
                used_snapshot: snapshot_fallback.is_none(),
                snapshot_fallback,
            },
        }),
        Err(error @ TakeoverError::RollbackFailed { .. }) => Err(error),
        Err(cause) => {
            let mut rollback = if jail_may_exist {
                TakeoverRollback::stop_jail(&command, &id)
            } else {
                TakeoverRollback::default()
            };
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[test]
    fn rollback_waits_for_exit_after_kill_before_cleaning_jail() {
        let running = Cell::new(true);
        let calls = RefCell::new(Vec::new());
        let rollback = TakeoverRollback::stop_jail(
            &|command| {
                calls.borrow_mut().push(command.clone());
                match command {
                    WorkspaceCommand::Kill(_) => Ok("true".into()),
                    WorkspaceCommand::Wait(_) => {
                        running.set(false);
                        Ok(String::new())
                    }
                    WorkspaceCommand::Clean(id, _) if running.get() => {
                        Err(LaunchError(format!("workspace {id} is still running")))
                    }
                    WorkspaceCommand::Clean(..) => Ok(String::new()),
                    _ => panic!("unexpected helper command: {command:?}"),
                }
            },
            "test-id",
        );

        assert!(!rollback.jail_cleanup_failed(), "{rollback:?}");
        assert_eq!(
            calls.into_inner(),
            [
                WorkspaceCommand::Kill("test-id".into()),
                WorkspaceCommand::Wait("test-id".into()),
                WorkspaceCommand::Clean("test-id".into(), Default::default()),
            ]
        );
    }
}
