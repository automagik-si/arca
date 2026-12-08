//! Starting, stopping and restarting an instance: `instance_start`, `instance_stop` and `instance_restart`.
//!
//! The three verbs name one instance by its project and its name. They act only on an instance Arca owns or has adopted:
//! one in the kernel's project family whose own config classes it as a kernel object, the check the GPU verbs make
//! (OWNERSHIP Rules 5 and 8). A foreign, droidd, contested or retained instance, and any instance outside the family, is
//! refused in plain words and no write is sent to it. A watch-only node builds no state writer at all.
//!
//! `instance_start` runs for a doctor's direct call: starting what Arca owns takes nothing away. `instance_stop` and
//! `instance_restart` interrupt whatever the instance serves, so they run only with the one-shot grant of an action
//! proposal the owner approved, and a direct call without one is refused. All three can be proposed with `action_propose`.
//!
//! The verbs are idempotent. A start of a running instance and a stop of a stopped one change nothing, succeed and say
//! so; a restart of a stopped instance starts it. Incus stops and restarts are graceful. A restart
//! that fails once it was sent is followed by a read of the instance: one that is stopped then is sent one plain start,
//! apart from the restart, and the answer says so. A restart Incus has not finished by the writer's deadline is waited on
//! for half a deadline more before anything is read, since a start sent while it runs would join it; one still running
//! then is sent nothing more, and the answer says its state is not known yet.
//!
//! A power state is not a desired-state entry, so these changes are not effects in the effect journal: an open intent
//! there is settled at the next start as a create or a patch, which a state change is not. Every call that passes its
//! gate is journalled in [`INSTANCE_ACTIONS_FILE`] instead, an append-only file of JSON lines in the state directory: a
//! `begin` line before anything is sent to Incus, and an `end` line with what happened. A `begin` that cannot be made
//! durable refuses the call before any change. The start sent after a failed restart has its own `separate_start` line,
//! written before it is sent, and the `end` line's outcome is then `started_after_restart`, `running_after_restart` (the
//! start was not needed in the end) or the restart's failure. A restart still running when Arca stops waiting has a
//! `restart_unfinished` line. Startup uses the journal to recover Firecracker workspaces.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arca_api::Scope;
use arca_incus::{
    GRACE_SECONDS, IncusError, InstanceState, OperationEnd, ProjectFamily, StateAction,
    StateChanger,
};
use arca_kernel::ownership::{IncusKind, ObjectRef, OwnerClass, classify_object};
use arca_mcp::{CallError, Caller, ToolHandler};
use serde_json::{Value, json};

use crate::action_proposal::ActionKind;
use crate::gpu::RetainedEntries;
use crate::handlers::Clock;
use crate::kernel::Kernel;

/// The instance action journal's file name in the state directory.
pub const INSTANCE_ACTIONS_FILE: &str = "instance-actions.jsonl";
/// The code of a restart whose end Arca does not know: Incus may still be running it, so nothing more was sent.
const RESTART_UNKNOWN: &str = "InstanceRestartUnknown";
/// A journal past this size is set aside as `<name>.1`, replacing the one set aside before, and a new one is begun.
const MAX_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;
const RECOVERY_ACTION_PREFIX: &str = "ia-recovery-";

/// The kernel's current retained set, read at each call.
pub type Retained = Arc<dyn Fn() -> Result<RetainedEntries, String> + Send + Sync>;

/// What follows a start or a restart that left the instance running, given its project and name: the secrets of a
/// virtual-machine service are written into its guest (`crate::guest_secrets`). `Ok(None)` when the instance has
/// none, the names written otherwise, or in plain words what was not done and whether asking again can help. No answer
/// holds a value.
pub type AfterStart = Arc<
    dyn Fn(&str, &str) -> Result<Option<Vec<String>>, crate::guest_secrets::NotWritten>
        + Send
        + Sync,
>;

/// What Arca does when it sees an instance stopped, given its name and uuid: a stop it made or found, a start of a stopped
/// instance, or a restart. A served node clears the instance's hung mark (Rule 82). It answers nothing and refuses nothing.
pub type AfterStop = Arc<dyn Fn(&str, Option<&str>) + Send + Sync>;

/// The state writer of a kernel-mode node, the ownership check in front of it, and the journal behind it.
pub struct InstanceLifecycle {
    changer: StateChanger,
    /// The projects of the node's tenants, when the node may hold any.
    tenants: Option<arca_providers::incus::TenantProjects>,
    retained: Retained,
    journal: PathBuf,
    /// One action at a time. The number is the last id this process gave a journalled action.
    gate: Mutex<u64>,
    after_start: Option<AfterStart>,
    after_stop: Option<AfterStop>,
    workspace: Option<(Arc<crate::config::NodeConfig>, Arc<Mutex<Kernel>>)>,
}

impl std::fmt::Debug for InstanceLifecycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceLifecycle").finish_non_exhaustive()
    }
}

/// What one action did.
struct Done {
    state: InstanceState,
    changed: bool,
    outcome: &'static str,
    message: String,
}

/// Why one action did nothing, or did not finish: the refusal, and the instance's uuid and status when they were read.
struct Stopped {
    refusal: Box<CallError>,
    uuid: Option<String>,
    was: Option<String>,
    /// A start or restart that was sent and whose end is not known: Incus may still bring the instance up after the
    /// answer. A service's is listed pending ([`crate::boot_unsettled::op_pending`]) before its power lock is let go, so
    /// an owner's stop after it is refused, never told as done, until Incus is seen idle.
    open: Option<OpenSend>,
}

/// A send of a start or restart whose end is not known ([`Stopped::open`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenSend {
    /// Incus registered it (its operation was read) and the wait on it stopped before its end.
    Registered,
    /// It was sent and its answer was lost before an operation was named: Incus may not have registered it yet.
    Unanswered,
}

/// The service record and recorded incarnation bound to an instance lifecycle action.
struct ServiceEntry {
    node: Arc<crate::config::NodeConfig>,
    entry: arca_kernel::desired::EntryId,
    canonical_id: String,
    created: u64,
    expected_kind: &'static str,
    expected_uuid: Option<String>,
    adopted: bool,
}

impl ServiceEntry {
    fn same_incarnation(&self, other: &Self) -> bool {
        self.entry == other.entry
            && self.canonical_id == other.canonical_id
            && self.created == other.created
            && self.expected_kind == other.expected_kind
            && self.expected_uuid == other.expected_uuid
    }

    fn matches_incarnation(&self, seen: &InstanceState) -> bool {
        if seen.kind != self.expected_kind {
            return false;
        }
        if self.adopted {
            self.expected_uuid.is_none() || seen.uuid == self.expected_uuid
        } else {
            self.expected_uuid.is_some() && seen.uuid == self.expected_uuid
        }
    }
}

#[derive(Default)]
struct WorkspaceIntent {
    pending: Option<(StateAction, Vec<String>)>,
    superseded: Vec<String>,
}

impl InstanceLifecycle {
    /// The lifecycle of one kernel family. `retained` is read at each call, never captured once; the journal lives in
    /// `state_dir`.
    pub fn new(
        socket: PathBuf,
        family: ProjectFamily,
        retained: impl Fn() -> Result<RetainedEntries, String> + Send + Sync + 'static,
        state_dir: &Path,
    ) -> InstanceLifecycle {
        InstanceLifecycle {
            changer: StateChanger::new(socket, family),
            tenants: None,
            retained: Arc::new(retained),
            journal: state_dir.join(INSTANCE_ACTIONS_FILE),
            gate: Mutex::new(0),
            after_start: None,
            after_stop: None,
            workspace: None,
        }
    }

    /// The same lifecycle, also over the projects of the tenants whose entries exist, as the kernel keeps them.
    pub fn with_tenants(
        mut self,
        tenants: arca_providers::incus::TenantProjects,
    ) -> InstanceLifecycle {
        self.tenants = Some(tenants);
        self
    }

    /// The node's config and its kernel: what a service's and a workspace's lifecycle read their records from.
    pub fn with_workspace(
        mut self,
        cfg: Arc<crate::config::NodeConfig>,
        kernel: Arc<Mutex<Kernel>>,
    ) -> Self {
        self.workspace = Some((cfg, kernel));
        self
    }

    /// Check the workspaces once at node startup, off the listener thread.
    pub(crate) fn recover_workspaces(&self) {
        let Some((node, kernel)) = &self.workspace else {
            return;
        };
        let (writes, records) = {
            let kernel = kernel.lock().unwrap_or_else(PoisonError::into_inner);
            (
                kernel.write_gate(),
                crate::handlers::service_entries(kernel.entries()),
            )
        };
        for (_, record) in records
            .into_iter()
            .filter(|(_, record)| record.backend.is_some())
        {
            if let Err(error) = self.recover_workspace(node, kernel, &writes, &record) {
                eprintln!("arca: workspace {} recovery: {error:?}", record.name);
            }
        }
    }

    fn recover_workspace(
        &self,
        node: &crate::config::NodeConfig,
        kernel: &Mutex<Kernel>,
        writes: &Mutex<()>,
        original: &crate::service::ServiceConfig,
    ) -> Result<(), CallError> {
        use crate::workspace;

        let take_write = || writes.lock().unwrap_or_else(PoisonError::into_inner);
        let take_lifecycle = || self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let current_record = || {
            self.workspace_record(&original.project, &original.instance)
                .map(|record| {
                    record.filter(|record| record.backend.is_some() && record.id == original.id)
                })
        };
        let write = take_write();
        let Some(record) = current_record()? else {
            return Ok(());
        };
        let lifecycle = take_lifecycle();
        let intent = self.workspace_intent(&record).map_err(workspace::refused)?;
        for id in intent.superseded {
            self.append(&json!({
                "kind": "end", "id": id, "outcome": "superseded",
                "status": null, "code": null, "uuid": null,
            }))
            .map_err(workspace::refused)?;
        }
        let Some((action, mut pending)) = intent.pending else {
            eprintln!("arca: workspace {} has no unfinished action", record.name);
            return Ok(());
        };
        workspace::import::check_lifecycle(node, &record)?;
        let lock = workspace::start_lock(node, &record)?;
        drop(lifecycle);
        drop(write);

        let ready = workspace::readiness(node, &record)?;
        let stop_entry =
            (action == StateAction::Stop).then(|| arca_kernel::desired::EntryId(record.entry_id()));
        let stop_power = stop_entry
            .as_ref()
            .map(|entry| crate::handlers::service_update::power_lock(node, entry));
        // Lock order matches live `run()`: `power_lock` -> `writes` -> `lifecycle` -> `kernel` -> `boot_unsettled`.
        let _held_power = stop_power
            .as_ref()
            .map(|lock| lock.lock().unwrap_or_else(PoisonError::into_inner));
        let mut write = Some(take_write());
        let mut lifecycle = Some(take_lifecycle());
        let Some(record) = current_record()? else {
            return Ok(());
        };
        let (outcome, status, error) = match ready {
            Some(true) => {
                if action == StateAction::Stop {
                    eprintln!(
                        "arca: workspace {} is ready; leaving the interrupted stop unapplied",
                        record.name
                    );
                }
                ("recovered_running", Some("Running".into()), None)
            }
            None if action == StateAction::Stop
                && pending
                    .last()
                    .is_some_and(|id| id.starts_with(RECOVERY_ACTION_PREFIX)) =>
            {
                // The workspace is already confirmed not running (`ready == None`): no second guest
                // shutdown is needed, but host disk/jail cleanup (`workspace clean`) and durable Stop
                // accounting MUST both succeed under the workspace lock before closing the open Stop
                // journal entries as `already_stopped`. If the guest is running again, preserve the
                // `recovery_aborted` cap on repeated guest repairs.
                let state = Self::workspace_state(node, &record)?;
                if state.status != "Stopped" {
                    eprintln!(
                        "arca: workspace {} recovery ended after an interrupted repair",
                        record.name
                    );
                    ("recovery_aborted", None, None)
                } else {
                    let ws_owner_id = workspace_stop_owner_id(&record);
                    let final_state = if let Some(entry) = &stop_entry {
                        let before = crate::boot_unsettled::begin_workspace_stop_pending(
                            node,
                            entry,
                            ws_owner_id,
                        )
                        .map_err(|error| {
                            refused(
                                "InstanceStateUnavailable",
                                format!(
                                    "Arca could not record that this service is stopped by its owner (service-op-pending.json could not be read or written: {error}), so recovery did not close the stop"
                                ),
                            )
                        })?;
                        if let Err(err) = crate::boot_unsettled::take_resume_live(node, entry) {
                            let restore_note = if !err.ambiguous_publication {
                                crate::boot_unsettled::restore_workspace_stop_pending(
                                    node, entry, &before,
                                )
                                .err()
                                .map(|restore_err| {
                                    format!(
                                        "; additionally service-op-pending.json could not be restored ({restore_err})"
                                    )
                                })
                                .unwrap_or_default()
                            } else {
                                String::new()
                            };
                            return Err(refused(
                                "InstanceStateUnavailable",
                                format!(
                                    "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written: {err}){restore_note}, so recovery did not close the stop"
                                ),
                            ));
                        }
                        if let Err(error) = crate::workspace::clean_locked(node, &record, &lock) {
                            if let Err(restore_err) =
                                crate::boot_unsettled::restore_workspace_stop_pending(
                                    node, entry, &before,
                                )
                            {
                                return Err(refused(
                                    "InstanceStateUnavailable",
                                    format!(
                                        "{}; additionally Arca could not restore service-op-pending.json ({restore_err}), so recovery did not close the stop",
                                        call_error_detail(&error)
                                    ),
                                ));
                            }
                            return Err(error);
                        }
                        let after = match Self::workspace_state(node, &record) {
                            Ok(after) if after.status == "Stopped" => after,
                            Ok(_) => {
                                let running_err =
                                    crate::workspace::refused("the workspace is still running");
                                if let Err(restore_err) =
                                    crate::boot_unsettled::restore_workspace_stop_pending(
                                        node, entry, &before,
                                    )
                                {
                                    return Err(refused(
                                        "InstanceStateUnavailable",
                                        format!(
                                            "{}; additionally Arca could not restore service-op-pending.json ({restore_err}), so recovery did not close the stop",
                                            call_error_detail(&running_err)
                                        ),
                                    ));
                                }
                                return Err(running_err);
                            }
                            Err(error) => {
                                if let Err(restore_err) =
                                    crate::boot_unsettled::restore_workspace_stop_pending(
                                        node, entry, &before,
                                    )
                                {
                                    return Err(refused(
                                        "InstanceStateUnavailable",
                                        format!(
                                            "{}; additionally Arca could not restore service-op-pending.json ({restore_err}), so recovery did not close the stop",
                                            call_error_detail(&error)
                                        ),
                                    ));
                                }
                                return Err(error);
                            }
                        };
                        let can_retire =
                            self.can_retire_workspace_stop_in_flight(&record, &pending);
                        match crate::boot_unsettled::retire_workspace_stop_pending(
                            node, entry, &before, can_retire,
                        ) {
                            Ok(crate::boot_unsettled::WorkspaceStopRetire::Done) => {}
                            Ok(crate::boot_unsettled::WorkspaceStopRetire::Deferred) => {
                                crate::handlers::service_update::owner_acted(
                                    node,
                                    entry,
                                    crate::handlers::service_update::OwnerPower::Stop,
                                );
                                return Err(refused(
                                    "InstanceStateUnavailable",
                                    "another Incus operation or unfinished start/restart is active for this service, so recovery kept this stop's temporary service-op-pending.json marker and deferred closing the stop until idle",
                                ));
                            }
                            Err(pending_err) => {
                                crate::handlers::service_update::owner_acted(
                                    node,
                                    entry,
                                    crate::handlers::service_update::OwnerPower::Stop,
                                );
                                return Err(refused(
                                    "InstanceStateUnavailable",
                                    format!(
                                        "Arca could not update service-op-pending.json while completing workspace stop recovery ({pending_err}), so recovery did not close the stop"
                                    ),
                                ));
                            }
                        }
                        crate::handlers::service_update::owner_acted(
                            node,
                            entry,
                            crate::handlers::service_update::OwnerPower::Stop,
                        );
                        after
                    } else {
                        crate::workspace::clean_locked(node, &record, &lock)?;
                        let after = Self::workspace_state(node, &record)?;
                        if after.status != "Stopped" {
                            return Err(crate::workspace::refused(
                                "the workspace is still running",
                            ));
                        }
                        after
                    };
                    if let Some(after_stop) = &self.after_stop {
                        after_stop(&final_state.name, None);
                    }
                    ("already_stopped", Some(final_state.status), None)
                }
            }
            _ if pending
                .last()
                .is_some_and(|id| id.starts_with(RECOVERY_ACTION_PREFIX)) =>
            {
                eprintln!(
                    "arca: workspace {} recovery ended after an interrupted repair",
                    record.name
                );
                ("recovery_aborted", None, None)
            }
            _ => {
                // For Stop replay, verify trusted boot state and writable/syncable state_dir BEFORE starting the
                // repair or closing the journal so storage errors leave the original `begin` open for clean retry.
                if action == StateAction::Stop
                    && crate::boot_unsettled::preflight_stop(node).is_err()
                {
                    return Err(refused(
                        "InstanceStateUnavailable",
                        "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written), so recovery did not close the stop",
                    ));
                }
                // Keep the original lock through the journal ends, even if the repair fails.
                let action_lock = lock.try_clone().map_err(workspace::refused)?;
                let now = crate::handlers::now_ms();
                let last = lifecycle.as_mut().expect("lifecycle gate");
                **last += 1;
                let id = format!("{RECOVERY_ACTION_PREFIX}{now}-{}", **last);
                self.append(&json!({
                    "kind": "begin", "id": id, "at_ms": now, "action": action.as_str(),
                    "project": record.project, "instance": record.instance, "workspace_id": record.id,
                }))
                .map_err(workspace::refused)?;
                pending.push(id);
                let ws_owner_id = workspace_stop_owner_id(&record).to_string();
                let mut taken_resume: Option<String> = None;
                let mut took_resume = false;
                let mut replay_pre_pending: Option<crate::boot_unsettled::WorkspaceStopPending> =
                    None;
                let mut state_unavailable_reason: Option<String> = None;
                let result = Self::workspace_action(
                    node,
                    kernel,
                    action,
                    &record,
                    action_lock,
                    || {
                        if let Some(entry) = &stop_entry {
                            let before = match crate::boot_unsettled::begin_workspace_stop_pending(
                                node,
                                entry,
                                &ws_owner_id,
                            ) {
                                Ok(before) => before,
                                Err(error) => {
                                    state_unavailable_reason = Some(format!(
                                        "Arca could not record that this service is stopped by its owner (service-op-pending.json could not be read or written: {error}), so recovery did not close the stop"
                                    ));
                                    return Err(arca_runners::launcher::LaunchError(format!(
                                        "pending record unavailable: {error}"
                                    )));
                                }
                            };
                            match crate::boot_unsettled::take_resume_live(node, entry) {
                                Ok(prev) => {
                                    replay_pre_pending = Some(before);
                                    taken_resume = prev;
                                    took_resume = true;
                                    Ok(())
                                }
                                Err(err) => {
                                    let restore_note = if !err.ambiguous_publication {
                                        crate::boot_unsettled::restore_workspace_stop_pending(
                                            node, entry, &before,
                                        )
                                        .err()
                                        .map(|restore_err| {
                                            format!(
                                                "; additionally service-op-pending.json could not be restored ({restore_err})"
                                            )
                                        })
                                        .unwrap_or_default()
                                    } else {
                                        String::new()
                                    };
                                    state_unavailable_reason = Some(format!(
                                        "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written: {err}){restore_note}, so recovery did not close the stop"
                                    ));
                                    Err(arca_runners::launcher::LaunchError(format!(
                                        "boot record unavailable: {err}"
                                    )))
                                }
                            }
                        } else {
                            Ok(())
                        }
                    },
                    |starting| {
                        drop(lifecycle.take());
                        drop(write.take());
                        let ready = starting.wait();
                        let _write = take_write();
                        let _lifecycle = take_lifecycle();
                        starting.finish(kernel, &record, ready)
                    },
                );
                if write.is_none() {
                    write = Some(take_write());
                    lifecycle = Some(take_lifecycle());
                }
                if let Some(reason) = state_unavailable_reason {
                    return Err(refused("InstanceStateUnavailable", reason));
                }
                match result {
                    Ok(done) => {
                        // Reconcile the confirmed-stopped outcome BEFORE appending the journal `end` line.
                        // If durable accounting fails or retirement must defer while another Incus op is active,
                        // leave the journal open so recovery retries cleanly.
                        if let Some(entry) = &stop_entry {
                            if !took_resume {
                                let before = crate::boot_unsettled::begin_workspace_stop_pending(
                                    node,
                                    entry,
                                    &ws_owner_id,
                                )
                                .map_err(|error| {
                                    refused(
                                        "InstanceStateUnavailable",
                                        format!(
                                            "Arca could not record that this service is stopped by its owner (service-op-pending.json could not be read or written: {error}), so recovery did not close the stop"
                                        ),
                                    )
                                })?;
                                if let Err(err) =
                                    crate::boot_unsettled::take_resume_live(node, entry)
                                {
                                    let restore_note = if !err.ambiguous_publication {
                                        crate::boot_unsettled::restore_workspace_stop_pending(
                                            node, entry, &before,
                                        )
                                        .err()
                                        .map(|restore_err| {
                                            format!(
                                                "; additionally service-op-pending.json could not be restored ({restore_err})"
                                            )
                                        })
                                        .unwrap_or_default()
                                    } else {
                                        String::new()
                                    };
                                    return Err(refused(
                                        "InstanceStateUnavailable",
                                        format!(
                                            "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written: {err}){restore_note}, so recovery did not close the stop"
                                        ),
                                    ));
                                }
                                replay_pre_pending = Some(before);
                            }
                            if let Some(before) = replay_pre_pending.take() {
                                let can_retire =
                                    self.can_retire_workspace_stop_in_flight(&record, &pending);
                                match crate::boot_unsettled::retire_workspace_stop_pending(
                                    node, entry, &before, can_retire,
                                ) {
                                    Ok(crate::boot_unsettled::WorkspaceStopRetire::Done) => {}
                                    Ok(crate::boot_unsettled::WorkspaceStopRetire::Deferred) => {
                                        crate::handlers::service_update::owner_acted(
                                            node,
                                            entry,
                                            crate::handlers::service_update::OwnerPower::Stop,
                                        );
                                        return Err(refused(
                                            "InstanceStateUnavailable",
                                            "another Incus operation or unfinished start/restart is active for this service, so recovery kept this stop's temporary service-op-pending.json marker and deferred closing the stop until idle",
                                        ));
                                    }
                                    Err(pending_err) => {
                                        crate::handlers::service_update::owner_acted(
                                            node,
                                            entry,
                                            crate::handlers::service_update::OwnerPower::Stop,
                                        );
                                        return Err(refused(
                                            "InstanceStateUnavailable",
                                            format!(
                                                "Arca could not update service-op-pending.json while completing workspace stop recovery ({pending_err}), so recovery did not close the stop"
                                            ),
                                        ));
                                    }
                                }
                            }
                            crate::handlers::service_update::owner_acted(
                                node,
                                entry,
                                crate::handlers::service_update::OwnerPower::Stop,
                            );
                        }
                        if let Some(after_stop) = &self.after_stop {
                            after_stop(&done.state.name, None);
                        }
                        (done.outcome, Some(done.state.status), None)
                    }
                    Err((error, sent_or_stopped)) => {
                        if let Some(entry) = &stop_entry {
                            if sent_or_stopped {
                                if !took_resume {
                                    let before =
                                        crate::boot_unsettled::begin_workspace_stop_pending(
                                            node,
                                            entry,
                                            &ws_owner_id,
                                        )
                                        .map_err(|pending_err| {
                                            refused(
                                                "InstanceStateUnavailable",
                                                format!(
                                                    "{}; additionally Arca could not read or write service-op-pending.json ({pending_err}), so recovery did not close the stop",
                                                    call_error_detail(&error)
                                                ),
                                            )
                                        })?;
                                    if let Err(err) =
                                        crate::boot_unsettled::take_resume_live(node, entry)
                                    {
                                        let restore_note = if !err.ambiguous_publication {
                                            crate::boot_unsettled::restore_workspace_stop_pending(
                                                node, entry, &before,
                                            )
                                            .err()
                                            .map(|restore_err| {
                                                format!(
                                                    "; additionally service-op-pending.json could not be restored ({restore_err})"
                                                )
                                            })
                                            .unwrap_or_default()
                                        } else {
                                            String::new()
                                        };
                                        return Err(refused(
                                            "InstanceStateUnavailable",
                                            format!(
                                                "{}; additionally its boot record could not be read or written ({err}){restore_note}, so recovery did not close the stop",
                                                call_error_detail(&error)
                                            ),
                                        ));
                                    }
                                    replay_pre_pending = Some(before);
                                }
                                if let Some(before) = replay_pre_pending.take()
                                    && let Err(pending_err) =
                                        crate::boot_unsettled::restore_workspace_stop_pending(
                                            node, entry, &before,
                                        )
                                {
                                    crate::handlers::service_update::owner_acted(
                                        node,
                                        entry,
                                        crate::handlers::service_update::OwnerPower::Stop,
                                    );
                                    return Err(refused(
                                        "InstanceStateUnavailable",
                                        format!(
                                            "{}; additionally Arca could not update service-op-pending.json after workspace stop recovery failed ({pending_err}), so recovery did not close the stop",
                                            call_error_detail(&error)
                                        ),
                                    ));
                                }
                                crate::handlers::service_update::owner_acted(
                                    node,
                                    entry,
                                    crate::handlers::service_update::OwnerPower::Stop,
                                );
                            } else if took_resume {
                                if let Some(prev_uuid) = taken_resume.as_deref()
                                    && let Err(boot_err) = crate::boot_unsettled::set_resume_live(
                                        node,
                                        entry,
                                        Some(prev_uuid),
                                    )
                                {
                                    // Keep `PendingOp::InFlight` on disk so settlement stays fail-closed.
                                    return Err(refused(
                                        "InstanceStateUnavailable",
                                        format!(
                                            "{}; additionally the unsent replayed workspace stop could not restore its boot record ({boot_err}), so recovery did not close the stop",
                                            call_error_detail(&error)
                                        ),
                                    ));
                                }
                                if let Some(before) = replay_pre_pending.take()
                                    && let Err(pending_err) =
                                        crate::boot_unsettled::restore_workspace_stop_pending(
                                            node, entry, &before,
                                        )
                                {
                                    return Err(refused(
                                        "InstanceStateUnavailable",
                                        format!(
                                            "{}; additionally the unsent replayed workspace stop could not restore service-op-pending.json on disk ({pending_err}), so recovery did not close the stop",
                                            call_error_detail(&error)
                                        ),
                                    ));
                                }
                            }
                            if sent_or_stopped || ready.is_none() {
                                // Preserve the Stop journal entries open on retryable cleanup or post-clean
                                // verification failures so a subsequent recovery pass retries `workspace clean`
                                // and confirms `Stopped` rather than closing both entries as `recovery_failed`.
                                return Err(error);
                            }
                        }
                        ("recovery_failed", None, Some(error))
                    }
                }
            }
        };
        for id in pending {
            self.append(&json!({
                "kind": "end", "id": id, "outcome": outcome, "status": status,
                "code": error.as_ref().map(|_| "WorkspaceMicrovm"), "uuid": null,
            }))
            .map_err(workspace::refused)?;
        }
        drop(lifecycle);
        drop(write);
        error.map_or(Ok(()), Err)
    }

    /// Use the latest unfinished power request after this workspace's last settled action.
    /// Any older unfinished requests can be closed without touching the guest.
    fn workspace_intent(
        &self,
        record: &crate::service::ServiceConfig,
    ) -> std::io::Result<WorkspaceIntent> {
        let Some(workspace_id) = record.id.as_deref() else {
            return Ok(WorkspaceIntent::default());
        };
        let mut begins = Vec::new();
        let mut ends = HashMap::new();
        for path in [self.rotated_journal(), self.journal.clone()] {
            let file = match File::open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for line in BufReader::new(file).lines() {
                let Ok(row) = serde_json::from_str::<Value>(&line?) else {
                    continue; // A crash can leave a partial last row.
                };
                let Some(id) = row["id"].as_str() else {
                    continue;
                };
                match row["kind"].as_str() {
                    Some("begin")
                        if row["project"] == record.project
                            && row["instance"] == record.instance
                            && row["at_ms"].as_u64().is_some_and(|at| at >= record.created)
                            && row["workspace_id"] == workspace_id =>
                    {
                        let action = match row["action"].as_str() {
                            Some("start" | "restart") => StateAction::Restart,
                            Some("stop") => StateAction::Stop,
                            _ => continue,
                        };
                        begins.push((id.to_owned(), action));
                    }
                    Some("end") => {
                        ends.insert(id.to_owned(), row["outcome"].as_str().map(str::to_owned));
                    }
                    _ => {}
                }
            }
        }
        let mut pending = Vec::new();
        let mut superseded = Vec::new();
        let mut action = None;
        for (id, request) in begins {
            match ends.get(&id).map(|outcome| outcome.as_deref()) {
                Some(Some("stopped" | "already_stopped" | "started" | "restarted")) => {
                    superseded.append(&mut pending);
                    action = None;
                }
                Some(_) => {}
                None => {
                    pending.push(id);
                    action = Some(request);
                }
            }
        }
        Ok(WorkspaceIntent {
            pending: action.map(|action| (action, pending)),
            superseded,
        })
    }

    fn workspace_record(
        &self,
        project: &str,
        instance: &str,
    ) -> Result<Option<crate::service::ServiceConfig>, CallError> {
        let Some((_, kernel)) = &self.workspace else {
            return Ok(None);
        };
        let kernel = kernel
            .lock()
            .map_err(|_| refused("InstanceUnknown", "could not read the service record"))?;
        Ok(crate::handlers::service_entries(kernel.entries())
            .into_iter()
            .map(|(_, config)| config)
            .find(|config| {
                config.project == project
                    && config.instance == instance
                    && (config.backend.is_some() || crate::workspace::import::eligible(config))
            }))
    }

    /// The node's config and bound incarnation of the service whose instance is `instance` in `project`,
    /// when it is one.
    fn service_entry(
        &self,
        project: &str,
        instance: &str,
    ) -> Result<Option<ServiceEntry>, CallError> {
        let Some((node, kernel)) = &self.workspace else {
            return Ok(None);
        };
        let kernel = kernel
            .lock()
            .map_err(|_| refused("InstanceUnknown", "could not read the service record"))?;
        let Some((entry, config)) = crate::handlers::service_entries(kernel.entries())
            .into_iter()
            .find(|(_, config)| config.project == project && config.instance == instance)
        else {
            return Ok(None);
        };
        let expected_uuid = kernel
            .recorded_service_uuid(&entry.id, &config)
            .map_err(|_| {
                refused(
                    "InstanceStateUnavailable",
                    "the adoption record could not be read or trusted, so the imported service's identity is unknown and nothing was changed",
                )
            })?;
        Ok(Some(ServiceEntry {
            node: Arc::clone(node),
            canonical_id: kernel.service_id(&entry.id, &config),
            expected_kind: if config.vm.is_some() {
                crate::service::VM_KIND
            } else {
                "container"
            },
            expected_uuid,
            adopted: config.adopted,
            entry: entry.id,
            created: config.created,
        }))
    }

    pub(crate) fn workspace_import(
        &self,
        tenant: &str,
        name: &str,
        phase: &str,
    ) -> Result<Value, CallError> {
        let (node, kernel) = self.workspace.as_ref().ok_or_else(disabled)?;
        crate::workspace::import::cutover(node, kernel, &self.changer(), tenant, name, phase)
    }

    fn workspace_state(
        node: &crate::config::NodeConfig,
        record: &crate::service::ServiceConfig,
    ) -> Result<InstanceState, CallError> {
        let running = crate::workspace::running(node, record)?;
        Ok(InstanceState {
            project: record.project.clone(),
            name: record.instance.clone(),
            kind: crate::service::VM_KIND.into(),
            uuid: None,
            own_config: Default::default(),
            own_devices: Default::default(),
            own_device_configs: Default::default(),
            status: if running { "Running" } else { "Stopped" }.into(),
        })
    }

    fn workspace_action(
        node: &crate::config::NodeConfig,
        kernel: &Mutex<Kernel>,
        action: StateAction,
        record: &crate::service::ServiceConfig,
        lock: File,
        before_stop: impl FnMut() -> Result<(), arca_runners::launcher::LaunchError>,
        finish: impl FnOnce(crate::workspace::Starting) -> Result<(), CallError>,
    ) -> Result<Done, (CallError, bool)> {
        use arca_microvm::stop::StopOutcome;

        let pre_send = |error| (error, false);
        let (changed, outcome, shutdown) = match action {
            StateAction::Stop => {
                let shutdown = crate::workspace::stop_locked_tracked_before_send(
                    node,
                    record,
                    &lock,
                    before_stop,
                )
                .map_err(|failure| (failure.error, failure.sent_or_stopped))?;
                let changed = shutdown != StopOutcome::AlreadyStopped;
                (
                    changed,
                    if changed {
                        "stopped"
                    } else {
                        "already_stopped"
                    },
                    Some(shutdown),
                )
            }
            StateAction::Start => {
                let state = Self::workspace_state(node, record).map_err(pre_send)?;
                if state.status == "Running" {
                    return Ok(Done {
                        message: format!(
                            "the instance {} in project {} is already running; nothing was started",
                            state.name, state.project
                        ),
                        state,
                        changed: false,
                        outcome: "already_running",
                    });
                }
                let starting =
                    crate::workspace::start(node, kernel, record, lock).map_err(pre_send)?;
                finish(starting).map_err(|error| (error, true))?;
                (true, "started", None)
            }
            StateAction::Restart => {
                let shutdown = crate::workspace::stop_locked_tracked(node, record, &lock)
                    .map_err(|failure| (failure.error, failure.sent_or_stopped))?;
                let starting = crate::workspace::start(node, kernel, record, lock)
                    .map_err(|error| (error, true))?;
                finish(starting).map_err(|error| (error, true))?;
                (true, "restarted", Some(shutdown))
            }
        };
        let state = Self::workspace_state(node, record)
            .map_err(|error| (error, action == StateAction::Stop))?;
        if action == StateAction::Stop && state.status != "Stopped" {
            return Err((
                crate::workspace::refused("the workspace is still running"),
                true,
            ));
        }
        let mut message = format!(
            "workspace {} is {}",
            record.name,
            state.status.to_ascii_lowercase()
        );
        match shutdown {
            Some(StopOutcome::Firecracker) => {
                message.push_str(" after using the Firecracker shutdown fallback");
            }
            Some(StopOutcome::Killed) => {
                message.push_str(" after a forced shutdown (Firecracker received SIGKILL)");
            }
            _ => {}
        }
        Ok(Done {
            state,
            changed,
            outcome,
            message,
        })
    }

    /// The state writer for this call: the configured family, and the tenant projects as they are now.
    fn changer(&self) -> StateChanger {
        self.tenants
            .as_ref()
            .and_then(|tenants| tenants.snapshot().ok())
            .and_then(|projects| {
                self.changer
                    .with_tenants(projects.iter().map(String::as_str))
                    .ok()
            })
            .unwrap_or_else(|| self.changer.clone())
    }

    /// The same lifecycle with what follows a start or a restart. Without one, nothing follows.
    pub fn with_after_start(mut self, after_start: AfterStart) -> InstanceLifecycle {
        self.after_start = Some(after_start);
        self
    }

    /// The same lifecycle with what follows an instance seen stopped. Without one, nothing follows.
    pub fn with_after_stop(mut self, after_stop: AfterStop) -> InstanceLifecycle {
        self.after_stop = Some(after_stop);
        self
    }

    /// The same lifecycle over another state writer, so a test can shorten its deadline.
    pub fn with_changer(mut self, changer: StateChanger) -> InstanceLifecycle {
        self.changer = changer;
        self
    }

    /// Reads the instance and checks that it is Arca's: in the kernel's project family, and a kernel object by its own
    /// config at the current retained set. Anything else is refused in plain words.
    pub fn target(&self, project: &str, instance: &str) -> Result<InstanceState, CallError> {
        if let Some(record) = self.workspace_record(project, instance)? {
            let (node, _) = self.workspace.as_ref().expect("workspace record");
            crate::workspace::import::check_lifecycle(node, &record)?;
            if record.backend.is_some() {
                return Self::workspace_state(node, &record);
            }
        }
        if !self.changer().allows(project) {
            return Err(not_arca(
                project,
                instance,
                "its project is outside the kernel's project family",
            ));
        }
        let state = self
            .changer()
            .read(project, instance)
            .map_err(|error| match error {
                IncusError::Status { code: 404, .. } => refused(
                    "InstanceUnknown",
                    format!("no instance named {instance} exists in project {project}"),
                ),
                IncusError::Refused(why) => refused(
                    "InstanceUnknown",
                    format!("the instance {instance} in project {project} was not read: {why}"),
                ),
                other => refused(
                    "InstanceUnknown",
                    format!(
                        "the instance {instance} in project {project} could not be read: {other}"
                    ),
                ),
            })?;
        // A function's instance is the kernel's to start and stop, one run at a time, with each run in the run log.
        // No verb of this module touches it, whoever asks.
        if state
            .own_config
            .get(crate::service::FUNCTION_KEY)
            .map(String::as_str)
            == Some("true")
        {
            return Err(refused(
                "InstanceIsFunction",
                format!(
                    "the instance {instance} in project {project} is a function's: Arca starts it for each run and stops it itself. function_run runs it now, function_runs shows its runs, and function_remove removes it"
                ),
            ));
        }
        let retained = (self.retained)().map_err(|_| {
            refused(
                "InstanceUnknown",
                "the kernel's retained set could not be read, so the instance's owner is unknown",
            )
        })?;
        let object = ObjectRef {
            kind: IncusKind::Instance,
            project: state.project.clone(),
            parent: None,
            name: state.name.clone(),
            uuid: state.uuid.clone(),
        };
        match classify_object(&object, &state.own_config, &retained) {
            OwnerClass::Kernel { .. } => Ok(state),
            OwnerClass::Droidd => Err(not_arca(project, instance, "it is droidd's")),
            OwnerClass::Foreign => Err(not_arca(project, instance, "it carries no mark of Arca's")),
            OwnerClass::Contested => Err(not_arca(
                project,
                instance,
                "both droidd and Arca mark it, so nobody writes it",
            )),
            OwnerClass::Retained { .. } => Err(not_arca(
                project,
                instance,
                "its delete plan was declined, so Arca leaves it alone for good",
            )),
        }
    }

    /// Runs one action for the caller `token`, journalled before and after. `proposal` is the approved proposal whose
    /// grant the call consumed, when it consumed one. Returns the verb's result.
    pub fn run(
        &self,
        action: StateAction,
        project: &str,
        instance: &str,
        token: &str,
        proposal: Option<&str>,
        now_ms: u64,
    ) -> Result<Value, CallError> {
        // An owner's start, stop or restart of one of the node's container services is made under the service's power
        // lock ([`crate::handlers::service_update::power_lock`]), taken before the write gate (the one order): it lands
        // wholly before or after a key change's write and restart, a boot-only retry's stop, `/run` emptying and start,
        // a rebuild's stop and start, and a rollback's decision and start. A stop takes off any start a retry left to
        // make ([`crate::boot_unsettled::resume_live`]) first, and nothing is sent when that cannot be done, and it is
        // counted, so a rollback after it never starts the service again. A start or restart that ends well is counted
        // too: the owner's latest word is what a rollback honours ([`crate::handlers::service_update::owner_acted`]).
        // A stop is refused while a start, stop, restart or rebuild an update or a reconfigure sent may still be running
        // in Incus ([`crate::boot_unsettled::op_pending`]): it would be told as done while that operation may still
        // start the service after it. A Firecracker workspace's start or restart takes no power lock: its readiness wait
        // never holds one. Its backend is read once: a cutover meanwhile is refused below, never waited for under a
        // power lock taken for the backend it had.
        let began = std::time::Instant::now();
        let sampled = self.workspace_record(project, instance)?;
        let firecracker = action != StateAction::Stop
            && sampled
                .as_ref()
                .is_some_and(|record| record.backend.is_some());
        let service = if firecracker {
            None
        } else {
            self.service_entry(project, instance)?
        };
        let power = service
            .as_ref()
            .map(|svc| crate::handlers::service_update::power_lock(&svc.node, &svc.entry));
        let mut held_power = power
            .as_ref()
            .map(|lock| lock.lock().unwrap_or_else(PoisonError::into_inner));
        if let Some(initial) = &service {
            let current = self.service_entry(project, instance)?;
            if !current
                .as_ref()
                .is_some_and(|now| now.same_incarnation(initial))
            {
                return Err(changed_refusal(
                    &format!("the instance {instance} in project {project}"),
                    "the service was removed or replaced since it was selected",
                ));
            }
        }
        let writes = if sampled.is_some() {
            let (_, kernel) = self.workspace.as_ref().expect("workspace record");
            Some(
                kernel
                    .lock()
                    .map_err(|_| refused("InstanceUnknown", "could not read the service record"))?
                    .write_gate(),
            )
        } else {
            None
        };
        let take_write = || {
            writes
                .as_ref()
                .map(|gate| gate.lock().unwrap_or_else(PoisonError::into_inner))
        };
        let mut write = take_write();
        let workspace = if writes.is_some() {
            let record = self
                .workspace_record(project, instance)?
                .ok_or_else(|| refused("InstanceUnknown", "the workspace was removed"))?;
            let (node, _) = self.workspace.as_ref().expect("workspace record");
            crate::workspace::import::check_lifecycle(node, &record)?;
            // Moved to or from a Firecracker backend since it was read: the power lock was taken (or not) for the
            // backend it had, so nothing is sent.
            if action != StateAction::Stop && record.backend.is_some() != firecracker {
                return Err(refused(
                    "InstanceStateUnavailable",
                    "the workspace moved to another backend while the action began, so nothing was sent: ask again",
                ));
            }
            record.backend.is_some().then_some(record)
        } else {
            None
        };
        let workspace_lock = workspace
            .as_ref()
            .map(|record| {
                let (node, _) = self.workspace.as_ref().expect("workspace record");
                crate::workspace::start_lock(node, record)
            })
            .transpose()?;
        if let Some(record) = &workspace
            && action == StateAction::Stop
            && let Some(svc) = &service
        {
            let ws_owner_id = workspace_stop_owner_id(record);
            let has_open_workspace_stop = matches!(
                self.workspace_intent(record),
                Ok(WorkspaceIntent {
                    pending: Some((StateAction::Stop, _)),
                    ..
                })
            );
            if has_open_workspace_stop
                && crate::boot_unsettled::is_workspace_stop_owned(
                    &svc.node,
                    &svc.entry,
                    ws_owner_id,
                )
                && self.can_retire_workspace_stop_in_flight(record, &[])
            {
                // A prior workspace Stop left its own durably stamped temporary `InFlight` marker
                // stranded after failing to clear `service-op-pending.json` (its `begin` row is
                // still open in `instance-actions.jsonl`, we hold the workspace lock, and Incus has
                // no pending operations or unfinished start/restart). Keep `InFlight` on disk until
                // this Stop completes cleanly, then retire it to `PendingOp::None`.
            } else {
                self.nothing_pending(
                    &svc.node,
                    &svc.entry,
                    project,
                    instance,
                    None,
                    svc.created,
                    None,
                    now_ms,
                    action,
                )?;
            }
        }
        let take_lifecycle = || self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let mut last = take_lifecycle();
        *last += 1;
        let id = format!("ia-{now_ms}-{}", *last);
        let mut lifecycle = Some(last);
        self.append(&json!({
            "kind": "begin",
            "id": id,
            "at_ms": now_ms,
            "token_id": token,
            "proposal": proposal,
            "action": action.as_str(),
            "project": project,
            "tenant": arca_kernel::ownership::tenant_of_project(project),
            "instance": instance,
            "workspace_id": workspace.as_ref().and_then(|record| record.id.as_deref()),
        }))
        .map_err(|_| {
            refused(
                "InstanceJournalUnavailable",
                "the instance action journal could not be written, so nothing was changed",
            )
        })?;
        // For Firecracker workspaces, unconditionally verify trusted boot state and writable+syncable `state_dir`
        // BEFORE invoking the workspace helper (even when `resume` is empty or the boot record is absent), while
        // keeping any owed `resume` UUID intact until a shutdown is actually about to be sent or stopped is confirmed.
        if workspace.is_some()
            && action == StateAction::Stop
            && let Some(svc) = &service
            && crate::boot_unsettled::preflight_stop(&svc.node).is_err()
        {
            let end = json!({
                "kind": "end",
                "id": id,
                "outcome": "refused",
                "code": "InstanceStateUnavailable",
                "uuid": null,
                "status": null,
            });
            if self.append(&end).is_err() {
                eprintln!("arca: the end of instance action {id} was not journalled");
            }
            return Err(refused(
                "InstanceStateUnavailable",
                "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written), so nothing was sent",
            ));
        }
        let mut leave_journal_open = false;
        let outcome = if let (Some(record), Some(lock)) = (&workspace, workspace_lock) {
            let (node, kernel) = self.workspace.as_ref().expect("workspace record");
            let ws_owner_id = workspace_stop_owner_id(record).to_string();
            let mut taken_workspace_resume: Option<String> = None;
            let mut took_workspace_resume = false;
            let mut workspace_pre_pending: Option<crate::boot_unsettled::WorkspaceStopPending> =
                None;
            let mut workspace_state_unavailable: Option<String> = None;
            let ws_result = Self::workspace_action(
                node,
                kernel,
                action,
                record,
                lock,
                || {
                    if action == StateAction::Stop
                        && let Some(svc) = &service
                    {
                        let before = match crate::boot_unsettled::begin_workspace_stop_pending(
                            &svc.node,
                            &svc.entry,
                            &ws_owner_id,
                        ) {
                            Ok(before) => before,
                            Err(error) => {
                                workspace_state_unavailable = Some(format!(
                                    "Arca could not record that this service is stopped by its owner (service-op-pending.json could not be read or written: {error}), so nothing was sent"
                                ));
                                return Err(arca_runners::launcher::LaunchError(format!(
                                    "pending record unavailable: {error}"
                                )));
                            }
                        };
                        match crate::boot_unsettled::take_resume_live(&svc.node, &svc.entry) {
                            Ok(prev) => {
                                workspace_pre_pending = Some(before);
                                taken_workspace_resume = prev;
                                took_workspace_resume = true;
                                Ok(())
                            }
                            Err(err) => {
                                let restore_note = if !err.ambiguous_publication {
                                    match crate::boot_unsettled::restore_workspace_stop_pending(
                                        &svc.node, &svc.entry, &before,
                                    ) {
                                        Ok(()) => String::new(),
                                        Err(restore_err) => {
                                            leave_journal_open = true;
                                            format!(
                                                "; additionally service-op-pending.json could not be restored ({restore_err})"
                                            )
                                        }
                                    }
                                } else {
                                    leave_journal_open = true;
                                    String::new()
                                };
                                workspace_state_unavailable = Some(format!(
                                    "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written: {err}){restore_note}, so nothing was sent"
                                ));
                                Err(arca_runners::launcher::LaunchError(format!(
                                    "boot record unavailable: {err}"
                                )))
                            }
                        }
                    } else {
                        Ok(())
                    }
                },
                |starting| {
                    // The guest accepted the start. Only this workspace stays locked.
                    drop(lifecycle.take());
                    drop(write.take());
                    let ready = starting.wait();
                    write = take_write();
                    lifecycle = Some(take_lifecycle());
                    starting.finish(kernel, record, ready)
                },
            );
            let ws_result = if let Some(reason) = workspace_state_unavailable {
                Err((refused("InstanceStateUnavailable", reason), false))
            } else if action == StateAction::Stop
                && let Some(svc) = &service
            {
                match ws_result {
                    Ok(done) => {
                        let mut boot_err: Option<String> = None;
                        if !took_workspace_resume {
                            match crate::boot_unsettled::begin_workspace_stop_pending(
                                &svc.node,
                                &svc.entry,
                                &ws_owner_id,
                            ) {
                                Ok(before) => {
                                    match crate::boot_unsettled::take_resume_live(
                                        &svc.node, &svc.entry,
                                    ) {
                                        Ok(_) => workspace_pre_pending = Some(before),
                                        Err(err) => {
                                            let restore_note = if !err.ambiguous_publication {
                                                crate::boot_unsettled::restore_workspace_stop_pending(
                                                    &svc.node, &svc.entry, &before,
                                                )
                                                .err()
                                                .map(|restore_err| {
                                                    format!(
                                                        "; additionally service-op-pending.json could not be restored ({restore_err})"
                                                    )
                                                })
                                                .unwrap_or_default()
                                            } else {
                                                String::new()
                                            };
                                            boot_err = Some(format!(
                                                "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written: {err}){restore_note}"
                                            ));
                                        }
                                    }
                                }
                                Err(pending_err) => {
                                    boot_err = Some(format!(
                                        "Arca could not record that this service is stopped by its owner (service-op-pending.json could not be read or written: {pending_err})"
                                    ));
                                }
                            }
                        }
                        if let Some(reason) = boot_err {
                            leave_journal_open = true;
                            Err((refused("InstanceStateUnavailable", reason), true))
                        } else if let Some(before) = workspace_pre_pending.take() {
                            let can_retire = self.can_retire_workspace_stop_in_flight(record, &[]);
                            match crate::boot_unsettled::retire_workspace_stop_pending(
                                &svc.node, &svc.entry, &before, can_retire,
                            ) {
                                Ok(crate::boot_unsettled::WorkspaceStopRetire::Done) => {
                                    crate::handlers::service_update::owner_acted(
                                        &svc.node,
                                        &svc.entry,
                                        crate::handlers::service_update::OwnerPower::Stop,
                                    );
                                    Ok(done)
                                }
                                Ok(crate::boot_unsettled::WorkspaceStopRetire::Deferred) => {
                                    crate::handlers::service_update::owner_acted(
                                        &svc.node,
                                        &svc.entry,
                                        crate::handlers::service_update::OwnerPower::Stop,
                                    );
                                    leave_journal_open = true;
                                    Err((
                                        refused(
                                            "InstanceStateUnavailable",
                                            "the workspace stopped, but another Incus operation or unfinished start/restart is active, so Arca kept this stop's temporary service-op-pending.json marker; retry stop or workspace recovery once idle",
                                        ),
                                        true,
                                    ))
                                }
                                Err(pending_err) => {
                                    crate::handlers::service_update::owner_acted(
                                        &svc.node,
                                        &svc.entry,
                                        crate::handlers::service_update::OwnerPower::Stop,
                                    );
                                    leave_journal_open = true;
                                    Err((
                                        refused(
                                            "InstanceStateUnavailable",
                                            format!(
                                                "the workspace stopped, but Arca could not update service-op-pending.json ({pending_err}); retry stop or workspace recovery once storage recovers"
                                            ),
                                        ),
                                        true,
                                    ))
                                }
                            }
                        } else {
                            crate::handlers::service_update::owner_acted(
                                &svc.node,
                                &svc.entry,
                                crate::handlers::service_update::OwnerPower::Stop,
                            );
                            Ok(done)
                        }
                    }
                    Err((error, true)) => {
                        let mut storage_error: Option<String> = None;
                        if !took_workspace_resume {
                            match crate::boot_unsettled::begin_workspace_stop_pending(
                                &svc.node,
                                &svc.entry,
                                &ws_owner_id,
                            ) {
                                Ok(before) => {
                                    match crate::boot_unsettled::take_resume_live(
                                        &svc.node, &svc.entry,
                                    ) {
                                        Ok(_) => {
                                            if let Err(pending_err) =
                                                crate::boot_unsettled::restore_workspace_stop_pending(
                                                    &svc.node, &svc.entry, &before,
                                                )
                                            {
                                                leave_journal_open = true;
                                                storage_error = Some(format!(
                                                    "Arca could not restore service-op-pending.json ({pending_err}); retry stop or workspace recovery once storage recovers"
                                                ));
                                            }
                                        }
                                        Err(err) => {
                                            leave_journal_open = true;
                                            let restore_note = if !err.ambiguous_publication {
                                                crate::boot_unsettled::restore_workspace_stop_pending(
                                                    &svc.node, &svc.entry, &before,
                                                )
                                                .err()
                                                .map(|restore_err| {
                                                    format!(
                                                        " and could not restore service-op-pending.json ({restore_err})"
                                                    )
                                                })
                                                .unwrap_or_default()
                                            } else {
                                                String::new()
                                            };
                                            storage_error = Some(format!(
                                                "Arca could not update the boot record ({err}){restore_note}; retry stop or workspace recovery once storage recovers"
                                            ));
                                        }
                                    }
                                }
                                Err(pending_err) => {
                                    leave_journal_open = true;
                                    storage_error = Some(format!(
                                        "Arca could not read or write service-op-pending.json ({pending_err}); retry stop or workspace recovery once storage recovers"
                                    ));
                                }
                            }
                        } else if let Some(before) = workspace_pre_pending.take()
                            && let Err(pending_err) =
                                crate::boot_unsettled::restore_workspace_stop_pending(
                                    &svc.node, &svc.entry, &before,
                                )
                        {
                            leave_journal_open = true;
                            storage_error = Some(format!(
                                "Arca could not restore service-op-pending.json ({pending_err}); retry stop or workspace recovery once storage recovers"
                            ));
                        }
                        crate::handlers::service_update::owner_acted(
                            &svc.node,
                            &svc.entry,
                            crate::handlers::service_update::OwnerPower::Stop,
                        );
                        if let Some(storage_msg) = storage_error {
                            Err((
                                refused(
                                    "InstanceStateUnavailable",
                                    format!(
                                        "{}; additionally {storage_msg}",
                                        call_error_detail(&error)
                                    ),
                                ),
                                true,
                            ))
                        } else {
                            Err((error, true))
                        }
                    }
                    Err((error, false)) => {
                        if took_workspace_resume {
                            if let Some(prev_uuid) = taken_workspace_resume.as_deref()
                                && let Err(boot_err) = crate::boot_unsettled::set_resume_live(
                                    &svc.node,
                                    &svc.entry,
                                    Some(prev_uuid),
                                )
                            {
                                // Keep `PendingOp::InFlight` on disk so settlement stays fail-closed.
                                leave_journal_open = true;
                                Err((
                                    refused(
                                        "InstanceStateUnavailable",
                                        format!(
                                            "{}; additionally the unsent workspace stop could not restore its boot record ({boot_err}), so whether a start is owed could not be restored on disk",
                                            call_error_detail(&error)
                                        ),
                                    ),
                                    false,
                                ))
                            } else if let Some(before) = workspace_pre_pending.take()
                                && let Err(pending_err) =
                                    crate::boot_unsettled::restore_workspace_stop_pending(
                                        &svc.node, &svc.entry, &before,
                                    )
                            {
                                leave_journal_open = true;
                                Err((
                                    refused(
                                        "InstanceStateUnavailable",
                                        format!(
                                            "{}; additionally the unsent workspace stop could not restore service-op-pending.json on disk ({pending_err}); check service-op-pending.json before retrying",
                                            call_error_detail(&error)
                                        ),
                                    ),
                                    false,
                                ))
                            } else {
                                Err((error, false))
                            }
                        } else {
                            Err((error, false))
                        }
                    }
                }
            } else {
                ws_result
            };
            ws_result.map_err(|(refusal, _)| Stopped {
                refusal: Box::new(refusal),
                uuid: None,
                was: None,
                open: None,
            })
        } else {
            self.act(
                action,
                project,
                instance,
                &id,
                service.as_ref(),
                now_ms,
                began,
            )
        };
        // Seen stopped, or stopped and started again by Incus: nothing left running in it runs any more. A restart that
        // left it stopped and was followed by a start saw it stopped too. A restart whose end is not known yet (end word
        // `unknown`, code InstanceRestartUnknown) is an error and clears nothing.
        if let (Ok(done), Some(after_stop)) = (&outcome, &self.after_stop)
            && matches!(
                done.outcome,
                "stopped"
                    | "already_stopped"
                    | "started"
                    | "started_from_stopped"
                    | "restarted"
                    | "started_after_restart"
                    | "running_after_restart"
            )
        {
            after_stop(&done.state.name, done.state.uuid.as_deref());
        }
        let end = match &outcome {
            Ok(done) => json!({
                "kind": "end",
                "id": id,
                "outcome": done.outcome,
                "code": null,
                "uuid": done.state.uuid,
                "status": done.state.status,
            }),
            Err(stopped) => json!({
                "kind": "end",
                "id": id,
                "outcome": match &*stopped.refusal {
                    CallError::Refused { code, .. } if code == RESTART_UNKNOWN => "unknown",
                    CallError::Refused { code, .. } if code.ends_with("Failed") => "failed",
                    _ => "refused",
                },
                "code": match &*stopped.refusal {
                    CallError::Refused { code, .. } | CallError::RefusedWith { code, .. } => {
                        code.as_str()
                    }
                    CallError::Invalid(_) => "Invalid",
                    _ => "Internal",
                },
                "uuid": stopped.uuid,
                "status": stopped.was,
            }),
        };
        if !leave_journal_open && self.append(&end).is_err() {
            eprintln!("arca: the end of instance action {id} was not journalled");
        }
        // An owner's start or restart that ended well is the owner's latest word, counted under the power lock: a
        // rollback that finds it honours it. One that left the service live owes no start a recovery left to make any
        // more: the service runs as its owner asked, and no later retry starts it on that record. One that could not be
        // taken off stays bound to this instance, which runs, and the answer says so: never a clean cancellation.
        let mut not_cancelled = false;
        if action != StateAction::Stop
            && let (Ok(done), Some(svc)) = (&outcome, &service)
            && svc.matches_incarnation(&done.state)
        {
            crate::handlers::service_update::owner_acted(
                &svc.node,
                &svc.entry,
                crate::handlers::service_update::OwnerPower::Start,
            );
            not_cancelled = done.state.is_live()
                && crate::boot_unsettled::set_resume_live(&svc.node, &svc.entry, None).is_err();
        }
        // The gate is not held while a guest is waited for: another instance's action need not wait for it.
        drop(lifecycle);
        drop(write);
        drop(held_power.take());
        let mut done = match outcome {
            Ok(done) => done,
            Err(stopped) => return Err(*stopped.refusal),
        };
        if workspace.is_none()
            && action != StateAction::Stop
            // A guest that says it is ready (`Ready`) runs: its secrets are written as for one `Running`.
            && done.state.is_live()
            && let Some(after_start) = &self.after_start
        {
            let followed = after_start(project, instance);
            // The journal names the secrets written, or that they were not. It never holds a value or a reason.
            if !matches!(followed, Ok(None)) {
                let row = json!({
                    "kind": "guest_secrets",
                    "id": id,
                    "outcome": if followed.is_ok() { "written" } else { "failed" },
                    "secrets": followed.as_ref().ok().and_then(Option::as_ref),
                });
                if self.append(&row).is_err() {
                    eprintln!("arca: the secrets of instance action {id} were not journalled");
                }
            }
            match followed {
                Ok(None) => {}
                Ok(Some(names)) => {
                    done.message = format!(
                        "{}. {}",
                        done.message,
                        crate::guest_secrets::written_words(&names)
                    );
                }
                Err(not_written) => {
                    // What to do next is said once, and only what is true: asking again helps when the guest was
                    // not ready, and changes nothing when something has to be put right first.
                    let next = if not_written.retry {
                        "Run instance_start for it again to write them; that never restarts it"
                    } else {
                        "Running instance_start again changes nothing until that is put right"
                    };
                    // A start a recovery left to make that could not be taken off is told too, and first: it is the
                    // failure that can still change the service's power, so a secrets failure never hides it.
                    if not_cancelled {
                        return Err(refused(
                            "InstanceStateUnavailable",
                            format!(
                                "{}. It is running, but Arca could not take off the start a recovery left to make of it (its boot record could not be read or written), so that start was not cancelled: a later retry may still start it after it stops. Once the boot record reads again (docs/OPERATING.md says how), instance_start takes it off without restarting it. Its secrets were not written into the guest either: {}. {next}",
                                done.message, not_written.why
                            ),
                        ));
                    }
                    return Err(refused(
                        "InstanceSecretsNotWritten",
                        format!(
                            "{}. It is running, but its secrets were not written into the guest: {}. {next}",
                            done.message, not_written.why
                        ),
                    ));
                }
            }
        }
        if not_cancelled {
            return Err(refused(
                "InstanceStateUnavailable",
                format!(
                    "{}. It is {} now, but Arca could not take off the start a recovery left to make of it (its boot record could not be read or written), so that start was not cancelled: a later retry may still start it after it stops. Once the boot record reads again (docs/OPERATING.md says how), instance_start takes it off without restarting it",
                    done.message,
                    shown_status(&done.state.status)
                ),
            ));
        }
        Ok(json!({
            "project": done.state.project,
            "instance": done.state.name,
            "action": action.as_str(),
            "status": done.state.status,
            "changed": done.changed,
            "message": done.message,
        }))
    }

    /// An owner's stop is refused while a start, stop, restart or rebuild sent for the service `id` (an update's, a
    /// reconfigure's, or an owner's own start or restart whose end was not known, [`Stopped::open`]) may still be running
    /// in Incus ([`crate::boot_unsettled::op_pending`]), or while Incus lists any operation on the instance: a stop told
    /// as done (or the instance as already stopped, as a restart reads between its halves) while a start sent before it
    /// may still land would be reversed by it. Made under the service's power lock, before anything is taken off or
    /// sent. Nothing listed and nothing Incus lists (or a listing that cannot be read with nothing listed) lets it go on;
    /// so does Incus listing no operation on the instance when that proves the listed one ended
    /// ([`crate::boot_unsettled::PendingOp::settled_by_empty_listing`]), which takes it off. Anything else (an operation
    /// Incus lists, one in flight, one whose answer was lost too recently, a listing that cannot be read with one listed,
    /// or an entry that cannot be taken off) is refused with nothing sent.
    /// Scans the instance action journal for any unfinished `start` or `restart` `begin` record for `(project,
    /// instance)` at or after `service_created` (excluding the current action `exclude_id`).
    fn unfinished_start_begin_excluding(
        &self,
        project: &str,
        instance: &str,
        service_created: u64,
        exclude_ids: &[String],
    ) -> Result<Option<u64>, std::io::Error> {
        let mut begins: Vec<(String, u64)> = Vec::new();
        let mut ends: std::collections::HashSet<String> = std::collections::HashSet::new();
        for path in [self.rotated_journal(), self.journal.clone()] {
            let file = match File::open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for line in BufReader::new(file).lines() {
                let Ok(row) = serde_json::from_str::<Value>(&line?) else {
                    continue;
                };
                let Some(row_id) = row["id"].as_str() else {
                    continue;
                };
                if exclude_ids.iter().any(|excluded| excluded == row_id) {
                    continue;
                }
                match row["kind"].as_str() {
                    Some("begin")
                        if row["project"] == project
                            && row["instance"] == instance
                            && matches!(row["action"].as_str(), Some("start" | "restart"))
                            && row["at_ms"]
                                .as_u64()
                                .is_some_and(|at| at >= service_created) =>
                    {
                        if let Some(at_ms) = row["at_ms"].as_u64() {
                            begins.push((row_id.to_owned(), at_ms));
                        }
                    }
                    Some("end") => {
                        ends.insert(row_id.to_owned());
                    }
                    _ => {}
                }
            }
        }
        Ok(begins
            .into_iter()
            .filter(|(row_id, _)| !ends.contains(row_id))
            .map(|(_, at_ms)| at_ms)
            .max())
    }

    fn unfinished_start_begin(
        &self,
        project: &str,
        instance: &str,
        service_created: u64,
        exclude_id: Option<&str>,
    ) -> Result<Option<u64>, std::io::Error> {
        let excluded: Vec<String> = exclude_id.into_iter().map(str::to_owned).collect();
        self.unfinished_start_begin_excluding(project, instance, service_created, &excluded)
    }

    fn can_retire_workspace_stop_in_flight(
        &self,
        record: &crate::service::ServiceConfig,
        exclude_ids: &[String],
    ) -> bool {
        self.changer()
            .operations_on(&record.project, &record.instance)
            .is_ok_and(|ops| ops.is_empty())
            && matches!(
                self.unfinished_start_begin_excluding(
                    &record.project,
                    &record.instance,
                    record.created,
                    exclude_ids
                ),
                Ok(None)
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn nothing_pending(
        &self,
        node: &crate::config::NodeConfig,
        id: &arca_kernel::desired::EntryId,
        project: &str,
        instance: &str,
        live_uuid: Option<&str>,
        service_created: u64,
        exclude_id: Option<&str>,
        now_ms: u64,
        action: StateAction,
    ) -> Result<(), CallError> {
        use crate::boot_unsettled::PendingOp;
        let (pending, pending_uuid) = crate::boot_unsettled::op_pending_entry(node, id);
        let stale_in_flight = crate::boot_unsettled::is_stale_incarnation_in_flight(
            pending,
            pending_uuid.as_deref(),
            live_uuid,
        );
        let unfinished_begin =
            self.unfinished_start_begin(project, instance, service_created, exclude_id);
        let has_unfinished_begin = !matches!(unfinished_begin, Ok(None));
        let busy = |why: &str| {
            let reason = if action == StateAction::Stop {
                format!(
                    "a start, stop, restart or rebuild an update or a reconfigure sent for this service may still be running in Incus ({why}), so it could still start the service after a stop: nothing was sent. Ask again once it has ended"
                )
            } else {
                format!(
                    "an earlier start, stop, restart or rebuild sent for this service may still be running in Incus ({why}), so nothing was sent over it. Ask again once it has ended"
                )
            };
            refused("InstanceStateUnavailable", reason)
        };
        match self.changer().operations_on(project, instance) {
            // An operation Incus runs on the instance (a start or restart an earlier call sent among them, listed here or
            // not) may still start the service after the stop.
            Ok(running) if !running.is_empty() => {
                Err(busy("Incus lists an operation on its instance"))
            }
            // Nothing listed and nothing Incus lists: check unfinished start/restart begin-journal records too.
            Ok(_) if pending == PendingOp::None => match unfinished_begin {
                Ok(None) => Ok(()),
                Ok(Some(at_ms))
                    if now_ms >= at_ms.saturating_add(crate::boot_unsettled::UNACKED_SETTLE_MS) =>
                {
                    Ok(())
                }
                Ok(Some(_)) => Err(busy(&format!(
                    "an earlier start or restart recorded in the instance action journal did not finish, and Incus listing no operation is believed only {} s after it began",
                    crate::boot_unsettled::UNACKED_SETTLE_MS / 1000
                ))),
                Err(_) => Err(busy("the instance action journal could not be read")),
            },
            Ok(_) if stale_in_flight || pending.settled_by_empty_listing(now_ms) => {
                match unfinished_begin {
                    Ok(Some(at_ms))
                        if now_ms
                            < at_ms.saturating_add(crate::boot_unsettled::UNACKED_SETTLE_MS) =>
                    {
                        return Err(busy(&format!(
                            "an earlier start or restart recorded in the instance action journal did not finish, and Incus listing no operation is believed only {} s after it began",
                            crate::boot_unsettled::UNACKED_SETTLE_MS / 1000
                        )));
                    }
                    Err(_) => {
                        return Err(busy("the instance action journal could not be read"));
                    }
                    _ => {}
                }
                crate::boot_unsettled::set_op_pending_for(node, id, PendingOp::None, None)
                    .map(|_| ())
                    .map_err(|_| {
                        busy("it has ended, but Arca could not take it off service-op-pending.json")
                    })
            }
            Ok(_) if pending == PendingOp::InFlight => Err(busy(
                "it was being sent and no answer to it was recorded; docs/OPERATING.md says how to take it off once Incus is confirmed idle",
            )),
            Ok(_) => Err(busy(&format!(
                "its answer was lost, and Incus listing no operation is believed only {} s after that",
                crate::boot_unsettled::UNACKED_SETTLE_MS / 1000
            ))),
            // Nothing listed and no unfinished begin-journal record: an unreadable listing is no reason to refuse.
            Err(_) if pending == PendingOp::None && !has_unfinished_begin => Ok(()),
            Err(_) => Err(busy("Incus's operations could not be read")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn act(
        &self,
        action: StateAction,
        project: &str,
        instance: &str,
        id: &str,
        service: Option<&ServiceEntry>,
        now_ms: u64,
        began: std::time::Instant,
    ) -> Result<Done, Stopped> {
        let seen = self.target(project, instance).map_err(|refusal| Stopped {
            refusal: Box::new(refusal),
            uuid: None,
            was: None,
            open: None,
        })?;
        let named = format!("the instance {instance} in project {project}");
        let stop_refused = |refusal: CallError| Stopped {
            refusal: Box::new(refusal),
            uuid: seen.uuid.clone(),
            was: Some(seen.status.clone()),
            open: None,
        };
        // Bind EVERY service power action (including already-running Start and already-stopped Stop) strictly to the
        // recorded service incarnation (kernel/import UUID & kind) before performing any action or bookkeeping.
        if let Some(svc) = service
            && !svc.matches_incarnation(&seen)
        {
            return Err(stop_refused(changed_refusal(
                &named,
                "the instance under its name is not the one Arca created for this service",
            )));
        }
        // `Ready` is a running guest that says it is ready: it is taken as `Running` throughout.
        let (send, changed_words, outcome) = match (action, seen.status.as_str()) {
            (StateAction::Start, "Running" | "Ready") => {
                return Ok(Done {
                    message: format!("{named} is already running; nothing was started"),
                    state: seen,
                    changed: false,
                    outcome: "already_running",
                });
            }
            (StateAction::Stop, "Stopped") => {
                if let Some(svc) = service {
                    self.nothing_pending(
                        &svc.node,
                        &svc.entry,
                        project,
                        instance,
                        seen.uuid.as_deref(),
                        svc.created,
                        Some(id),
                        now_ms,
                        action,
                    )
                    .map_err(&stop_refused)?;
                    let before = crate::boot_unsettled::begin_op_pending(
                        &svc.node,
                        &svc.entry,
                        seen.uuid.as_deref(),
                    )
                    .map_err(|_| {
                        stop_refused(refused(
                            "InstanceStateUnavailable",
                            format!(
                                "Arca could not record that a stop of {named} is in flight (service-op-pending.json could not be read or written), so nothing was sent"
                            ),
                        ))
                    })?;
                    if let Err(err) = crate::boot_unsettled::take_resume_live(&svc.node, &svc.entry)
                    {
                        let restore_note = if !err.ambiguous_publication {
                            crate::boot_unsettled::set_op_pending_for(
                                &svc.node,
                                &svc.entry,
                                before.0,
                                before.1.as_deref(),
                            )
                            .err()
                            .map(|restore_err| {
                                format!(
                                    "; additionally service-op-pending.json could not be restored ({restore_err}), so InFlight remains on disk until reconciled"
                                )
                            })
                            .unwrap_or_default()
                        } else {
                            String::new()
                        };
                        return Err(stop_refused(refused(
                            "InstanceStateUnavailable",
                            format!(
                                "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written: {err}){restore_note}, so nothing was sent"
                            ),
                        )));
                    }
                    if crate::boot_unsettled::set_op_pending_for(
                        &svc.node,
                        &svc.entry,
                        before.0,
                        before.1.as_deref(),
                    )
                    .is_err()
                    {
                        return Err(stop_refused(refused(
                            "InstanceStateUnavailable",
                            "Arca could not update service-op-pending.json after recording the stopped state; check service-op-pending.json before retrying",
                        )));
                    }
                    crate::handlers::service_update::owner_acted(
                        &svc.node,
                        &svc.entry,
                        crate::handlers::service_update::OwnerPower::Stop,
                    );
                }
                return Ok(Done {
                    message: format!("{named} is already stopped; nothing was stopped"),
                    state: seen,
                    changed: false,
                    outcome: "already_stopped",
                });
            }
            (StateAction::Start, "Stopped") => {
                (StateAction::Start, format!("started {named}"), "started")
            }
            (StateAction::Stop, "Running" | "Ready") => {
                if let Some(svc) = service {
                    self.nothing_pending(
                        &svc.node,
                        &svc.entry,
                        project,
                        instance,
                        seen.uuid.as_deref(),
                        svc.created,
                        Some(id),
                        now_ms,
                        action,
                    )
                    .map_err(&stop_refused)?;
                    // Unconditionally verify trusted boot state and writable+syncable `state_dir` BEFORE calling
                    // Incus (even when `resume` is empty or the boot record is absent), while preserving any owed
                    // `resume` UUID on disk until the final Incus identity GET succeeds right before `PUT /state`.
                    if crate::boot_unsettled::preflight_stop(&svc.node).is_err() {
                        return Err(stop_refused(refused(
                            "InstanceStateUnavailable",
                            "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written), so nothing was sent",
                        )));
                    }
                }
                (StateAction::Stop, format!("stopped {named}"), "stopped")
            }
            (StateAction::Restart, "Running" | "Ready") => (
                StateAction::Restart,
                format!("restarted {named}"),
                "restarted",
            ),
            (StateAction::Restart, "Stopped") => (
                StateAction::Start,
                format!("{named} was stopped, so it was started"),
                "started_from_stopped",
            ),
            (_, status) => {
                return Err(Stopped {
                    refusal: Box::new(refused(
                        "InstanceStateUnsupported",
                        format!(
                            "{named} is {}; Arca starts, stops and restarts only a running or a stopped instance",
                            shown_status(status)
                        ),
                    )),
                    uuid: seen.uuid.clone(),
                    was: Some(seen.status.clone()),
                    open: None,
                });
            }
        };
        // Gate `Start`/`Restart` sends on prior pending uncertainty (never sending over or erasing an earlier
        // unsettled operation), then persist incarnation-bound `InFlight` BEFORE sending to Incus.
        // For `Stop`, `begin_op_pending` and `take_resume_live` run together in `before_send` right after the
        // writer's final identity GET confirms the bound instance and immediately before `PUT /state` is sent.
        let mut pre_pending = if send != StateAction::Stop
            && let Some(svc) = service
        {
            self.nothing_pending(
                &svc.node,
                &svc.entry,
                project,
                instance,
                svc.matches_incarnation(&seen)
                    .then_some(seen.uuid.as_deref())
                    .flatten(),
                svc.created,
                Some(id),
                now_ms,
                action,
            )
            .map_err(&stop_refused)?;
            match crate::boot_unsettled::begin_op_pending(
                &svc.node,
                &svc.entry,
                seen.uuid.as_deref(),
            ) {
                Ok(before) => Some((&svc.node, &svc.entry, before)),
                Err(_) => {
                    return Err(stop_refused(refused(
                        "InstanceStateUnavailable",
                        format!(
                            "Arca could not record that a {} of {named} is in flight (service-op-pending.json could not be read or written), so nothing was sent",
                            action.as_str()
                        ),
                    )));
                }
            }
        } else {
            None
        };
        let mut taken_resume: Option<String> = None;
        let mut took_resume = false;
        let mut stop_state_unavailable: Option<String> = None;
        let result = if send == StateAction::Restart {
            self.restart(&seen, &named, id)
        } else {
            let changed = self
                .changer()
                .change_tracked_before_send(&seen, send, |fresh| {
                    if send != StateAction::Stop {
                        return Ok(());
                    }
                    let Some(svc) = service else {
                        return Ok(());
                    };
                    let before = match crate::boot_unsettled::begin_op_pending(
                        &svc.node,
                        &svc.entry,
                        fresh.uuid.as_deref(),
                    ) {
                        Ok(before) => before,
                        Err(_) => {
                            stop_state_unavailable = Some(format!(
                                "Arca could not record that a stop of {named} is in flight (service-op-pending.json could not be read or written), so nothing was sent"
                            ));
                            return Err(IncusError::Refused(
                                "service-op-pending.json could not be written".into(),
                            ));
                        }
                    };
                    match crate::boot_unsettled::take_resume_live(&svc.node, &svc.entry) {
                        Ok(prev) => {
                            pre_pending = Some((&svc.node, &svc.entry, before));
                            taken_resume = prev;
                            took_resume = true;
                            Ok(())
                        }
                        Err(err) => {
                            let restore_note = if !err.ambiguous_publication {
                                crate::boot_unsettled::set_op_pending_for(
                                    &svc.node,
                                    &svc.entry,
                                    before.0,
                                    before.1.as_deref(),
                                )
                                .err()
                                .map(|restore_err| {
                                    format!(
                                        "; additionally service-op-pending.json could not be restored ({restore_err}), so InFlight remains on disk until reconciled"
                                    )
                                })
                                .unwrap_or_default()
                            } else {
                                String::new()
                            };
                            stop_state_unavailable = Some(if err.ambiguous_publication {
                                format!(
                                    "Arca could not confirm or restore this service's boot record on disk ({err}), so nothing was sent and service-op-pending.json stays in flight until reconciled"
                                )
                            } else {
                                format!(
                                    "Arca could not record that this service is stopped by its owner (its boot record, which may hold a start a recovery left to make, could not be read or written: {err}){restore_note}, so nothing was sent"
                                )
                            });
                            Err(IncusError::Refused(
                                "service-boot-unsettled.json could not be written".into(),
                            ))
                        }
                    }
                });
            if let Some(reason) = stop_state_unavailable {
                Err(stop_refused(refused("InstanceStateUnavailable", reason)))
            } else {
                match changed {
                    Ok(state) => {
                        if send == StateAction::Stop
                            && let Some(svc) = service
                        {
                            // Any owed start was already durably cleared before sending `stop`, so no post-reply boot
                            // record write is required and a post-reply write failure cannot reverse the stop.
                            crate::handlers::service_update::owner_acted(
                                &svc.node,
                                &svc.entry,
                                crate::handlers::service_update::OwnerPower::Stop,
                            );
                        }
                        Ok(Done {
                            state,
                            changed: true,
                            outcome,
                            message: changed_words,
                        })
                    }
                    // Confirmed-unsent failures (`!failure.sent`, including writer's final identity re-read timeout/503
                    // or recreated-instance refusal) preserve `resume` and `owner_seq` untouched; if pre-send state had
                    // already been written and restoring it fails due to storage error, surface
                    // `InstanceStateUnavailable` and keep `InFlight` pending rather than silently losing recovery info.
                    // Once sent (`failure.sent`), the pre-send durable cancellation stays, `owner_seq` advances, and
                    // uncertain Stop outcomes persist in `op_pending` across lost replies and daemon exits.
                    Err(failure) => {
                        let mut restore_failed = false;
                        if send == StateAction::Stop
                            && let Some(svc) = service
                        {
                            if failure.sent {
                                crate::handlers::service_update::owner_acted(
                                    &svc.node,
                                    &svc.entry,
                                    crate::handlers::service_update::OwnerPower::Stop,
                                );
                            } else if took_resume {
                                if let Some(prev_uuid) = taken_resume.as_deref()
                                    && crate::boot_unsettled::set_resume_live(
                                        &svc.node,
                                        &svc.entry,
                                        Some(prev_uuid),
                                    )
                                    .is_err()
                                {
                                    // Keep `PendingOp::InFlight` on disk so recovery cannot silently settle boot
                                    // without the owed start, and surface storage failure to the caller.
                                    pre_pending = None;
                                    restore_failed = true;
                                } else if let Some((node, entry, before)) = pre_pending.take()
                                    && crate::boot_unsettled::set_op_pending_for(
                                        node,
                                        entry,
                                        before.0,
                                        before.1.as_deref(),
                                    )
                                    .is_err()
                                {
                                    restore_failed = true;
                                }
                            }
                        }
                        if restore_failed {
                            Err(Stopped {
                                refusal: Box::new(refused(
                                    "InstanceStateUnavailable",
                                    format!(
                                        "{named} was not stopped (nothing was sent), and Arca could not restore its boot or pending-operation state on disk; once storage recovers, check service-op-pending.json before retrying"
                                    ),
                                )),
                                uuid: seen.uuid.clone(),
                                was: Some(seen.status.clone()),
                                open: None,
                            })
                        } else {
                            let open = if failure.unfinished.is_some() {
                                Some(OpenSend::Registered)
                            } else if failure.sent
                                && matches!(send, StateAction::Start | StateAction::Stop)
                                && crate::handlers::service_update::operation_may_run(&failure)
                            {
                                Some(OpenSend::Unanswered)
                            } else {
                                None
                            };
                            match failure.error {
                                // The writer refused before it sent the change: the instance was recreated after the owner
                                // check. Nothing was sent, so this is a refusal and not a failed change.
                                IncusError::Refused(why) => Err(Stopped {
                                    refusal: Box::new(changed_refusal(&named, &why)),
                                    uuid: seen.uuid.clone(),
                                    was: Some(seen.status.clone()),
                                    open: None,
                                }),
                                error => {
                                    // What the instance is now is read again, so the refusal says what is true and not what
                                    // was asked.
                                    let now = self
                                        .changer()
                                        .read(project, instance)
                                        .map(|state| shown_status(&state.status))
                                        .unwrap_or_else(|_| "in an unknown state".to_string());
                                    let verb = match action {
                                        StateAction::Start => "started",
                                        StateAction::Stop => "stopped",
                                        StateAction::Restart => "restarted",
                                    };
                                    let grace = if send == StateAction::Start {
                                        String::new()
                                    } else {
                                        format!(
                                            " Arca gives it {GRACE_SECONDS} seconds to shut down and forces nothing."
                                        )
                                    };
                                    Err(Stopped {
                                        refusal: Box::new(refused(
                                            match action {
                                                StateAction::Start => "InstanceStartFailed",
                                                StateAction::Stop => "InstanceStopFailed",
                                                StateAction::Restart => "InstanceRestartFailed",
                                            },
                                            format!(
                                                "{named} was not {verb}: {error}. It is {now} now.{grace}"
                                            ),
                                        )),
                                        uuid: seen.uuid.clone(),
                                        was: Some(seen.status.clone()),
                                        open,
                                    })
                                }
                            }
                        }
                    }
                }
            }
        };
        let mut result = result;
        if let Some((node, entry, before)) = pre_pending {
            match &result {
                Ok(done) => {
                    // Never clear a pre-existing pending state on completion of a later operation: restore `before`
                    // (`PendingOp::None` when nothing was pending before, or preserve prior uncertainty).
                    // If `service-op-pending.json` cannot be updated, do NOT return silent `Ok` while stranding
                    // `InFlight`: surface `InstanceStateUnavailable` so the caller knows reconciliation is needed.
                    if let Err(error) = crate::boot_unsettled::set_op_pending_for(
                        node,
                        entry,
                        before.0,
                        before.1.as_deref(),
                    ) {
                        if let Some(after_stop) = &self.after_stop {
                            after_stop(&done.state.name, done.state.uuid.as_deref());
                        }
                        if action != StateAction::Stop
                            && let Some(svc) = service
                            && svc.matches_incarnation(&done.state)
                        {
                            crate::handlers::service_update::owner_acted(
                                &svc.node,
                                &svc.entry,
                                crate::handlers::service_update::OwnerPower::Start,
                            );
                        }
                        result = Err(Stopped {
                            refusal: Box::new(refused(
                                "InstanceStateUnavailable",
                                format!(
                                    "{}, but Arca could not update service-op-pending.json ({error}); InFlight remains on disk until reconciled (docs/OPERATING.md says how)",
                                    done.message
                                ),
                            )),
                            uuid: done.state.uuid.clone(),
                            was: Some(done.state.status.clone()),
                            open: None,
                        });
                    }
                }
                Err(Stopped {
                    open: Some(open),
                    refusal,
                    uuid,
                    was,
                }) => {
                    let since_ms = now_ms.saturating_add(
                        u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
                    );
                    let pending = match open {
                        OpenSend::Registered => crate::boot_unsettled::PendingOp::Registered,
                        OpenSend::Unanswered => {
                            crate::boot_unsettled::PendingOp::Unacknowledged { since_ms }
                        }
                    };
                    if let Err(error) = crate::boot_unsettled::finish_open_op_pending(
                        node,
                        entry,
                        &before,
                        pending,
                        seen.uuid.as_deref(),
                    ) {
                        eprintln!(
                            "arca: the unfinished {} of instance action {id} could not update service-op-pending.json ({error}); pre-send InFlight stays",
                            action.as_str()
                        );
                        let updated_refusal = match refusal.as_ref() {
                            CallError::Refused { code, message } => refused(
                                code,
                                format!(
                                    "{message}; additionally Arca could not update service-op-pending.json ({error}), so pre-send InFlight remains on disk until reconciled (docs/OPERATING.md says how)"
                                ),
                            ),
                            _ => refused(
                                "InstanceStateUnavailable",
                                format!(
                                    "{}; additionally Arca could not update service-op-pending.json ({error}), so pre-send InFlight remains on disk until reconciled (docs/OPERATING.md says how)",
                                    call_error_detail(refusal)
                                ),
                            ),
                        };
                        result = Err(Stopped {
                            refusal: Box::new(updated_refusal),
                            uuid: uuid.clone(),
                            was: was.clone(),
                            open: Some(*open),
                        });
                    }
                }
                Err(Stopped {
                    open: None,
                    refusal,
                    uuid,
                    was,
                }) => {
                    if let Err(error) = crate::boot_unsettled::set_op_pending_for(
                        node,
                        entry,
                        before.0,
                        before.1.as_deref(),
                    ) {
                        result = Err(Stopped {
                            refusal: Box::new(refused(
                                "InstanceStateUnavailable",
                                format!(
                                    "{}; additionally Arca could not restore service-op-pending.json ({error}), so InFlight remains on disk until reconciled (docs/OPERATING.md says how)",
                                    call_error_detail(refusal)
                                ),
                            )),
                            uuid: uuid.clone(),
                            was: was.clone(),
                            open: None,
                        });
                    }
                }
            }
        }
        result
    }

    /// Restarts a running instance. A restart that fails once it was sent is followed by a read of the instance, and one
    /// that is stopped then is sent one plain start ([`InstanceLifecycle::start_after_restart`]). A restart Incus has not
    /// finished by the writer's deadline is waited on for half a deadline more: the instance's state means nothing while
    /// it runs, since Incus reports a restarting instance stopped until its start half comes up, and a start sent then
    /// would join that restart. One still running after that is sent nothing more.
    fn restart(&self, seen: &InstanceState, named: &str, id: &str) -> Result<Done, Stopped> {
        let changer = self.changer();
        let failure = match changer.change_tracked(seen, StateAction::Restart) {
            Ok(state) => {
                return Ok(Done {
                    state,
                    changed: true,
                    outcome: "restarted",
                    message: format!("restarted {named}"),
                });
            }
            Err(failure) => failure,
        };
        let stopped = |refusal| Stopped {
            refusal: Box::new(refusal),
            uuid: seen.uuid.clone(),
            was: Some(seen.status.clone()),
            open: None,
        };
        // The writer refused before it sent the change: nothing was sent, so this is a refusal and not a failed change.
        if let IncusError::Refused(why) = &failure.error {
            return Err(stopped(changed_refusal(named, why)));
        }
        let first = changer.deadline();
        let mut start_deadline = first;
        // The instance as read once the restart has ended, when a branch below has read it already.
        let mut read_after = None;
        let failed = match &failure.unfinished {
            None => format!("{named} was not restarted: {}", failure.error),
            Some(unfinished) => {
                start_deadline = first / 2;
                // What the first wait on the restart came to: it ran out, or it broke off with an error.
                let late = match &failure.error {
                    IncusError::Timeout => format!("Incus took longer than {}", spoken(first)),
                    error => format!("Arca's wait on the restart broke off ({error})"),
                };
                match changer.wait_unfinished(unfinished, first / 2) {
                    OperationEnd::Succeeded => {
                        // Incus finished the restart after the first wait: the instance is what the read shows. A
                        // read that fails is tried once more, so one failed read is not taken for a stopped instance.
                        let now = changer
                            .read(&seen.project, &seen.name)
                            .or_else(|_| changer.read(&seen.project, &seen.name));
                        match now {
                            // Only the instance the restart was sent to confirms it: one made under the name since says
                            // nothing of it, and gets nothing.
                            Ok(state) if state.uuid != seen.uuid || state.kind != seen.kind => {
                                return Err(stopped(refused(
                                    RESTART_UNKNOWN,
                                    format!(
                                        "{named} was restarted by Incus ({late}), but the instance under its name now is another one, made since: what became of the one restarted is not known. Arca sent nothing more and forces nothing."
                                    ),
                                )));
                            }
                            Ok(state) if state.is_live() => {
                                return Ok(Done {
                                    state,
                                    changed: true,
                                    outcome: "restarted",
                                    message: format!(
                                        "restarted {named}; {late}, and it finished after that"
                                    ),
                                });
                            }
                            Ok(_) => {
                                read_after = Some(now);
                                format!(
                                    "{named} was restarted by Incus ({late}), but it did not stay running"
                                )
                            }
                            Err(_) => {
                                read_after = Some(now);
                                format!(
                                    "{named} was restarted by Incus ({late}), but Arca could not read it after that"
                                )
                            }
                        }
                    }
                    OperationEnd::Failed(error) => {
                        format!(
                            "{named} was not restarted: {late} and then failed the restart: {error}"
                        )
                    }
                    OperationEnd::Gone => format!(
                        "{named} was not restarted: {late}, and Incus has ended the restart since without saying how"
                    ),
                    still => {
                        let why = match still {
                            OperationEnd::Unknown(error) => {
                                format!("Arca could not tell whether it has ended ({error})")
                            }
                            _ => "it is still running".to_string(),
                        };
                        let row = json!({ "kind": "restart_unfinished", "id": id });
                        if self.append(&row).is_err() {
                            eprintln!(
                                "arca: the unfinished restart of instance action {id} was not journalled"
                            );
                        }
                        return Err(Stopped {
                            open: Some(OpenSend::Registered),
                            ..stopped(refused(
                                RESTART_UNKNOWN,
                                format!(
                                    "{named} has not finished restarting: {late}, and {} after it was sent {why}. Arca sent nothing more, so it does not start the instance twice. Its state is not known until Incus ends that restart; read it again then, and run instance_start if it is stopped. Arca forces nothing.",
                                    spoken(first + first / 2)
                                ),
                            ))
                        });
                    }
                }
            }
        };
        // A request that was sent and named no operation, and that failed as anything but Incus's own refusal (no answer
        // in time, a reply lost or cut before its operation's id was read, a read-back that did not confirm it), may have
        // been taken: the restart may be running, so nothing is started. Fail-closed: only Incus's refusal has ended.
        let unanswered = failure.unfinished.is_none()
            && failure.sent
            && crate::handlers::service_update::outcome_unknown(&failure.error);
        // The restart has ended: what the instance is now is read, so the answer says what is true.
        let now = read_after.unwrap_or_else(|| changer.read(&seen.project, &seen.name));
        if !unanswered
            && let Ok(now) = &now
            && now.is_stopped()
            && now.uuid == seen.uuid
            && now.kind == seen.kind
        {
            return self.start_after_restart(seen, &failed, start_deadline, id);
        }
        let now = now
            .map(|state| shown_status(&state.status))
            .unwrap_or_else(|_| "in an unknown state".to_string());
        if unanswered {
            return Err(Stopped {
                open: Some(OpenSend::Unanswered),
                ..stopped(refused(
                    RESTART_UNKNOWN,
                    format!(
                        "{failed}; Incus may have taken the restart and still be working on it, so Arca sent nothing more. It is {now} now; read it again in a minute, and run instance_start if it is stopped. Arca forces nothing."
                    ),
                ))
            });
        }
        Err(stopped(refused(
            "InstanceRestartFailed",
            format!(
                "{failed}. It is {now} now. Arca gives it {GRACE_SECONDS} seconds to shut down and forces nothing."
            ),
        )))
    }

    /// Follows a restart that ended and left the instance stopped with one plain start, never forced, waited on for at
    /// most `deadline`. The start is journalled before it is sent, and the answer says the restart failed, why, and what
    /// the start did. `failed` says what became of the restart.
    fn start_after_restart(
        &self,
        seen: &InstanceState,
        failed: &str,
        deadline: Duration,
        id: &str,
    ) -> Result<Done, Stopped> {
        let sent = format!(
            "{failed}. It was stopped then, so Arca sent it one plain start, apart from the restart"
        );
        let row = json!({
            "kind": "separate_start",
            "id": id,
            "after": "restart",
            "status": "Stopped",
        });
        // The action itself is journalled already, and its end line names the start: an instance is not left stopped
        // because this line could not be written.
        if self.append(&row).is_err() {
            eprintln!("arca: the separate start of instance action {id} was not journalled");
        }
        let changer = self.changer().with_deadline(deadline);
        let start_error = match changer.change(seen, StateAction::Start) {
            Ok(state) => {
                return Ok(Done {
                    state,
                    changed: true,
                    outcome: "started_after_restart",
                    message: format!("{sent}, and it is running now"),
                });
            }
            Err(error) => error,
        };
        let now = changer.read(&seen.project, &seen.name);
        // Something else started it meanwhile: it runs, which is what the owner asked for.
        if let Ok(state) = now.as_ref()
            && state.is_live()
            && state.uuid == seen.uuid
            && state.kind == seen.kind
        {
            return Ok(Done {
                state: state.clone(),
                changed: true,
                outcome: "running_after_restart",
                message: format!(
                    "{sent}. The start answered: {start_error}; but it is running now"
                ),
            });
        }
        let now = now
            .map(|state| shown_status(&state.status))
            .unwrap_or_else(|_| "in an unknown state".to_string());
        Err(Stopped {
            refusal: Box::new(refused(
                "InstanceRestartFailed",
                format!(
                    "{sent}, and that start failed too: {start_error}. It is {now} now. Arca sends no other start and forces nothing; run instance_start once what stops it is put right."
                ),
            )),
            uuid: seen.uuid.clone(),
            was: Some(seen.status.clone()),
            // The separate start was sent: one whose answer was lost may still run.
            open: crate::handlers::service_update::outcome_unknown(&start_error)
                .then_some(OpenSend::Unanswered),
        })
    }

    fn rotated_journal(&self) -> PathBuf {
        self.journal.with_extension("jsonl.1")
    }

    /// Appends one line and syncs it. A journal that is not a private regular file is refused, never replaced.
    fn append(&self, row: &Value) -> std::io::Result<()> {
        match fs::symlink_metadata(&self.journal) {
            Ok(meta) if !meta.is_file() || meta.permissions().mode() & 0o777 != 0o600 => {
                return Err(std::io::Error::other(
                    "the instance action journal is not a private file",
                ));
            }
            Ok(meta) if meta.len() > MAX_JOURNAL_BYTES => {
                fs::rename(&self.journal, self.rotated_journal())?;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.journal)?;
        let mut bytes = serde_json::to_vec(row).map_err(std::io::Error::other)?;
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        file.sync_all()
    }
}

/// A wait as a sentence says it: whole seconds, or milliseconds under one second.
fn spoken(wait: Duration) -> String {
    if wait >= Duration::from_secs(1) {
        format!("{} seconds", wait.as_secs())
    } else {
        format!("{} milliseconds", wait.as_millis())
    }
}

/// A status as a sentence shows it: Incus's own word in lower case, or a plain word when it is not one.
fn shown_status(status: &str) -> String {
    if !status.is_empty() && status.len() <= 32 && status.bytes().all(|b| b.is_ascii_alphabetic()) {
        status.to_ascii_lowercase()
    } else {
        "in an unknown state".to_string()
    }
}

fn refused(code: &str, message: impl Into<String>) -> CallError {
    CallError::Refused {
        code: code.to_string(),
        message: message.into(),
    }
}

fn call_error_detail(error: &CallError) -> String {
    match error {
        CallError::Refused { message, .. }
        | CallError::UntrustedRefused { message, .. }
        | CallError::RefusedWith { message, .. }
        | CallError::Invalid(message)
        | CallError::Internal(message) => message.clone(),
        CallError::Forbidden { verb } => format!("forbidden verb {verb}"),
        CallError::Unauthenticated => "unauthenticated".to_string(),
        CallError::NotFound => "not found".to_string(),
    }
}

fn workspace_stop_owner_id(record: &crate::service::ServiceConfig) -> &str {
    record.id.as_deref().unwrap_or(record.instance.as_str())
}

/// The refusal of a change the writer did not send, because the instance is no longer the one that was checked.
fn changed_refusal(named: &str, why: &str) -> CallError {
    refused(
        "InstanceChanged",
        format!("{named} changed after it was checked ({why}); nothing was sent to it"),
    )
}

fn not_arca(project: &str, instance: &str, why: &str) -> CallError {
    refused(
        "InstanceNotArca",
        format!(
            "the instance {instance} in project {project} is not Arca's: {why}. Arca starts, stops and restarts only an instance it owns or has adopted"
        ),
    )
}

/// The refusal of a node with no state writer.
pub fn disabled() -> CallError {
    refused(
        "InstanceLifecycleDisabled",
        arca_mcp::jsonrpc::ONLY_LOOKS_NOTE,
    )
}

/// Checks a start, stop or restart proposal's instance when the proposal is made, so the owner is never shown a card for
/// an instance Arca would refuse. The action checks it again when it runs.
pub fn check_proposal(
    lifecycle: Option<&InstanceLifecycle>,
    project: &str,
    args: &Value,
) -> Result<(), CallError> {
    let lifecycle = lifecycle.ok_or_else(disabled)?;
    lifecycle.target(project, &instance_of(args)?).map(|_| ())
}

/// The Incus instance a call names: `instance`, or, inside a tenant, the instance of the service `service`
/// (`<service>-<tenant id>`). Exactly one of the two is given.
pub fn instance_of(args: &Value) -> Result<String, CallError> {
    match (
        args.get("instance").and_then(Value::as_str),
        args.get("service").and_then(Value::as_str),
        args.get("tenant").and_then(Value::as_str),
    ) {
        (Some(instance), None, _) => Ok(instance.to_string()),
        (None, Some(service), Some(tenant)) => Ok(format!("{service}-{tenant}")),
        (None, Some(_), None) => Err(CallError::Invalid(
            "service: only a call inside a tenant names a service; name the instance".to_string(),
        )),
        _ => Err(CallError::Invalid(
            "instance: name the instance, or inside a tenant its service, and not both".to_string(),
        )),
    }
}

/// The project a call's instance is in: the one `project` names, or the project of the tenant `tenant` names. With a
/// tenant the call acts in that tenant's project and in no other.
pub fn project_of(kernel: &Kernel, args: &Value) -> Result<String, CallError> {
    let Some(tenant) = args.get("tenant").and_then(Value::as_str) else {
        let project = args["project"].as_str().ok_or_else(|| {
            CallError::Invalid("project: required unless tenant names a tenant".to_string())
        })?;
        // A tenant's project is reached by naming the tenant, so the tenant's rules always apply to it: the tool
        // allowlist, and the journal line that names the tenant.
        if arca_kernel::ownership::tenant_of_project(project).is_some() {
            return Err(CallError::Invalid(
                "project: a tenant's project is named by tenant, not by project".to_string(),
            ));
        }
        return Ok(project.to_string());
    };
    let tenants: Vec<_> = kernel
        .entries()
        .iter()
        .filter(|entry| entry.plugin.0 == "arca.tenant")
        .collect();
    if tenants.is_empty() {
        return Err(refused("no_tenants", "this node has no tenants"));
    }
    let project = tenants
        .iter()
        .find(|entry| entry.id.0 == arca_kernel::ownership::tenant_entry(tenant))
        .and_then(|entry| entry.config["project"].as_str())
        .ok_or_else(|| refused("not_found", format!("tenant {tenant}: not found")))?;
    if args
        .get("project")
        .is_some_and(|named| named.as_str() != Some(project))
    {
        return Err(CallError::Invalid(
            "project: it is not the project of the tenant the call names".to_string(),
        ));
    }
    Ok(project.to_string())
}

/// `instance_start`, `instance_stop` and `instance_restart`. A start runs for a doctor. A stop and a restart take the
/// one-shot grant of an approved action proposal in `approval` and consume it before any work, so a direct call without
/// one is refused and an approval is spent once. The instance's owner is checked again here, at the moment of the write.
pub struct LifecycleHandler {
    pub action: ActionKind,
    pub kernel: Arc<Mutex<Kernel>>,
    pub clock: Clock,
    pub lifecycle: Option<Arc<InstanceLifecycle>>,
}

impl ToolHandler for LifecycleHandler {
    fn call(&self, args: Value, caller: &Caller) -> Result<Value, CallError> {
        if caller.scope < Scope::Doctor {
            return Err(CallError::Forbidden {
                verb: self.action.as_str().to_string(),
            });
        }
        let Some(lifecycle) = &self.lifecycle else {
            return Err(disabled());
        };
        let state_action = match self.action {
            ActionKind::InstanceStart => StateAction::Start,
            ActionKind::InstanceStop => StateAction::Stop,
            ActionKind::InstanceRestart => StateAction::Restart,
            _ => {
                return Err(CallError::Internal(
                    "the handler is not an instance action".to_string(),
                ));
            }
        };
        let mut bare = args;
        // Inside a tenant the three verbs need no approval, from a token whose tool allowlist names the verb: a stop
        // is reversible, and each action is journaled with the token and the tenant. Outside a tenant nothing changes:
        // a stop and a restart run only from an approved proposal.
        let in_tenant = bare.get("tenant").is_some();
        // A start takes no approval: the field is not in its schema, and stays in the call for the schema to refuse.
        let approval = if state_action == StateAction::Start {
            None
        } else {
            bare.as_object_mut()
                .and_then(|object| object.remove("approval"))
                .and_then(|value| value.as_str().map(str::to_string))
        };
        let grant = match (state_action, approval) {
            (StateAction::Start, _) if !in_tenant => None,
            (_, Some(grant)) if state_action != StateAction::Start => Some(grant),
            _ if in_tenant => {
                let verb = self.action.as_str();
                if !caller
                    .tools
                    .as_ref()
                    .is_some_and(|tools| tools.iter().any(|tool| tool == verb))
                {
                    return Err(refused(
                        "NotAllowed",
                        format!(
                            "{verb} inside a tenant is for a token whose tool allowlist names {verb}"
                        ),
                    ));
                }
                None
            }
            _ => return Err(CallError::Invalid("approval is required".to_string())),
        };
        let args = self
            .action
            .prepare(&bare, None)
            .map_err(CallError::Invalid)?;
        let mut proposal = None;
        // The kernel's lock is held for the lookup only: the instance read takes it again.
        let project = {
            let kernel = self.kernel.lock().map_err(|_| {
                CallError::Internal("the kernel could not complete the call".into())
            })?;
            project_of(&kernel, &args)
        }?;
        let instance = instance_of(&args)?;
        if let Some(grant) = grant {
            let mut kernel = self.kernel.lock().map_err(|_| {
                CallError::Internal("the kernel could not complete the call".into())
            })?;
            proposal = kernel.action_grant_id(&grant);
            if !kernel.consume_action_grant(self.action.as_str(), &args, &grant) {
                return Err(refused(
                    "NotApproved",
                    "this action runs only from an approved proposal: propose it with action_propose, and it runs once the owner approves it",
                ));
            }
        }
        lifecycle.run(
            state_action,
            &project,
            &instance,
            &caller.token_id,
            proposal.as_deref(),
            (self.clock)(),
        )
    }
}

/// The three instance verbs' handlers, keyed by verb name. `lifecycle` is `None` on a watch-only node, where every call is
/// refused.
pub fn handlers(
    kernel: Arc<Mutex<Kernel>>,
    clock: Clock,
    lifecycle: Option<Arc<InstanceLifecycle>>,
) -> Vec<(&'static str, Arc<dyn ToolHandler>)> {
    [
        ActionKind::InstanceStart,
        ActionKind::InstanceStop,
        ActionKind::InstanceRestart,
    ]
    .into_iter()
    .map(|action| {
        (
            action.as_str(),
            Arc::new(LifecycleHandler {
                action,
                kernel: Arc::clone(&kernel),
                clock: Arc::clone(&clock),
                lifecycle: lifecycle.clone(),
            }) as Arc<dyn ToolHandler>,
        )
    })
    .chain(std::iter::once((
        crate::workspace::import::VERB,
        Arc::new(crate::workspace::import::Import(lifecycle.clone())) as Arc<dyn ToolHandler>,
    )))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{NodeConfig, WorkspaceMicrovm};
    use crate::desired_store::EntryChange;
    use crate::handlers::{now_ms, service_entry};
    use crate::service::{Service, ServiceConfig};
    use arca_approval::{ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier, SshSigVerifier};
    use arca_incus::{FakeIncus, FakeState};
    use arca_kernel::identity::NodeKey;
    use arca_providers::incus::{Family, IncusProvider};
    use arca_reconcile::PluginSet;
    use arca_runners::firecracker::helper::{API_SOCKET, VSOCK_SOCKET};
    use std::io::Read as _;
    use std::os::unix::net::{UnixListener, UnixStream};

    fn workspace_fixture(
        dir: &Path,
        helper: &str,
    ) -> (FakeIncus, NodeConfig, Kernel, ServiceConfig) {
        fs::create_dir(dir).unwrap();
        let incus = FakeIncus::start(
            dir,
            FakeState {
                server: json!({}),
                projects: vec![],
                instances: vec![],
                pools: vec![],
                networks: vec![],
            },
        )
        .unwrap();
        let node = serde_json::from_value(json!({
            "stateDir": dir, "incus": {"socket": incus.socket()},
            "listen": {"unix": dir.join("arca.sock")}, "tokens": {"hashDir": dir.join("tokens")},
            "kernel": {"projects": ["arcak-svc"], "droiddProjects": []},
            "runners": {"pools": [{
                "name": "jobs", "binding": "test", "launcher": "firecracker",
                "budget": {"cpu": 2, "memory": "2GiB"},
                "classes": [{"labels": ["test"], "cpu": 2, "memory": "2GiB", "max": 1}],
                "firecracker": {"kernel": "vmlinux", "rootfs": "runner.ext4",
                    "subnet": "192.0.2.0/28", "helper": ["sh", "-c", helper, "helper", dir]}
            }]}
        }))
        .unwrap();
        let config = json!({
            "id": "svc_0123456789abcdef0123456789abcdef", "name": "workspace",
            "template": "cloud-automagik-workspace", "instance": "workspace", "project": "arcak-svc",
            "ipv4": "192.0.2.2", "gateway": "192.0.2.1", "ports": [3082], "created": 0,
            "source": {}, "pool": "pool1", "bridge": "arca-svc",
            "backend": {"type": "firecracker", "rootfs": "workspace.ext4"},
            "vm": {"rootSize": "20GiB", "settings": {"reach": "cloud"}}
        });
        let record: ServiceConfig = serde_json::from_value(config.clone()).unwrap();
        let mut plugins = PluginSet::new();
        plugins.add::<Service>().unwrap();
        let verifier = ApprovalVerifier::new(
            "node".into(),
            OwnerKeys::new(
                SshSigVerifier::new(vec![]),
                PasskeyVerifier::refusing(arca_approval::ApprovalRefusal::NoVerifier),
            ),
            FileNonces::open(&dir.join("nonces")).unwrap(),
        );
        let mut kernel = Kernel::open(
            dir,
            NodeKey::load_or_create(&dir.join("node.key")).unwrap(),
            plugins,
            verifier,
            "node".into(),
            None,
            |retained| {
                Ok(Box::new(
                    IncusProvider::new(
                        incus.socket().into(),
                        Family {
                            projects: vec!["arcak-svc".into()],
                            scratch: false,
                            droidd_projects: vec![],
                            reserved_cidrs: vec![],
                        },
                        dir.join("secrets"),
                        retained,
                    )
                    .unwrap(),
                ))
            },
            now_ms(),
        )
        .unwrap();
        kernel
            .propose(
                vec![EntryChange::Put(service_entry(
                    &record.entry_id(),
                    "arca.service",
                    config,
                ))],
                now_ms(),
            )
            .unwrap();
        (incus, node, kernel, record)
    }

    /// Round 22 (Astra HIGH #6, Firecracker Stop): when initial workspace inspection fails before any shutdown request
    /// is sent or the workspace is confirmed stopped, Stop MUST preserve BOTH the owed resume start AND `owner_seq`!
    #[test]
    fn an_owners_stop_takes_off_a_start_a_boot_only_retry_left_to_make() {
        let dir = std::env::temp_dir().join(format!("arca-resume-stop-{}", std::process::id()));
        let (incus, node, kernel, record) = workspace_fixture(&dir, "exit 1");
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        let other = arca_kernel::desired::EntryId("service-other".into());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        crate::boot_unsettled::set_resume_live(&node, &other, Some("uuid-2")).unwrap();
        assert!(crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap());
        let before_seq = crate::handlers::service_update::owner_seq(&node, &entry);
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        let err = lifecycle
            .run(
                StateAction::Stop,
                &record.project,
                &record.instance,
                "operator",
                None,
                now_ms(),
            )
            .expect_err("failed workspace inspect must return WorkspaceMicrovm");
        assert!(
            matches!(&err, CallError::Refused { code, .. } if code == "WorkspaceMicrovm"),
            "{err:?}"
        );
        let preserved = crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let kept = crate::boot_unsettled::resume_live(&node, &other, "uuid-2").unwrap();
        let after_seq = crate::handlers::service_update::owner_seq(&node, &entry);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(
            preserved,
            "pre-send inspect failure must preserve the owed start"
        );
        assert!(kept, "another service's owed start is kept");
        assert_eq!(
            after_seq, before_seq,
            "pre-send inspect failure must NOT advance owner_seq"
        );
    }

    /// Round 22 (Astra HIGH #6, Firecracker Stop): when workspace inspection confirms the workspace is already stopped,
    /// Stop clears the owed resume start and advances `owner_seq` while keeping other services' obligations intact.
    #[test]
    fn workspace_stop_clears_resume_and_advances_owner_seq_when_confirmed_stopped() {
        let dir =
            std::env::temp_dir().join(format!("arca-resume-stop-confirmed-{}", std::process::id()));
        let helper = r#"case "$2 $3" in
            'workspace inspect') printf '%s' '{"root":"/jail/root","running":false}';;
            'workspace clean') exit 0;;
            *) exit 1;;
        esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        let other = arca_kernel::desired::EntryId("service-other".into());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        crate::boot_unsettled::set_resume_live(&node, &other, Some("uuid-2")).unwrap();
        let before_seq = crate::handlers::service_update::owner_seq(&node, &entry);
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        let done = lifecycle
            .run(
                StateAction::Stop,
                &record.project,
                &record.instance,
                "operator",
                None,
                now_ms(),
            )
            .expect("confirmed stopped workspace succeeds");
        assert_eq!(done["status"], "Stopped");
        let cleared = !crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let kept = crate::boot_unsettled::resume_live(&node, &other, "uuid-2").unwrap();
        let after_seq = crate::handlers::service_update::owner_seq(&node, &entry);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(cleared, "confirmed-stopped workspace Stop clears resume");
        assert!(kept, "another service's owed start is kept");
        assert_eq!(
            after_seq,
            before_seq + 1,
            "confirmed-stopped workspace Stop advances owner_seq"
        );
    }

    /// Round 22 (Astra HIGH #6, Firecracker Stop): once shutdown is attempted/sent for a running workspace, a later
    /// cleanup failure still leaves `resume` cleared and advances `owner_seq` because the stop was already sent.
    #[test]
    fn workspace_stop_clears_resume_and_advances_owner_seq_after_sent_shutdown_fails_cleanup() {
        let dir =
            std::env::temp_dir().join(format!("arca-resume-stop-sent-fail-{}", std::process::id()));
        let helper = r#"
            dir=$1; shift
            case "$1 $2" in
                'workspace inspect')
                    if [ -f "$dir/inspected" ]; then
                        printf '{"root":"%s","running":false}' "$dir"
                    else
                        : > "$dir/inspected"
                        printf '{"root":"%s","running":true}' "$dir"
                    fi;;
                'workspace clean') exit 1;;
                *) exit 1;;
            esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        let before_seq = crate::handlers::service_update::owner_seq(&node, &entry);
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        let err = lifecycle
            .run(
                StateAction::Stop,
                &record.project,
                &record.instance,
                "operator",
                None,
                now_ms(),
            )
            .expect_err("cleanup failure after sent shutdown returns WorkspaceMicrovm");
        assert!(
            matches!(&err, CallError::Refused { code, .. } if code == "WorkspaceMicrovm"),
            "{err:?}"
        );
        let cleared = !crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let after_seq = crate::handlers::service_update::owner_seq(&node, &entry);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(
            cleared,
            "sent shutdown whose cleanup fails must keep resume cleared"
        );
        assert_eq!(
            after_seq,
            before_seq + 1,
            "sent shutdown whose cleanup fails must advance owner_seq"
        );
    }

    #[test]
    fn starting_a_running_workspace_preserves_its_boot_progress() {
        let dir = std::env::temp_dir().join(format!("arca-workspace-start-{}", std::process::id()));
        let helper = r#"case "$2 $3" in
            'workspace inspect') printf '%s' '{"root":"/jail/root","running":true}';;
            *) exit 1;;
        esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let state = dir.join("workspace-microvms").join(record.entry_id());
        fs::create_dir_all(&state).unwrap();
        let progress = state.join("progress");
        let ready = "arca-automagik-workspace: progress answers done\n";
        fs::write(&progress, ready).unwrap();

        let lock = crate::workspace::start_lock(&node, &record).unwrap();
        let answer = InstanceLifecycle::workspace_action(
            &node,
            &Mutex::new(kernel),
            StateAction::Start,
            &record,
            lock,
            || Ok(()),
            |_| panic!("a running workspace needs no start"),
        );
        let progress = fs::read_to_string(progress).unwrap();
        drop(incus);
        fs::remove_dir_all(dir).unwrap();

        assert_eq!(progress, ready);
        let done = answer.expect("a retry of a running workspace succeeds");
        assert!(!done.changed);
        assert_eq!(done.outcome, "already_running");
        assert_eq!(done.state.status, "Running");
        assert_eq!(
            done.message,
            "the instance workspace in project arcak-svc is already running; nothing was started"
        );
    }

    fn assert_workspace_rootfs(configured: Option<&str>, expected: &str) {
        let tag = configured.unwrap_or("stored");
        let dir = std::env::temp_dir().join(format!("arca-ws-{}-{tag}", std::process::id()));
        let helper = r#"
            dir=$1; shift
            case "$1 $2" in
                'workspace inspect')
                    running=false
                    if [ -f "$dir/booted" ]; then running=true; fi
                    printf '{"root":"%s","running":%s}' "$dir" "$running";;
                'workspace rootfs-exists')
                    if [ -f "$dir/$3" ]; then printf true; else printf false; fi;;
                'workspace boot')
                    printf '%s' "$5" > "$dir/booted"
                    printf '{"root":"%s"}' "$dir";;
                *) exit 1;;
            esac"#;
        let (incus, mut node, kernel, record) = workspace_fixture(&dir, helper);
        node.kernel.workspace_microvm = configured.map(|rootfs| WorkspaceMicrovm {
            tenant: None,
            rootfs: rootfs.into(),
        });
        fs::write(dir.join("current.ext4"), []).unwrap();

        let api = UnixListener::bind(dir.join(API_SOCKET)).unwrap();
        let api = std::thread::spawn(move || {
            // The first connection checks that the socket is ready.
            drop(api.accept().unwrap());
            loop {
                let mut stream = BufReader::new(api.accept().unwrap().0);
                let mut request = String::new();
                stream.read_line(&mut request).unwrap();
                answer_firecracker(&request, stream);
                if request.starts_with("PUT /actions ") {
                    break;
                }
            }
        });
        let kernel = Arc::new(Mutex::new(kernel));
        let family = ProjectFamily::new(["arcak-svc"], []).unwrap();
        let lifecycle = Arc::new(
            InstanceLifecycle::new(
                incus.socket().into(),
                family,
                || Ok(Default::default()),
                &dir,
            )
            .with_workspace(Arc::new(node), Arc::clone(&kernel)),
        );
        let vsock = UnixListener::bind(dir.join(VSOCK_SOCKET)).unwrap();
        let during_start = Arc::clone(&lifecycle);
        let action_kernel = Arc::clone(&kernel);
        let workspace = record.clone();
        let agent = std::thread::spawn(move || {
            let writes = action_kernel.lock().unwrap().write_gate();
            let mut gates_were_free = false;
            let mut competing = Vec::new();
            for _ in 0..4 {
                let mut stream = BufReader::new(vsock.accept().unwrap().0);
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                assert!(line.starts_with("CONNECT "));
                stream.get_mut().write_all(b"OK 1\n").unwrap();
                line.clear();
                stream.read_line(&mut line).unwrap();
                if matches!(
                    serde_json::from_str::<arca_fc_agent::Request>(&line).unwrap(),
                    arca_fc_agent::Request::WorkspaceReady
                ) {
                    if let Ok(_write) = writes.try_lock()
                        && let Ok(_lifecycle) = during_start.gate.try_lock()
                    {
                        gates_were_free = true;
                        let mut kernel = action_kernel.lock().unwrap();
                        let mut config = kernel.entries()[0].config.clone();
                        config["created"] = json!(42);
                        kernel
                            .propose(
                                vec![EntryChange::Put(service_entry(
                                    &workspace.entry_id(),
                                    "arca.service",
                                    config,
                                ))],
                                now_ms(),
                            )
                            .unwrap();
                    }
                    if gates_were_free {
                        for action in [StateAction::Start, StateAction::Stop, StateAction::Restart]
                        {
                            competing.push(during_start.run(
                                action,
                                &workspace.project,
                                &workspace.instance,
                                "test",
                                None,
                                now_ms(),
                            ));
                        }
                    }
                }
                stream
                    .get_mut()
                    .write_all(b"{\"ok\":true,\"ready\":true}\n")
                    .unwrap();
            }
            (gates_were_free, competing)
        });
        let answer = lifecycle
            .run(
                StateAction::Start,
                &record.project,
                &record.instance,
                "test",
                None,
                now_ms(),
            )
            .unwrap();
        assert_eq!(answer["status"], "Running");
        api.join().unwrap();
        let (gates_were_free, competing) = agent.join().unwrap();
        assert!(gates_were_free, "readiness must leave both node gates free");
        assert_eq!(competing.len(), 3);
        for result in competing {
            assert!(matches!(result, Err(CallError::Refused { code, message })
                if code == "WorkspaceMicrovm" && message.contains("still starting")));
        }
        assert_eq!(fs::read_to_string(dir.join("booted")).unwrap(), expected);
        assert_eq!(
            kernel.lock().unwrap().entries()[0].config["backend"]["rootfs"],
            expected
        );
        assert_eq!(kernel.lock().unwrap().entries()[0].config["created"], 42);
        let progress = dir
            .join("workspace-microvms")
            .join(record.entry_id())
            .join("progress");
        assert!(
            fs::read_to_string(progress)
                .unwrap()
                .ends_with("progress answers done\n")
        );
        drop(lifecycle);
        drop(kernel);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn starting_a_workspace_boots_and_records_the_current_node_image() {
        assert_workspace_rootfs(Some("current.ext4"), "current.ext4");
    }

    #[test]
    fn starting_a_workspace_without_a_node_image_uses_its_stored_image() {
        assert_workspace_rootfs(None, "workspace.ext4");
        assert_workspace_rootfs(Some("missing.ext4"), "workspace.ext4");
    }

    #[test]
    fn startup_recovery_skips_a_ready_guest_without_an_action() {
        assert_startup_recovery("settled-ready", None, Some(0), "", None);
    }

    #[test]
    fn startup_recovery_skips_an_unready_guest_without_an_action() {
        assert_startup_recovery("settled-unready", None, None, "", None);
    }

    #[test]
    fn startup_recovery_preserves_a_guest_that_becomes_ready() {
        assert_startup_recovery(
            "transient",
            Some("stop"),
            Some(1),
            "",
            Some("recovered_running"),
        );
    }

    #[test]
    fn startup_recovery_restarts_an_interrupted_start_after_repeated_misses() {
        assert_startup_recovery(
            "start",
            Some("start"),
            None,
            "stop\nclean\nboot\n",
            Some("restarted"),
        );
    }

    #[test]
    fn startup_recovery_stops_an_interrupted_stop_after_repeated_misses() {
        assert_startup_recovery("stop", Some("stop"), None, "stop\nclean\n", Some("stopped"));
    }

    #[test]
    fn startup_recovery_ignores_a_refused_stop() {
        assert_startup_recovery("refused", Some("stop"), None, "", Some("refused"));
    }

    #[test]
    fn startup_recovery_ignores_an_unclosed_legacy_stop() {
        assert_startup_recovery("legacy", Some("stop"), None, "", None);
    }

    #[test]
    fn startup_recovery_does_not_repeat_an_interrupted_repair() {
        assert_startup_recovery("repair", Some("start"), None, "", Some("recovery_aborted"));
    }

    #[test]
    fn startup_recovery_honors_a_later_completed_stop() {
        assert_startup_recovery("superseded", Some("start"), None, "", Some("superseded"));
    }

    #[test]
    fn startup_recovery_honors_a_later_already_stopped_outcome() {
        assert_superseded_recovery("as", &["interrupted"], "start", "stop", "already_stopped");
    }

    #[test]
    fn startup_recovery_honors_a_later_completed_start() {
        assert_superseded_recovery("s", &["interrupted"], "stop", "start", "started");
    }

    #[test]
    fn startup_recovery_honors_a_later_restarted_outcome() {
        assert_superseded_recovery("r", &["interrupted"], "stop", "restart", "restarted");
    }

    #[test]
    fn startup_recovery_closes_a_superseded_repair_once() {
        assert_superseded_recovery(
            "repair",
            &["interrupted", "ia-recovery-interrupted"],
            "start",
            "stop",
            "stopped",
        );
    }

    fn assert_superseded_recovery(
        tag: &str,
        pending: &[&str],
        interrupted: &str,
        later: &str,
        outcome: &str,
    ) {
        let dir = std::env::temp_dir().join(format!("arca-wss-{}-{tag}", std::process::id()));
        let (incus, node, kernel, record) =
            workspace_fixture(&dir, r#"touch "$1/helper-called"; exit 1"#);
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::new(node), Arc::new(Mutex::new(kernel)));
        let begin = |id: &str, action: &str| {
            lifecycle
                .append(&json!({
                    "kind": "begin", "id": id, "action": action, "at_ms": record.created,
                    "project": record.project, "instance": record.instance, "workspace_id": record.id,
                }))
                .unwrap();
        };
        for id in pending {
            begin(id, interrupted);
        }
        fs::rename(&lifecycle.journal, lifecycle.rotated_journal()).unwrap();
        begin("later", later);
        let settled = json!({"kind": "end", "id": "later", "outcome": outcome});
        lifecycle.append(&settled).unwrap();

        lifecycle.recover_workspaces();
        lifecycle.recover_workspaces();

        let helper_called = dir.join("helper-called").exists();
        let journal = fs::read_to_string(&lifecycle.journal).unwrap();
        drop(incus);
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            !helper_called,
            "superseded actions must never reach the helper"
        );
        let rows: Vec<Value> = journal
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows[1], settled);
        let expected: Vec<Value> = pending
            .iter()
            .map(|id| {
                json!({
                    "kind": "end", "id": id, "outcome": "superseded",
                    "status": null, "code": null, "uuid": null,
                })
            })
            .collect();
        assert_eq!(rows[2..], expected);
    }

    #[test]
    fn startup_recovery_repairs_a_start_after_an_already_running_retry() {
        assert_startup_recovery(
            "already-running",
            Some("start"),
            None,
            "stop\nclean\nboot\n",
            Some("restarted"),
        );
    }

    fn assert_startup_recovery(
        tag: &str,
        action: Option<&str>,
        ready_after: Option<usize>,
        expected: &str,
        outcome: Option<&str>,
    ) {
        let dir = std::env::temp_dir().join(format!("arca-wsr-{}-{tag}", std::process::id()));
        let helper = r#"
                dir=$1; shift
                case "$1 $2" in
                    'workspace inspect')
                        running=false
                        if [ -f "$dir/up" ]; then running=true; fi
                        printf '{"root":"%s","running":%s}' "$dir" "$running";;
                    'workspace wait')
                        test ! -e "$dir/up";;
                    'workspace clean')
                        test ! -e "$dir/up" || exit 1
                        rm -f "$dir/mapped"
                        printf 'clean\n' >> "$dir/calls";;
                    'workspace boot')
                        test ! -e "$dir/up" && test ! -e "$dir/mapped" || exit 1
                        touch "$dir/up" "$dir/ready" "$dir/mapped"
                        printf 'boot\n' >> "$dir/calls"
                        printf '{"root":"%s"}' "$dir";;
                    *) exit 1;;
                esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        if tag != "superseded" {
            fs::write(dir.join("up"), []).unwrap();
            fs::write(dir.join("mapped"), []).unwrap();
        }
        fs::write(dir.join("calls"), []).unwrap();
        let kernel = Arc::new(Mutex::new(kernel));
        let writes = kernel.lock().unwrap().write_gate();
        let lifecycle = Arc::new(
            InstanceLifecycle::new(
                incus.socket().into(),
                ProjectFamily::new(["arcak-svc"], []).unwrap(),
                || Ok(Default::default()),
                &dir,
            )
            .with_workspace(Arc::new(node), kernel),
        );
        let id = if tag == "repair" {
            "ia-recovery-test"
        } else {
            "interrupted"
        };
        let begin = |id, action, workspace_id| {
            lifecycle
                .append(&json!({
                    "kind": "begin", "id": id, "action": action,
                    "at_ms": now_ms(), "project": record.project, "instance": record.instance,
                    "workspace_id": workspace_id,
                }))
                .unwrap();
        };
        if tag == "stop" {
            begin("older", "start", record.id.as_deref());
            fs::rename(&lifecycle.journal, lifecycle.rotated_journal()).unwrap();
        }
        if let Some(action) = action {
            begin(id, action, record.id.as_deref().filter(|_| tag != "legacy"));
        }
        if tag == "refused" {
            fs::rename(&lifecycle.journal, lifecycle.rotated_journal()).unwrap();
            lifecycle
                .append(&json!({
                    "kind": "end", "id": id, "outcome": "refused",
                }))
                .unwrap();
        }
        if let Some((action, outcome)) = match tag {
            "superseded" => Some(("stop", "stopped")),
            "already-running" => Some(("start", "already_running")),
            _ => None,
        } {
            begin("later", action, record.id.as_deref());
            lifecycle
                .append(&json!({
                    "kind": "end", "id": "later", "outcome": outcome,
                }))
                .unwrap();
        }

        let vsock = UnixListener::bind(dir.join(VSOCK_SOCKET)).unwrap();
        let api = UnixListener::bind(dir.join(API_SOCKET)).unwrap();
        let guest_dir = dir.clone();
        let guest_lifecycle = Arc::clone(&lifecycle);
        let guest = std::thread::spawn(move || {
            let mut probes = 0;
            let mut probes_before_stop = None;
            let mut gates_free = true;
            for conn in vsock.incoming() {
                let mut stream = BufReader::new(conn.unwrap());
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                assert!(line.starts_with("CONNECT "));
                stream.get_mut().write_all(b"OK 1\n").unwrap();
                line.clear();
                stream.read_line(&mut line).unwrap();
                let mut ready = guest_dir.join("ready").exists();
                match serde_json::from_str::<arca_fc_agent::Request>(&line).unwrap() {
                    arca_fc_agent::Request::WorkspaceStop => {
                        probes_before_stop = Some(probes);
                        fs::remove_file(guest_dir.join("up")).unwrap();
                        OpenOptions::new()
                            .append(true)
                            .open(guest_dir.join("calls"))
                            .unwrap()
                            .write_all(b"stop\n")
                            .unwrap();
                    }
                    arca_fc_agent::Request::WorkspaceReady => {
                        if !ready {
                            gates_free &= writes.try_lock().is_ok()
                                && guest_lifecycle.gate.try_lock().is_ok();
                        }
                        ready |= ready_after.is_some_and(|misses| probes >= misses);
                        probes += 1;
                    }
                    arca_fc_agent::Request::Hello
                    | arca_fc_agent::Request::Identity(_)
                    | arca_fc_agent::Request::WorkspaceStart(_) => {}
                    request => panic!("unexpected request: {request:?}"),
                }
                writeln!(stream.get_mut(), "{}", json!({"ok": true, "ready": ready})).unwrap();
            }
            (probes, probes_before_stop, gates_free)
        });
        let firecracker = std::thread::spawn(move || {
            let mut empty_connections = 0;
            for conn in api.incoming() {
                let mut stream = BufReader::new(conn.unwrap());
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap() == 0 {
                    // Allow a boot socket probe or the two connections that end the test.
                    empty_connections += 1;
                    if empty_connections == 2 {
                        break;
                    }
                    continue;
                }
                let started = line.starts_with("PUT /actions ");
                answer_firecracker(&line, stream);
                if started {
                    break;
                }
            }
        });

        lifecycle.recover_workspaces();

        drop(UnixStream::connect(dir.join(VSOCK_SOCKET)));
        drop(UnixStream::connect(dir.join(API_SOCKET)));
        drop(UnixStream::connect(dir.join(API_SOCKET)));
        let (probes, probes_before_stop, gates_free) = guest.join().unwrap();
        firecracker.join().unwrap();
        let calls = fs::read_to_string(dir.join("calls")).unwrap();
        let running = dir.join("up").exists();
        let mapped = dir.join("mapped").exists();
        let journal = fs::read_to_string(lifecycle.rotated_journal()).unwrap_or_default()
            + &fs::read_to_string(&lifecycle.journal).unwrap_or_default();
        drop(incus);
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(calls, expected, "{tag}");
        assert_eq!(
            running,
            tag != "superseded" && expected != "stop\nclean\n",
            "{tag}"
        );
        assert_eq!(mapped, running, "{tag}");
        match tag {
            "start" | "stop" | "already-running" => {
                assert!(probes_before_stop.unwrap() >= 2, "{tag}");
            }
            "transient" => assert_eq!(probes, 2, "{tag}"),
            "repair" => assert!(probes >= 2, "{tag}"),
            _ => assert_eq!(probes, 0, "{tag}"),
        }
        assert!(
            gates_free,
            "readiness probes must release both gates: {tag}"
        );
        let rows: Vec<Value> = journal
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let end = |id: &str| {
            rows.iter()
                .find(|row| row["kind"] == "end" && row["id"] == id)
                .and_then(|row| row["outcome"].as_str())
        };
        assert_eq!(end(id), outcome, "{tag}");
        if tag == "stop" {
            assert_eq!(end("older"), outcome, "{tag}");
        }
    }

    fn answer_firecracker(request: &str, mut stream: BufReader<UnixStream>) {
        assert!(request.starts_with("PUT "));
        let mut length = 0;
        loop {
            let mut header = String::new();
            stream.read_line(&mut header).unwrap();
            if let Some(value) = header.strip_prefix("Content-Length:") {
                length = value.trim().parse::<usize>().unwrap();
            }
            if header.trim().is_empty() {
                break;
            }
        }
        stream.read_exact(&mut vec![0; length]).unwrap();
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 204 OK\r\n\r\n")
            .unwrap();
    }

    #[test]
    fn a_change_the_writer_never_sent_is_a_refusal_and_not_a_failed_change() {
        let CallError::Refused { code, message } = changed_refusal(
            "the instance web in project p",
            "the instance was recreated since it was read",
        ) else {
            panic!("a refusal");
        };
        assert_eq!(code, "InstanceChanged");
        assert!(message.contains("nothing was sent"), "{message}");
        // The journal calls an outcome failed only for the codes of a change that was sent.
        assert!(!code.ends_with("Failed"));
    }

    /// Round 23 (Astra HIGH #6, Item 5): when a workspace's first `inspect` sees `running: true`,
    /// connecting to the missing vsock socket fails before writing any bytes, and the second
    /// `inspect` fails without Firecracker fallback or kill running, Stop MUST preserve both the
    /// owed `resume` start and `owner_seq`.
    #[test]
    fn workspace_stop_preserves_resume_and_owner_seq_after_vsock_connect_error() {
        let dir = std::env::temp_dir().join(format!(
            "arca-ws-connect-err-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"dir=$1; shift
            case "$1 $2" in
                'workspace inspect')
                    if [ -e "$dir/inspected" ]; then exit 1; fi
                    touch "$dir/inspected"
                    printf '{"root":"%s","running":true}' "$dir";;
                *) exit 1;;
            esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        let before = crate::handlers::service_update::owner_seq(&node, &entry);
        assert!(!dir.join(VSOCK_SOCKET).exists());
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        let result = lifecycle.run(
            StateAction::Stop,
            &record.project,
            &record.instance,
            "operator",
            None,
            now_ms(),
        );
        let resume = crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let after = crate::handlers::service_update::owner_seq(&node, &entry);
        let inspected = dir.join("inspected").exists();
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(inspected);
        assert!(result.is_err(), "{result:?}");
        assert_eq!(
            (resume, after),
            (true, before),
            "vsock connect failed before sending and reinspection failed: {result:?}"
        );
    }

    /// Round 23 (Astra HIGH #6, Item 2 workspace): when `state_dir` becomes read-only (`0500`)
    /// during `workspace inspect` before any shutdown is sent, the owed `resume` start MUST stay
    /// intact on disk and `owner_seq` MUST NOT advance.
    #[test]
    fn workspace_stop_preserves_resume_when_state_dir_becomes_readonly_during_inspect() {
        let dir = std::env::temp_dir().join(format!(
            "arca-ws-ro-inspect-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"dir=$1; shift
            case "$1 $2" in
                'workspace inspect')
                    chmod 0500 "$dir"
                    exit 1;;
                *) exit 1;;
            esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        let before = crate::handlers::service_update::owner_seq(&node, &entry);
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        let result = lifecycle.run(
            StateAction::Stop,
            &record.project,
            &record.instance,
            "operator",
            None,
            now_ms(),
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let resume = crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let after = crate::handlers::service_update::owner_seq(&node, &entry);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(result.is_err(), "{result:?}");
        assert_eq!(
            (resume, after),
            (true, before),
            "owed start and owner_seq must survive a confirmed-unsent workspace inspect failure even when state_dir turns read-only: {result:?}"
        );
    }

    /// Round 23 (Astra HIGH #6, Item 6): startup replay of an open Firecracker Stop journal entry
    /// MUST clear `resume` and advance `owner_seq` BEFORE closing the journal `end` line.
    #[test]
    fn workspace_replay_stop_clears_resume_and_advances_owner_seq_before_closing_journal() {
        let dir = std::env::temp_dir().join(format!(
            "arca-ws-replay-stop-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"case "$2 $3" in
            'workspace inspect') printf '%s' '{"root":"/jail/root","running":false}';;
            'workspace clean') exit 0;;
            *) exit 1;;
        esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        let before = crate::handlers::service_update::owner_seq(&node, &entry);
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        lifecycle
            .append(&json!({
                "kind": "begin",
                "id": "ia-replay-stop",
                "at_ms": now_ms(),
                "action": "stop",
                "project": record.project,
                "instance": record.instance,
                "workspace_id": record.id,
            }))
            .unwrap();
        lifecycle.recover_workspaces();
        let journal = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
        let closed = journal
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|row| {
                row["kind"] == "end"
                    && row["id"] == "ia-replay-stop"
                    && row["outcome"] == "already_stopped"
            });
        let resume = crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let after = crate::handlers::service_update::owner_seq(&node, &entry);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(closed, "{journal}");
        assert_eq!(
            (resume, after),
            (false, before + 1),
            "recovery closed the owner Stop journal on a confirmed stopped workspace"
        );
    }

    /// Round 23 (Astra HIGH #6, Item 6 fail-closed): if durable Stop accounting fails during
    /// Firecracker startup replay (e.g. `state_dir` read-only), recovery MUST NOT append the
    /// journal `end` line, so a later replay once storage recovers reconciles `resume`, `owner_seq`,
    /// and the journal cleanly.
    #[test]
    fn workspace_replay_stop_keeps_journal_open_when_boot_record_unavailable() {
        let dir = std::env::temp_dir().join(format!(
            "arca-ws-replay-ro-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"case "$2 $3" in
            'workspace inspect') printf '%s' '{"root":"/jail/root","running":false}';;
            'workspace clean') exit 0;;
            *) exit 1;;
        esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        let before = crate::handlers::service_update::owner_seq(&node, &entry);
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        lifecycle
            .append(&json!({
                "kind": "begin",
                "id": "ia-replay-ro",
                "at_ms": now_ms(),
                "action": "stop",
                "project": record.project,
                "instance": record.instance,
                "workspace_id": record.id,
            }))
            .unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        lifecycle.recover_workspaces();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let journal_mid = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
        assert!(
            !journal_mid
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .any(|row| row["kind"] == "end" && row["id"] == "ia-replay-ro"),
            "journal end line must stay open when durable Stop accounting fails: {journal_mid}"
        );
        assert!(crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap());
        assert_eq!(
            crate::handlers::service_update::owner_seq(&node, &entry),
            before
        );

        // Once storage is writable again, replay settles resume, bumps owner_seq, and closes the journal.
        lifecycle.recover_workspaces();
        let journal_after = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
        let closed = journal_after
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|row| {
                row["kind"] == "end"
                    && row["id"] == "ia-replay-ro"
                    && row["outcome"] == "already_stopped"
            });
        let resume = crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let after = crate::handlers::service_update::owner_seq(&node, &entry);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(closed, "{journal_after}");
        assert_eq!((resume, after), (false, before + 1));
    }

    /// Round 24 (Astra HIGH #2): a failed parent `dir_fd.sync_all()` AFTER the cancellation rename
    /// in `take_resume_live` must NEVER lose an owed start before send:
    /// (a) a transient single `EIO` immediately restores the prior owed UUID cleanly so a later
    ///     same-digest retry starts the stopped service;
    /// (b) a persistent post-rename failure where the restore also fails keeps `PendingOp::InFlight`
    ///     bound to the instance UUID (NOT cleared back to empty!) so a later same-digest retry
    ///     refuses fail-closed instead of silently settling boot without starting;
    /// (c) the workspace Stop path upholds the identical transient-restore and persistent-fail-closed
    ///     invariants.
    #[test]
    fn stop_post_rename_sync_eio_transient_restores_resume_and_persistent_stays_fail_closed() {
        const DIGEST: &str =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let dir = std::env::temp_dir().join(format!(
            "arca-r24-post-rename-sync-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir(&dir).unwrap();
        let incus = FakeIncus::start(
            &dir,
            FakeState {
                server: json!({}),
                projects: vec![],
                instances: vec![],
                pools: vec![],
                networks: vec![],
            },
        )
        .unwrap();
        incus.add_profile(
            "default",
            json!({
                "name": "default",
                "config": {},
                "devices": { "root": { "type": "disk", "pool": "pool1", "path": "/" } }
            }),
        );
        let node: NodeConfig = serde_json::from_value(json!({
            "stateDir": dir,
            "incus": { "socket": incus.socket() },
            "listen": { "unix": dir.join("arca.sock") },
            "tokens": { "hashDir": dir.join("tokens") },
            "kernel": {
                "projects": ["arcak-svc"],
                "droiddProjects": [],
                "serviceCidr": "192.0.2.0/24"
            },
        }))
        .unwrap();
        let node = Arc::new(node);
        let templates_dir = dir.join("templates");
        fs::create_dir_all(&templates_dir).unwrap();
        fs::write(
            templates_dir.join("app.json"),
            json!({
                "name": "app",
                "kind": "oci",
                "image": "registry.example/app",
                "digest": DIGEST,
                "ports": [8080],
                "env": { "MODE": "one" },
                "publishable": false
            })
            .to_string(),
        )
        .unwrap();
        let entry_id = arca_kernel::desired::EntryId("service-app".into());
        let mut plugins = PluginSet::new();
        plugins.add::<arca_netproject::NetProject>().unwrap();
        plugins.add::<Service>().unwrap();
        let verifier = ApprovalVerifier::new(
            "node".into(),
            OwnerKeys::new(
                SshSigVerifier::new(vec![]),
                PasskeyVerifier::refusing(arca_approval::ApprovalRefusal::NoVerifier),
            ),
            FileNonces::open(&dir.join("nonces")).unwrap(),
        );
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                &dir,
                NodeKey::load_or_create(&dir.join("node.key")).unwrap(),
                plugins,
                verifier,
                "node".into(),
                None,
                |retained| {
                    Ok(Box::new(
                        IncusProvider::new(
                            incus.socket().into(),
                            Family {
                                projects: vec!["arcak-svc".into()],
                                scratch: false,
                                droidd_projects: vec![],
                                reserved_cidrs: vec![],
                            },
                            dir.join("secrets"),
                            retained,
                        )
                        .unwrap(),
                    ))
                },
                now_ms(),
            )
            .unwrap(),
        ));
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::clone(&kernel));
        let update_opts = crate::handlers::service_update::UpdateOptions {
            pace: Duration::from_millis(1),
            probe: Arc::new(|_, _, _, _, _| true),
        };
        let (handlers, _) = crate::handlers::service_handlers_with_reach(
            Arc::clone(&kernel),
            Arc::new(now_ms),
            Arc::clone(&node),
            None,
            update_opts,
        );
        let handlers: std::collections::HashMap<_, _> = handlers.into_iter().collect();
        let service_create = &handlers["service_create"];
        let service_update = &handlers["service_update"];
        let caller = arca_mcp::Caller {
            token_id: "doctor".into(),
            scope: arca_api::Scope::Doctor,
            tools: None,
            limits: Default::default(),
        };
        service_create
            .call(json!({ "name": "app", "template": "app" }), &caller)
            .expect("create service app");
        let uuid = kernel
            .lock()
            .unwrap()
            .service_uuid(&entry_id, "app")
            .expect("kernel recorded service instance uuid");

        // Mark boot unsettled with an owed start for `uuid`.
        let boot_path = dir.join(crate::boot_unsettled::BOOT_UNSETTLED_FILE);
        fs::write(
            &boot_path,
            json!({
                "version": 1,
                "entries": { "service-app": true },
                "unlisted": false,
                "resume": { "service-app": uuid },
            })
            .to_string(),
        )
        .unwrap();
        fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Part A: transient single EIO after `take_resume_live`'s rename (skip=1 skips `preflight_stop`).
        let reqs_a = incus.requests().len();
        crate::boot_unsettled::inject_sync_fault(
            &dir,
            crate::boot_unsettled::BOOT_UNSETTLED_FILE,
            crate::boot_unsettled::SyncFault::PostRenameEio { skip: 1, count: 1 },
        );
        let refusal_a = lifecycle.run(
            StateAction::Stop,
            "arcak-svc",
            "app",
            "doctor",
            None,
            now_ms(),
        );
        assert!(
            matches!(refusal_a, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
            "{refusal_a:?}"
        );
        assert!(
            !incus.requests()[reqs_a..]
                .iter()
                .any(|r| r.method == "PUT" && r.path.contains("/state")),
            "zero state PUTs on transient post-rename sync EIO"
        );
        assert!(
            crate::boot_unsettled::resume_live(&node, &entry_id, &uuid).unwrap(),
            "transient post-rename sync EIO must durably restore the owed UUID"
        );
        assert_eq!(
            crate::boot_unsettled::op_pending(&node, &entry_id),
            crate::boot_unsettled::PendingOp::None,
            "clean restore returns op_pending to None"
        );
        // With the instance stopped, same-digest retry sees the restored owed UUID and starts it.
        incus.set_instance_status("arcak-svc", "app", "Stopped");
        let retry_a = service_update
            .call(
                json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
                &caller,
            )
            .expect("same-digest retry must honor restored owed UUID and start");
        assert_eq!(retry_a["restarted"], true, "{retry_a}");
        assert_eq!(
            incus
                .state_actions("arcak-svc", "app")
                .last()
                .map(String::as_str),
            Some("start")
        );

        // Part B: persistent post-rename failure (rename succeeds, parent sync fails, restore fails before rename).
        // Visible boot record loses `uuid`, so `op_pending` MUST stay fail-closed (`InFlight`, bound to `uuid`)!
        incus.set_instance_status("arcak-svc", "app", "Running");
        fs::write(
            &boot_path,
            json!({
                "version": 1,
                "entries": { "service-app": true },
                "unlisted": false,
                "resume": { "service-app": uuid },
            })
            .to_string(),
        )
        .unwrap();
        fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o600)).unwrap();
        let reqs_b = incus.requests().len();
        crate::boot_unsettled::inject_sync_fault(
            &dir,
            crate::boot_unsettled::BOOT_UNSETTLED_FILE,
            crate::boot_unsettled::SyncFault::PostRenameThenUnwritable { skip: 1 },
        );
        let refusal_b = lifecycle.run(
            StateAction::Stop,
            "arcak-svc",
            "app",
            "doctor",
            None,
            now_ms(),
        );
        crate::boot_unsettled::clear_sync_fault(&dir, crate::boot_unsettled::BOOT_UNSETTLED_FILE);
        assert!(
            matches!(refusal_b, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
            "{refusal_b:?}"
        );
        assert!(
            !incus.requests()[reqs_b..]
                .iter()
                .any(|r| r.method == "PUT" && r.path.contains("/state")),
            "zero state PUTs on persistent post-rename sync failure"
        );
        assert!(
            !crate::boot_unsettled::resume_live(&node, &entry_id, &uuid).unwrap(),
            "fault left visible boot record without uuid"
        );
        assert_eq!(
            crate::boot_unsettled::op_pending_entry(&node, &entry_id),
            (
                crate::boot_unsettled::PendingOp::InFlight,
                Some(uuid.clone())
            ),
            "persistent post-rename sync failure MUST keep op_pending fail-closed InFlight"
        );
        // Even with the instance stopped, same-digest retry MUST refuse fail-closed (never silently settle).
        incus.set_instance_status("arcak-svc", "app", "Stopped");
        let retry_b = service_update.call(
            json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
            &caller,
        );
        assert!(
            retry_b.is_err(),
            "same-digest retry MUST fail closed while InFlight pending op blocks settlement: {retry_b:?}"
        );
        assert!(
            crate::boot_unsettled::unsettled(&node, &entry_id),
            "boot must remain unsettled fail-closed"
        );
        drop(incus);
        fs::remove_dir_all(dir).unwrap();

        // Part C: identical transient-restore and persistent-fail-closed invariants on the workspace Stop path.
        let ws_dir = std::env::temp_dir().join(format!(
            "arca-r24-ws-post-rename-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"case "$2 $3" in
            'workspace inspect') printf '%s' '{"root":"/jail/root","running":false}';;
            'workspace clean') exit 0;;
            *) exit 1;;
        esac"#;
        let (ws_incus, ws_node, ws_kernel, ws_record) = workspace_fixture(&ws_dir, helper);
        let ws_node = Arc::new(ws_node);
        let ws_entry = arca_kernel::desired::EntryId(ws_record.entry_id());
        let ws_lifecycle = InstanceLifecycle::new(
            ws_incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &ws_dir,
        )
        .with_workspace(Arc::clone(&ws_node), Arc::new(Mutex::new(ws_kernel)));

        // Workspace transient single EIO after rename -> restores uuid-1 cleanly & op_pending returns to None.
        crate::boot_unsettled::set_resume_live(&ws_node, &ws_entry, Some("uuid-1")).unwrap();
        crate::boot_unsettled::inject_sync_fault(
            &ws_dir,
            crate::boot_unsettled::BOOT_UNSETTLED_FILE,
            crate::boot_unsettled::SyncFault::PostRenameEio { skip: 1, count: 1 },
        );
        let ws_a = ws_lifecycle.run(
            StateAction::Stop,
            &ws_record.project,
            &ws_record.instance,
            "operator",
            None,
            now_ms(),
        );
        assert!(
            matches!(ws_a, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
            "{ws_a:?}"
        );
        assert!(crate::boot_unsettled::resume_live(&ws_node, &ws_entry, "uuid-1").unwrap());
        assert_eq!(
            crate::boot_unsettled::op_pending(&ws_node, &ws_entry),
            crate::boot_unsettled::PendingOp::None
        );

        // Workspace persistent post-rename failure -> keeps PendingOp::InFlight fail-closed.
        crate::boot_unsettled::inject_sync_fault(
            &ws_dir,
            crate::boot_unsettled::BOOT_UNSETTLED_FILE,
            crate::boot_unsettled::SyncFault::PostRenameThenUnwritable { skip: 1 },
        );
        let ws_b = ws_lifecycle.run(
            StateAction::Stop,
            &ws_record.project,
            &ws_record.instance,
            "operator",
            None,
            now_ms(),
        );
        crate::boot_unsettled::clear_sync_fault(
            &ws_dir,
            crate::boot_unsettled::BOOT_UNSETTLED_FILE,
        );
        assert!(
            matches!(ws_b, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
            "{ws_b:?}"
        );
        assert_eq!(
            crate::boot_unsettled::op_pending(&ws_node, &ws_entry),
            crate::boot_unsettled::PendingOp::InFlight,
            "workspace Stop must keep op_pending InFlight fail-closed on ambiguous publication"
        );
        drop(ws_incus);
        fs::remove_dir_all(ws_dir).unwrap();
    }

    /// Round 24 (Astra HIGH #3): when pass 1 of `recover_workspaces()` appended `ia-recovery-...`
    /// and then `state_dir` turned read-only (`0500`) during `workspace inspect` so durable Stop
    /// accounting failed, pass 2 (once `state_dir` recovers to `0700`) MUST complete durable Stop
    /// accounting (`resume` cleared, `owner_seq` incremented) and close the open journal entries as
    /// `already_stopped` for a confirmed-stopped workspace instead of abandoning them as
    /// `recovery_aborted`.
    #[test]
    fn workspace_replay_completes_stop_accounting_after_late_storage_failure() {
        let dir = std::env::temp_dir().join(format!(
            "arca-r24-late-ro-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"case "$2 $3" in
            'workspace inspect')
                if [ -f "$1/arm" ] && grep -q ia-recovery- "$1/instance-actions.jsonl"; then
                    mv "$1/arm" "$1/fired"
                    chmod 0500 "$1"
                fi
                printf '%s' '{"root":"/jail/root","running":false}';;
            'workspace clean') exit 0;;
            *) exit 1;;
        esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        let before = crate::handlers::service_update::owner_seq(&node, &entry);
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        lifecycle
            .append(&json!({
                "kind": "begin",
                "id": "ia-replay-ro",
                "at_ms": now_ms(),
                "action": "stop",
                "project": record.project,
                "instance": record.instance,
                "workspace_id": record.id,
            }))
            .unwrap();
        fs::write(dir.join("arm"), "").unwrap();
        lifecycle.recover_workspaces();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(dir.join("fired").exists());
        let journal_mid = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
        assert!(
            !journal_mid
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .any(|row| row["kind"] == "end" && row["id"] == "ia-replay-ro"),
            "journal end line must stay open when durable Stop accounting fails: {journal_mid}"
        );
        assert!(crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap());
        assert_eq!(
            crate::handlers::service_update::owner_seq(&node, &entry),
            before
        );

        // Once storage is writable again, pass 2 completes Stop accounting and closes both journal entries.
        lifecycle.recover_workspaces();
        let journal_after = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
        let closed = journal_after
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|row| {
                row["kind"] == "end"
                    && row["id"] == "ia-replay-ro"
                    && row["outcome"] == "already_stopped"
            });
        let resume = crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let after = crate::handlers::service_update::owner_seq(&node, &entry);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(
            closed && !resume && after == before + 1,
            "second recovery must finish Stop accounting: resume={resume}, seq={before}->{after}, journal={journal_after}"
        );
        assert_eq!((resume, after), (false, before + 1));
    }

    /// Round 24 (Astra HIGH #4): when both sockets are absent, both inspections report running,
    /// wait times out, and the kill helper fails to launch (`EACCES` on `spawn()` so the kill
    /// process never starts), Stop MUST report `sent_or_stopped = false` and preserve both
    /// `resume` and `owner_seq`.
    #[test]
    fn workspace_stop_preserves_resume_and_owner_seq_when_kill_helper_never_starts() {
        let dir = std::env::temp_dir().join(format!(
            "arca-r24-kill-helper-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"dir=$1; shift
            case "$1 $2" in
                'workspace inspect')
                    touch "$dir/inspected"
                    printf '{"root":"%s","running":true}' "$dir";;
                'workspace wait')
                    chmod 0600 "$dir/runner-helper"
                    printf 'arca-fc-helper: workspace: workspace %s did not shut down in 30 seconds; its disk is still mapped\n' "$3" >&2
                    exit 1;;
                'workspace kill') touch "$dir/kill-ran"; exit 1;;
                *) exit 1;;
            esac"#;
        let (incus, mut node, kernel, record) = workspace_fixture(&dir, helper);
        let program = dir.join("runner-helper");
        fs::write(&program, "#!/bin/sh\nexec /bin/sh \"$@\"\n").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        node.runners.as_mut().unwrap().pools[0]
            .firecracker
            .as_mut()
            .unwrap()
            .helper[0] = program.to_str().unwrap().into();
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        let before = crate::handlers::service_update::owner_seq(&node, &entry);
        assert!(!dir.join(VSOCK_SOCKET).exists());
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        let result = lifecycle.run(
            StateAction::Stop,
            &record.project,
            &record.instance,
            "operator",
            None,
            now_ms(),
        );
        let resume = crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let after = crate::handlers::service_update::owner_seq(&node, &entry);
        let inspected = dir.join("inspected").exists();
        assert!(!dir.join("kill-ran").exists());
        assert!(
            format!("{result:?}").contains("Permission denied"),
            "{result:?}"
        );
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(inspected);
        assert!(result.is_err(), "{result:?}");
        assert_eq!(
            (resume, after),
            (true, before),
            "both sockets absent, kill helper never started: {result:?}"
        );
    }

    /// Round 24 (Astra HIGH #5): when the vsock handshake completes and the `before_send` admission
    /// callback outlasts the guest write deadline, ZERO guest request bytes are written and
    /// `agent_reply_tracked_before_send` MUST report `sent: false`.
    #[test]
    fn workspace_agent_deadline_expired_during_admission_reports_unsent() {
        use std::io::Write as _;
        let path = std::env::temp_dir().join(format!(
            "arca-r24-agent-deadline-{}-{}.sock",
            std::process::id(),
            now_ms()
        ));
        let listener = UnixListener::bind(&path).unwrap();
        let receiver = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut socket = std::io::BufReader::new(socket);
            let mut opening = String::new();
            socket.read_line(&mut opening).unwrap();
            assert!(opening.starts_with("CONNECT "));
            socket.get_mut().write_all(b"OK 101\n").unwrap();
            let mut bytes = Vec::new();
            socket.read_to_end(&mut bytes).unwrap();
            bytes.len()
        });
        let mut admitted = false;
        let failure = arca_runners::firecracker::api::agent_reply_tracked_before_send(
            &path,
            &arca_fc_agent::Request::WorkspaceStop,
            Duration::from_millis(250),
            || {
                admitted = true;
                std::thread::sleep(Duration::from_millis(350));
                Ok(())
            },
        )
        .unwrap_err();
        let received = receiver.join().unwrap();
        fs::remove_file(&path).unwrap();
        assert!(
            admitted && received == 0,
            "admitted={admitted} request_bytes={received}"
        );
        assert!(
            !failure.sent,
            "guest received {received} request bytes, deadline expired before first write: {failure:?}"
        );
    }

    /// Round 25 (Astra HIGH #3): when workspace Stop recovery fails before `workspace clean`
    /// (leaving an `ia-recovery-` begin open), the next recovery pass MUST run `workspace clean`
    /// under the workspace lock before closing the open Stop journal entries as `already_stopped`,
    /// and MUST keep those journal entries open if `workspace clean` itself fails.
    #[test]
    fn workspace_stop_replay_runs_clean_before_closing_entries_and_retries_if_clean_fails() {
        let dir = std::env::temp_dir().join(format!(
            "arca-r25-replay-clean-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"case "$2 $3" in
            'workspace inspect')
                if [ -f "$1/arm" ] && grep -q ia-recovery- "$1/instance-actions.jsonl"; then
                    mv "$1/arm" "$1/fired"
                    chmod 0500 "$1"
                fi
                printf '%s' '{"root":"/jail/root","running":false}';;
            'workspace clean')
                if [ -f "$1/fail-clean" ]; then
                    touch "$1/clean-attempted"
                    exit 1
                fi
                touch "$1/disk-cleaned"
                exit 0;;
            *) exit 1;;
        esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
        let before = crate::handlers::service_update::owner_seq(&node, &entry);
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        lifecycle
            .append(&json!({
                "kind": "begin",
                "id": "ia-replay-ro",
                "at_ms": now_ms(),
                "action": "stop",
                "project": record.project,
                "instance": record.instance,
                "workspace_id": record.id,
            }))
            .unwrap();

        // Pass 1: state dir turns read-only after recovery begin, before `workspace clean`.
        fs::write(dir.join("arm"), "").unwrap();
        lifecycle.recover_workspaces();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(dir.join("fired").exists());
        assert!(!dir.join("disk-cleaned").exists());
        let journal_pass1 = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
        assert!(
            !journal_pass1
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .any(|row| row["kind"] == "end" && row["id"] == "ia-replay-ro"),
            "journal must stay open after read-only failure: {journal_pass1}"
        );
        assert!(crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap());
        assert_eq!(
            crate::handlers::service_update::owner_seq(&node, &entry),
            before
        );

        // Pass 2: storage is writable, but `workspace clean` fails -> entries MUST stay open.
        fs::write(dir.join("fail-clean"), "").unwrap();
        lifecycle.recover_workspaces();
        assert!(
            dir.join("clean-attempted").exists(),
            "second pass must attempt workspace clean before closing entries"
        );
        assert!(!dir.join("disk-cleaned").exists());
        let journal_pass2 = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
        assert!(
            !journal_pass2
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .any(|row| row["kind"] == "end" && row["id"] == "ia-replay-ro"),
            "journal must stay open when workspace clean fails: {journal_pass2}"
        );
        assert_eq!(
            crate::handlers::service_update::owner_seq(&node, &entry),
            before
        );

        // Pass 3: `workspace clean` succeeds -> disk cleaned, accounting completed, entries closed.
        fs::remove_file(dir.join("fail-clean")).unwrap();
        lifecycle.recover_workspaces();
        let journal_after = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
        let closed = journal_after
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|row| {
                row["kind"] == "end"
                    && row["id"] == "ia-replay-ro"
                    && row["outcome"] == "already_stopped"
            });
        let resume = crate::boot_unsettled::resume_live(&node, &entry, "uuid-1").unwrap();
        let after = crate::handlers::service_update::owner_seq(&node, &entry);
        let disk_cleaned = dir.join("disk-cleaned").exists();
        let pending = crate::boot_unsettled::op_pending(&node, &entry);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(
            closed && !resume && after == before + 1,
            "recovery must finish Stop accounting: closed={closed}, resume={resume}, seq={before}->{after}, journal={journal_after}"
        );
        assert!(
            disk_cleaned,
            "journal closed without running workspace clean: {journal_after}"
        );
        assert_eq!(pending, crate::boot_unsettled::PendingOp::None);
    }

    /// Round 25 (Astra HIGH #4): when the state directory becomes read-only during a workspace
    /// Stop's cleanup helper, Stop MUST NOT silently succeed while stranding `PendingOp::InFlight`.
    /// It surfaces `InstanceStateUnavailable`, keeps the Stop journal entry open, and once write
    /// access returns BOTH a subsequent owner Stop AND `recover_workspaces` retire the stranded
    /// `InFlight` marker cleanly (while an unassociated `InFlight` marker still fails closed).
    #[test]
    fn workspace_stop_surfaces_pending_cleanup_failure_and_retires_marker_on_retry_and_recovery() {
        for via_recovery in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "arca-r25-ws-pending-err-{}-{}-{via_recovery}",
                std::process::id(),
                now_ms()
            ));
            let helper = r#"case "$2 $3" in
                'workspace inspect') printf '%s' '{"root":"/jail/root","running":false}';;
                'workspace clean')
                    if [ -f "$1/arm-ro" ]; then
                        mv "$1/arm-ro" "$1/fired-ro"
                        chmod 0500 "$1"
                    else
                        touch "$1/cleaned-after-recovery"
                    fi
                    exit 0;;
                *) exit 1;;
            esac"#;
            let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
            let node = Arc::new(node);
            let entry = arca_kernel::desired::EntryId(record.entry_id());
            let other = arca_kernel::desired::EntryId("service-other".into());
            crate::boot_unsettled::set_resume_live(&node, &entry, Some("uuid-1")).unwrap();
            crate::boot_unsettled::set_resume_live(&node, &other, Some("uuid-2")).unwrap();
            let lifecycle = InstanceLifecycle::new(
                incus.socket().into(),
                ProjectFamily::new(["arcak-svc"], []).unwrap(),
                || Ok(Default::default()),
                &dir,
            )
            .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));

            fs::write(dir.join("arm-ro"), "").unwrap();
            let first = lifecycle.run(
                StateAction::Stop,
                &record.project,
                &record.instance,
                "operator",
                None,
                now_ms(),
            );
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(dir.join("fired-ro").exists());
            assert!(
                matches!(first, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
                "workspace Stop must surface pending-record write failure (via_recovery={via_recovery}): {first:?}"
            );
            assert_eq!(
                crate::boot_unsettled::op_pending(&node, &entry),
                crate::boot_unsettled::PendingOp::InFlight,
                "temporary InFlight remains on disk until storage recovers"
            );
            let journal_mid = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
            assert!(
                journal_mid
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .all(|row| row["kind"] == "begin"),
                "Stop begin row must remain open for recovery: {journal_mid}"
            );
            assert!(
                crate::boot_unsettled::resume_live(&node, &other, "uuid-2").unwrap(),
                "other service's owed start must remain untouched"
            );

            if via_recovery {
                lifecycle.recover_workspaces();
                assert!(dir.join("cleaned-after-recovery").exists());
                assert_eq!(
                    crate::boot_unsettled::op_pending(&node, &entry),
                    crate::boot_unsettled::PendingOp::None,
                    "recover_workspaces must retire stranded workspace Stop InFlight marker"
                );
            }

            let retry = lifecycle.run(
                StateAction::Stop,
                &record.project,
                &record.instance,
                "operator",
                None,
                now_ms() + 120_000,
            );
            assert!(
                retry.is_ok(),
                "subsequent owner Stop must succeed after storage recovers (via_recovery={via_recovery}): {retry:?}"
            );
            assert_eq!(
                crate::boot_unsettled::op_pending(&node, &entry),
                crate::boot_unsettled::PendingOp::None,
                "pending marker must be retired to None"
            );

            // Negative control: an unassociated InFlight marker (with no open Stop begin) MUST still refuse fail-closed.
            crate::boot_unsettled::set_op_pending(
                &node,
                &entry,
                crate::boot_unsettled::PendingOp::InFlight,
            )
            .unwrap();
            let blocked = lifecycle.run(
                StateAction::Stop,
                &record.project,
                &record.instance,
                "operator",
                None,
                now_ms() + 240_000,
            );
            assert!(
                matches!(blocked, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
                "unassociated InFlight without open workspace Stop must still refuse fail-closed: {blocked:?}"
            );
            drop(incus);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// Round 25 (Astra HIGH #5): a single transient post-rename `sync_all` `EIO` during
    /// `begin_op_pending` (before cancellation or any state request has begun) MUST restore the
    /// prior pending state under `gate()` so a later owner Stop succeeds. When restoration ALSO
    /// fails (persistent unwritable storage), the fail-closed `InFlight` marker MUST stay on disk.
    #[test]
    fn stop_pending_publication_transient_sync_eio_restores_and_persistent_stays_fail_closed() {
        const DIGEST: &str =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let dir = std::env::temp_dir().join(format!(
            "arca-r25-pending-sync-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir(&dir).unwrap();
        let incus = FakeIncus::start(
            &dir,
            FakeState {
                server: json!({}),
                projects: vec![],
                instances: vec![],
                pools: vec![],
                networks: vec![],
            },
        )
        .unwrap();
        incus.add_profile(
            "default",
            json!({
                "name": "default",
                "config": {},
                "devices": { "root": { "type": "disk", "pool": "pool1", "path": "/" } }
            }),
        );
        let node: NodeConfig = serde_json::from_value(json!({
            "stateDir": dir,
            "incus": { "socket": incus.socket() },
            "listen": { "unix": dir.join("arca.sock") },
            "tokens": { "hashDir": dir.join("tokens") },
            "kernel": {
                "projects": ["arcak-svc"],
                "droiddProjects": [],
                "serviceCidr": "192.0.2.0/24"
            },
        }))
        .unwrap();
        let node = Arc::new(node);
        let templates_dir = dir.join("templates");
        fs::create_dir_all(&templates_dir).unwrap();
        fs::write(
            templates_dir.join("app.json"),
            json!({
                "name": "app",
                "kind": "oci",
                "image": "registry.example/app",
                "digest": DIGEST,
                "ports": [8080],
                "env": { "MODE": "one" },
                "publishable": false
            })
            .to_string(),
        )
        .unwrap();
        let entry_id = arca_kernel::desired::EntryId("service-app".into());
        let mut plugins = PluginSet::new();
        plugins.add::<arca_netproject::NetProject>().unwrap();
        plugins.add::<Service>().unwrap();
        let verifier = ApprovalVerifier::new(
            "node".into(),
            OwnerKeys::new(
                SshSigVerifier::new(vec![]),
                PasskeyVerifier::refusing(arca_approval::ApprovalRefusal::NoVerifier),
            ),
            FileNonces::open(&dir.join("nonces")).unwrap(),
        );
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                &dir,
                NodeKey::load_or_create(&dir.join("node.key")).unwrap(),
                plugins,
                verifier,
                "node".into(),
                None,
                |retained| {
                    Ok(Box::new(
                        IncusProvider::new(
                            incus.socket().into(),
                            Family {
                                projects: vec!["arcak-svc".into()],
                                scratch: false,
                                droidd_projects: vec![],
                                reserved_cidrs: vec![],
                            },
                            dir.join("secrets"),
                            retained,
                        )
                        .unwrap(),
                    ))
                },
                now_ms(),
            )
            .unwrap(),
        ));
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::clone(&kernel));
        let update_opts = crate::handlers::service_update::UpdateOptions {
            pace: Duration::from_millis(1),
            probe: Arc::new(|_, _, _, _, _| true),
        };
        let (handlers, _) = crate::handlers::service_handlers_with_reach(
            Arc::clone(&kernel),
            Arc::new(now_ms),
            Arc::clone(&node),
            None,
            update_opts,
        );
        let handlers: std::collections::HashMap<_, _> = handlers.into_iter().collect();
        let service_create = &handlers["service_create"];
        let caller = arca_mcp::Caller {
            token_id: "doctor".into(),
            scope: arca_api::Scope::Doctor,
            tools: None,
            limits: Default::default(),
        };
        service_create
            .call(json!({ "name": "app", "template": "app" }), &caller)
            .expect("create service app");
        let uuid = kernel
            .lock()
            .unwrap()
            .service_uuid(&entry_id, "app")
            .expect("kernel recorded service instance uuid");

        let seed_boot = || {
            let boot_path = dir.join(crate::boot_unsettled::BOOT_UNSETTLED_FILE);
            fs::write(
                &boot_path,
                json!({
                    "version": 1,
                    "entries": { "service-app": true },
                    "unlisted": false,
                    "resume": { "service-app": uuid },
                })
                .to_string(),
            )
            .unwrap();
            fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o600)).unwrap();
        };

        // Part A: single transient post-rename sync EIO on OP_PENDING_FILE restores prior state.
        seed_boot();
        incus.set_instance_status("arcak-svc", "app", "Stopped");
        let actions_a = incus.state_actions("arcak-svc", "app").len();
        crate::boot_unsettled::inject_sync_fault(
            &dir,
            crate::boot_unsettled::OP_PENDING_FILE,
            crate::boot_unsettled::SyncFault::PostRenameEio { skip: 0, count: 1 },
        );
        let failure_a = lifecycle.run(
            StateAction::Stop,
            "arcak-svc",
            "app",
            "doctor",
            None,
            now_ms(),
        );
        assert!(
            matches!(failure_a, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
            "{failure_a:?}"
        );
        assert_eq!(incus.state_actions("arcak-svc", "app").len(), actions_a);
        assert!(
            crate::boot_unsettled::resume_live(&node, &entry_id, &uuid).unwrap(),
            "owed UUID must survive when begin_op_pending fails before cancellation"
        );
        assert_eq!(
            crate::boot_unsettled::op_pending(&node, &entry_id),
            crate::boot_unsettled::PendingOp::None,
            "transient single sync EIO must restore prior PendingOp::None"
        );
        let retry_a = lifecycle.run(
            StateAction::Stop,
            "arcak-svc",
            "app",
            "doctor",
            None,
            now_ms() + 2 * crate::boot_unsettled::UNACKED_SETTLE_MS,
        );
        assert!(
            retry_a.is_ok(),
            "later owner Stop must succeed after transient sync EIO restored prior pending state: {retry_a:?}"
        );

        // Part B: persistent failure (restore also fails) keeps fail-closed InFlight on disk.
        seed_boot();
        incus.set_instance_status("arcak-svc", "app", "Stopped");
        let actions_b = incus.state_actions("arcak-svc", "app").len();
        crate::boot_unsettled::inject_sync_fault(
            &dir,
            crate::boot_unsettled::OP_PENDING_FILE,
            crate::boot_unsettled::SyncFault::PostRenameThenUnwritable { skip: 0 },
        );
        let failure_b = lifecycle.run(
            StateAction::Stop,
            "arcak-svc",
            "app",
            "doctor",
            None,
            now_ms(),
        );
        crate::boot_unsettled::clear_sync_fault(&dir, crate::boot_unsettled::OP_PENDING_FILE);
        assert!(
            matches!(failure_b, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
            "{failure_b:?}"
        );
        assert_eq!(incus.state_actions("arcak-svc", "app").len(), actions_b);
        assert!(
            crate::boot_unsettled::resume_live(&node, &entry_id, &uuid).unwrap(),
            "owed UUID must survive when begin_op_pending fails"
        );
        assert_eq!(
            crate::boot_unsettled::op_pending_entry(&node, &entry_id),
            (
                crate::boot_unsettled::PendingOp::InFlight,
                Some(uuid.clone())
            ),
            "persistent failure where restore also fails MUST keep fail-closed InFlight"
        );
        let retry_b = lifecycle.run(
            StateAction::Stop,
            "arcak-svc",
            "app",
            "doctor",
            None,
            now_ms() + 2 * crate::boot_unsettled::UNACKED_SETTLE_MS,
        );
        assert!(
            matches!(retry_b, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
            "fail-closed InFlight must still block later Stop until reconciled: {retry_b:?}"
        );
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
    }

    fn workspace_replay_regression_case(mode: &str) {
        use crate::boot_unsettled::{self as boot, PendingOp};
        let dir = std::env::temp_dir().join(format!(
            "arca-r26-ws-{mode}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"case "$2 $3" in
          'workspace inspect') printf '%s' '{"root":"/jail/root","running":false}';;
          'workspace clean')
            if [ -f "$1/fail-clean" ]; then touch "$1/clean-attempt"; exit 1; fi
            if [ -f "$1/once-ro" ]; then mv "$1/once-ro" "$1/saw-ro"; chmod 0500 "$1"; fi
            touch "$1/cleaned-ok"
            exit 0;;
          *) exit 1;;
        esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        let lc = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        let begin = |id: &str, action: &str| {
            lc.append(&json!({
                "kind": "begin", "id": id, "at_ms": now_ms(), "action": action,
                "project": record.project, "instance": record.instance, "workspace_id": record.id,
            }))
            .unwrap()
        };
        match mode {
            "busy" => {
                // Real owner Stop strands its temporary workspace-owned marker while helper runs.
                fs::write(dir.join("once-ro"), "").unwrap();
                let failed = lc.run(
                    StateAction::Stop,
                    &record.project,
                    &record.instance,
                    "owner",
                    None,
                    now_ms(),
                );
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
                assert!(
                    matches!(failed, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
                    "{failed:?}"
                );
                assert_eq!(
                    boot::op_pending_entry(&node, &entry),
                    (PendingOp::InFlight, None)
                );
                let op = incus.hold_operation(&arca_kernel::ownership::ObjectRef {
                    kind: arca_kernel::ownership::IncusKind::Instance,
                    project: record.project.clone(),
                    parent: None,
                    name: record.instance.clone(),
                    uuid: None,
                });
                let refused = lc.run(
                    StateAction::Stop,
                    &record.project,
                    &record.instance,
                    "owner",
                    None,
                    now_ms(),
                );
                assert!(refused.is_err(), "{refused:?}");
                lc.recover_workspaces();
                let while_busy = boot::op_pending_entry(&node, &entry);
                let still_open = lc.workspace_intent(&record).unwrap().pending.is_some();
                let journal = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
                incus.release_operation(&op);
                lc.recover_workspaces();
                let after_recovery = boot::op_pending_entry(&node, &entry);
                let later = lc.run(
                    StateAction::Stop,
                    &record.project,
                    &record.instance,
                    "owner",
                    None,
                    now_ms() + 120_000,
                );
                let after_idle = boot::op_pending_entry(&node, &entry);
                drop(incus);
                fs::remove_dir_all(dir).unwrap();
                assert_eq!(while_busy, (PendingOp::InFlight, None));
                assert!(
                    still_open,
                    "recovery must keep Stop journal entries open while retirement is deferred: {journal}"
                );
                assert_eq!(
                    after_recovery,
                    (PendingOp::None, None),
                    "subsequent recovery once idle must retire the temporary marker: {journal}"
                );
                assert!(
                    later.is_ok() && after_idle == (PendingOp::None, None),
                    "retry={later:?}, pending={after_idle:?}, busy journal={journal}"
                );
            }
            "uuid" => {
                begin("ia-before-crash", "stop");
                boot::set_op_pending_for(&node, &entry, PendingOp::InFlight, Some("prior-uuid"))
                    .unwrap();
                fs::write(dir.join("once-ro"), "").unwrap();
                lc.recover_workspaces();
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
                assert!(dir.join("saw-ro").exists());
                let interrupted = boot::op_pending_entry(&node, &entry);
                lc.recover_workspaces();
                let after = boot::op_pending_entry(&node, &entry);
                drop(incus);
                fs::remove_dir_all(dir).unwrap();
                assert_eq!(
                    interrupted,
                    (PendingOp::InFlight, Some("prior-uuid".into())),
                    "interrupted replay must NEVER strip or weaken prior_uuid on disk"
                );
                assert_eq!(
                    after,
                    (PendingOp::InFlight, Some("prior-uuid".into())),
                    "second replay must NEVER retire pre-existing UUID-bound marker"
                );
            }
            "clean" => {
                begin("ia-before-crash", "stop");
                fs::write(dir.join("fail-clean"), "").unwrap();
                lc.recover_workspaces();
                assert!(dir.join("clean-attempt").exists());
                let open = lc.workspace_intent(&record).unwrap().pending.is_some();
                let journal = fs::read_to_string(dir.join(INSTANCE_ACTIONS_FILE)).unwrap();
                fs::remove_file(dir.join("fail-clean")).unwrap();
                fs::remove_file(dir.join("clean-attempt")).unwrap();
                lc.recover_workspaces();
                let retried = dir.join("cleaned-ok").exists();
                let closed_after = lc.workspace_intent(&record).unwrap().pending.is_none();
                drop(incus);
                fs::remove_dir_all(dir).unwrap();
                assert!(
                    open && retried && closed_after,
                    "open={open}, retried={retried}, closed_after={closed_after}, journal={journal}"
                );
            }
            other => panic!("unexpected mode {other}"),
        }
    }

    /// Round 26 (Astra HIGH #2): a failed first `workspace clean` in ordinary Stop replay must
    /// keep both Stop journal entries open so the next recovery pass retries `workspace clean`.
    #[test]
    fn workspace_replay_first_clean_failure_keeps_stop_open_and_retries_clean() {
        workspace_replay_regression_case("clean");
    }

    /// Round 26 (Astra HIGH #3): when another Incus operation is active during workspace Stop
    /// recovery, keeping this Stop's temporary `InFlight` marker must defer closing the Stop
    /// journal entries so subsequent recovery / owner Stop retires the marker once idle.
    #[test]
    fn workspace_recovery_defers_temporary_marker_retirement_while_incus_busy_and_retires_when_idle()
     {
        workspace_replay_regression_case("busy");
    }

    /// Round 26 (Astra HIGH #4): a pre-existing UUID-bound `(InFlight, Some(prior_uuid))` marker
    /// must survive interrupted workspace Stop replay (read-only during cleanup) and subsequent
    /// replay passes intact without ever being downgraded to `(InFlight, None)` or retired.
    #[test]
    fn workspace_replay_preserves_preexisting_uuid_bound_pending_across_storage_failure_and_second_pass()
     {
        workspace_replay_regression_case("uuid");
    }

    /// Round 26 (Astra HIGH #5): two consecutive post-rename `sync_all` EIOs in `begin_op_pending`
    /// (both publication and restoration) must leave fail-closed `(InFlight, Some(uuid))` visibly
    /// on disk for subsequent readers and block later Stop until reconciled.
    #[test]
    fn begin_op_pending_double_post_rename_sync_eio_leaves_fail_closed_in_flight_visible() {
        const DIGEST: &str =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let dir = std::env::temp_dir().join(format!(
            "arca-r26-double-sync-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir(&dir).unwrap();
        let incus = FakeIncus::start(
            &dir,
            FakeState {
                server: json!({}),
                projects: vec![],
                instances: vec![],
                pools: vec![],
                networks: vec![],
            },
        )
        .unwrap();
        incus.add_profile(
            "default",
            json!({
                "name": "default",
                "config": {},
                "devices": { "root": { "type": "disk", "pool": "pool1", "path": "/" } }
            }),
        );
        let node: NodeConfig = serde_json::from_value(json!({
            "stateDir": dir,
            "incus": { "socket": incus.socket() },
            "listen": { "unix": dir.join("arca.sock") },
            "tokens": { "hashDir": dir.join("tokens") },
            "kernel": {
                "projects": ["arcak-svc"],
                "droiddProjects": [],
                "serviceCidr": "192.0.2.0/24"
            },
        }))
        .unwrap();
        let node = Arc::new(node);
        let templates_dir = dir.join("templates");
        fs::create_dir_all(&templates_dir).unwrap();
        fs::write(
            templates_dir.join("app.json"),
            json!({
                "name": "app",
                "kind": "oci",
                "image": "registry.example/app",
                "digest": DIGEST,
                "ports": [8080],
                "env": { "MODE": "one" },
                "publishable": false
            })
            .to_string(),
        )
        .unwrap();
        let entry_id = arca_kernel::desired::EntryId("service-app".into());
        let mut plugins = PluginSet::new();
        plugins.add::<arca_netproject::NetProject>().unwrap();
        plugins.add::<Service>().unwrap();
        let verifier = ApprovalVerifier::new(
            "node".into(),
            OwnerKeys::new(
                SshSigVerifier::new(vec![]),
                PasskeyVerifier::refusing(arca_approval::ApprovalRefusal::NoVerifier),
            ),
            FileNonces::open(&dir.join("nonces")).unwrap(),
        );
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                &dir,
                NodeKey::load_or_create(&dir.join("node.key")).unwrap(),
                plugins,
                verifier,
                "node".into(),
                None,
                |retained| {
                    Ok(Box::new(
                        IncusProvider::new(
                            incus.socket().into(),
                            Family {
                                projects: vec!["arcak-svc".into()],
                                scratch: false,
                                droidd_projects: vec![],
                                reserved_cidrs: vec![],
                            },
                            dir.join("secrets"),
                            retained,
                        )
                        .unwrap(),
                    ))
                },
                now_ms(),
            )
            .unwrap(),
        ));
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::clone(&kernel));
        let update_opts = crate::handlers::service_update::UpdateOptions {
            pace: Duration::from_millis(1),
            probe: Arc::new(|_, _, _, _, _| true),
        };
        let (handlers, _) = crate::handlers::service_handlers_with_reach(
            Arc::clone(&kernel),
            Arc::new(now_ms),
            Arc::clone(&node),
            None,
            update_opts,
        );
        let handlers: std::collections::HashMap<_, _> = handlers.into_iter().collect();
        let caller = arca_mcp::Caller {
            token_id: "doctor".into(),
            scope: arca_api::Scope::Doctor,
            tools: None,
            limits: Default::default(),
        };
        handlers["service_create"]
            .call(json!({ "name": "app", "template": "app" }), &caller)
            .expect("create service app");
        let uuid = kernel
            .lock()
            .unwrap()
            .service_uuid(&entry_id, "app")
            .expect("kernel recorded service instance uuid");

        let boot_path = dir.join(crate::boot_unsettled::BOOT_UNSETTLED_FILE);
        fs::write(
            &boot_path,
            json!({
                "version": 1,
                "entries": { "service-app": true },
                "unlisted": false,
                "resume": { "service-app": uuid },
            })
            .to_string(),
        )
        .unwrap();
        fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o600)).unwrap();
        incus.set_instance_status("arcak-svc", "app", "Stopped");
        let actions_before = incus.state_actions("arcak-svc", "app").len();
        crate::boot_unsettled::inject_sync_fault(
            &dir,
            crate::boot_unsettled::OP_PENDING_FILE,
            crate::boot_unsettled::SyncFault::PostRenameEio { skip: 0, count: 2 },
        );
        let failure = lifecycle.run(
            StateAction::Stop,
            "arcak-svc",
            "app",
            "doctor",
            None,
            now_ms(),
        );
        crate::boot_unsettled::clear_sync_fault(&dir, crate::boot_unsettled::OP_PENDING_FILE);
        assert!(
            matches!(failure, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
            "{failure:?}"
        );
        assert_eq!(
            incus.state_actions("arcak-svc", "app").len(),
            actions_before
        );
        assert!(
            crate::boot_unsettled::resume_live(&node, &entry_id, &uuid).unwrap(),
            "owed UUID must survive when begin_op_pending fails"
        );
        assert_eq!(
            crate::boot_unsettled::op_pending_entry(&node, &entry_id),
            (
                crate::boot_unsettled::PendingOp::InFlight,
                Some(uuid.clone())
            ),
            "two consecutive post-rename sync errors MUST leave fail-closed InFlight visibly on disk"
        );
        let retry = lifecycle.run(
            StateAction::Stop,
            "arcak-svc",
            "app",
            "doctor",
            None,
            now_ms() + 2 * crate::boot_unsettled::UNACKED_SETTLE_MS,
        );
        assert!(
            matches!(retry, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
            "fail-closed InFlight must still block later Stop until reconciled: {retry:?}"
        );
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Round 26 (Astra HIGH #6): when `workspace kill` makes `state_dir` read-only and exits
    /// unsuccessfully, Stop must surface `InstanceStateUnavailable` naming BOTH the helper error
    /// AND the pending-record storage failure (while negative controls for open Start/Restart and
    /// UUID-bound markers continue to refuse fail-closed).
    #[test]
    fn workspace_stop_kill_and_pending_storage_failure_surfaces_both_errors_and_keeps_negative_controls()
     {
        use crate::boot_unsettled::{self as boot, PendingOp};
        let dir = std::env::temp_dir().join(format!(
            "arca-r26-guards-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let helper = r#"case "$2 $3" in
            'workspace inspect')
               if [ -e "$1/stopped" ]; then printf '{"root":"%s","running":false}' "$1";
               else printf '{"root":"%s","running":true}' "$1"; fi;;
            'workspace wait') printf 'arca-fc-helper: workspace: workspace %s did not shut down in 30 seconds; its disk is still mapped\n' "$4" >&2; exit 1;;
            'workspace kill') touch "$1/stopped"; chmod 0500 "$1"; echo "simulated kill failure" >&2; exit 1;;
            'workspace clean') touch "$1/cleaned";;
            *) exit 1;;
        esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        let node = Arc::new(node);
        let entry = arca_kernel::desired::EntryId(record.entry_id());
        let lc = InstanceLifecycle::new(
            incus.socket().into(),
            ProjectFamily::new(["arcak-svc"], []).unwrap(),
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::clone(&node), Arc::new(Mutex::new(kernel)));
        let add = |id: &str, action: &str| {
            lc.append(&json!({
                "kind":"begin","id":id,"at_ms":now_ms(),"action":action,
                "project":record.project,"instance":record.instance,"workspace_id":record.id,
            }))
            .unwrap()
        };
        let stop = || {
            lc.run(
                StateAction::Stop,
                &record.project,
                &record.instance,
                "owner",
                None,
                now_ms() + 120_000,
            )
        };
        for action in ["start", "restart"] {
            let earlier = format!("ia-guard-{action}");
            add(&earlier, action);
            let stop_id = format!("ia-stop-{action}");
            add(&stop_id, "stop");
            boot::set_op_pending(&node, &entry, PendingOp::InFlight).unwrap();
            assert!(
                matches!(stop(), Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable")
            );
            assert_eq!(
                boot::op_pending_entry(&node, &entry),
                (PendingOp::InFlight, None)
            );
            assert!(!dir.join("stopped").exists());
            lc.append(&json!({"kind":"end","id":earlier,"outcome":"refused"}))
                .unwrap();
            lc.append(&json!({"kind":"end","id":stop_id,"outcome":"refused"}))
                .unwrap();
        }
        boot::set_op_pending_for(&node, &entry, PendingOp::InFlight, Some("old-binding")).unwrap();
        add("ia-stop-uuid", "stop");
        assert!(
            matches!(stop(), Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable")
        );
        assert_eq!(
            boot::op_pending_entry(&node, &entry),
            (PendingOp::InFlight, Some("old-binding".into()))
        );
        lc.append(&json!({"kind":"end","id":"ia-stop-uuid","outcome":"refused"}))
            .unwrap();
        boot::set_op_pending(&node, &entry, PendingOp::None).unwrap();
        let err = stop();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            dir.join("stopped").exists(),
            "kill must run, result={err:?}"
        );
        assert_eq!(
            boot::op_pending_entry(&node, &entry),
            (PendingOp::InFlight, None)
        );
        let open = lc.workspace_intent(&record).unwrap().pending.is_some();
        let retried = stop();
        let after = boot::op_pending_entry(&node, &entry);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(
            open && retried.is_ok() && after == (PendingOp::None, None),
            "open={open} retry={retried:?} after={after:?}"
        );
        assert!(
            matches!(
                &err,
                Err(CallError::Refused { code, message })
                    if code == "InstanceStateUnavailable"
                        && message.contains("simulated kill failure")
                        && message.contains("service-op-pending.json")
            ),
            "kill + pending-record storage failure must surface InstanceStateUnavailable naming BOTH failures: {err:?}"
        );
    }
}
