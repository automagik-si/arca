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
//! `restart_unfinished` line. Startup uses the journal to recover Firecracker workspaces. An action on one that was cut
//! short when Arca itself ended has no `end` line, so that startup does it again.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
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

mod host_stop;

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
    changer: Option<StateChanger>,
    /// The projects of the node's tenants, when the node may hold any.
    tenants: Option<arca_providers::incus::TenantProjects>,
    retained: Retained,
    journal: PathBuf,
    /// One action at a time. The number is the last id this process gave a journalled action.
    gate: Mutex<u64>,
    after_start: Option<AfterStart>,
    after_stop: Option<AfterStop>,
    workspace: Option<(Arc<crate::config::NodeConfig>, Arc<Mutex<Kernel>>)>,
    /// The kernel's own mark that the host stops, read here without the kernel's lock.
    host_stops: Arc<AtomicBool>,
    /// One writer of the journal at a time: a stop of the host writes to it while another action holds the gate.
    writing: Mutex<()>,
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
    refusal: CallError,
    uuid: Option<String>,
    was: Option<String>,
}

#[derive(Default)]
struct WorkspaceIntent {
    pending: Option<(StateAction, Vec<String>)>,
    superseded: Vec<String>,
    settled_running: Option<bool>,
    repair_aborted: bool,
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
            changer: Some(StateChanger::new(socket, family)),
            tenants: None,
            retained: Arc::new(retained),
            journal: state_dir.join(INSTANCE_ACTIONS_FILE),
            gate: Mutex::new(0),
            after_start: None,
            after_stop: None,
            workspace: None,
            host_stops: Arc::default(),
            writing: Mutex::default(),
        }
    }

    pub(crate) fn without_incus(state_dir: &Path) -> Self {
        Self {
            changer: None,
            tenants: None,
            retained: Arc::new(|| Ok(RetainedEntries::default())),
            journal: state_dir.join(INSTANCE_ACTIONS_FILE),
            gate: Mutex::new(0),
            after_start: None,
            after_stop: None,
            workspace: None,
            host_stops: Arc::default(),
            writing: Mutex::default(),
        }
    }

    pub(crate) fn require_workspace(&self, args: &Value, verb: &str) -> Result<(), CallError> {
        if self.changer.is_some() {
            return Ok(());
        }
        let absent = || crate::handlers::substrate_absent(verb);
        let (node, kernel) = self.workspace.as_ref().ok_or_else(absent)?;
        let project = {
            let kernel = crate::handlers::lock(kernel)?;
            project_of(&kernel, args).map_err(|_| absent())?
        };
        let instance = instance_of(args).map_err(|_| absent())?;
        let record = self
            .workspace_record(&project, &instance)?
            .filter(|record| record.backend.is_some())
            .ok_or_else(absent)?;
        crate::workspace::import::check_lifecycle(node, &record)
    }

    /// The same lifecycle, also over the projects of the tenants whose entries exist, as the kernel keeps them.
    pub fn with_tenants(
        mut self,
        tenants: arca_providers::incus::TenantProjects,
    ) -> InstanceLifecycle {
        self.tenants = Some(tenants);
        self
    }

    pub(crate) fn with_workspace(
        mut self,
        cfg: Arc<crate::config::NodeConfig>,
        kernel: Arc<Mutex<Kernel>>,
    ) -> Self {
        self.host_stops = Arc::clone(
            &kernel
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .host_stops,
        );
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
        let routes_recovered = node.incus.is_none()
            && crate::handlers::recover_standalone_routes(
                node,
                kernel,
                None,
                &[original.entry_id()],
                crate::handlers::now_ms(),
            )?;
        let Some(record) = current_record()? else {
            return Ok(());
        };
        if record.removing {
            return Ok(());
        }
        let lifecycle = take_lifecycle();
        let intent = self.workspace_intent(&record).map_err(workspace::refused)?;
        for id in intent.superseded {
            self.append(&json!({
                "kind": "end", "id": id, "outcome": "superseded",
                "status": null, "code": null, "uuid": null,
            }))
            .map_err(workspace::refused)?;
        }
        let (action, mut pending) = match intent.pending {
            Some(pending) => pending,
            None => {
                if intent.repair_aborted {
                    return Ok(());
                }
                let intended_running = match intent.settled_running {
                    Some(running) => running,
                    None => workspace::intended_running(node, &record)?,
                };
                if !intended_running {
                    return Ok(());
                }
                (StateAction::Start, Vec::new())
            }
        };
        workspace::import::check_lifecycle(node, &record)?;
        let lock = workspace::start_lock(node, &record)?;
        drop(lifecycle);
        drop(write);

        if node.incus.is_none() && !routes_recovered {
            // A surviving VM may have kept an nftables transaction from before a daemon crash.
            // Restore its host-facing ports from the signed record while boot and route edits are excluded.
            let result = workspace::sync_network(node, &record, None);
            let id = record.entry_id();
            let key = crate::kernel::PendingRoute::Workspace(id.clone());
            let mut kernel = kernel.lock().unwrap_or_else(PoisonError::into_inner);
            if let Err(error) = result {
                kernel
                    .unresolved_routes
                    .insert(key, crate::kernel::RouteRecovery::workspace(id));
                return Err(error);
            }
            kernel.unresolved_routes.remove(&key);
        }
        let ready = if pending.is_empty() {
            if workspace::running(node, &record)? {
                return Ok(());
            }
            None
        } else {
            workspace::readiness(node, &record)?
        };
        let mut write = Some(take_write());
        let mut lifecycle = Some(take_lifecycle());
        let Some(record) = current_record()? else {
            return Ok(());
        };
        let (outcome, status, error) = match ready {
            Some(true) => {
                workspace::set_intended_running(node, &record, &lock, true)?;
                if action == StateAction::Stop {
                    eprintln!(
                        "arca: workspace {} is ready; leaving the interrupted stop unapplied",
                        record.name
                    );
                }
                ("recovered_running", Some("Running".into()), None)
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
                let result = Self::workspace_action(
                    node,
                    kernel,
                    action,
                    &record,
                    action_lock,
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
                match result {
                    Ok(done) => {
                        if let Some(after_stop) = &self.after_stop {
                            after_stop(&done.state.name, None);
                        }
                        (done.outcome, Some(done.state.status), None)
                    }
                    Err(error) if self.interrupted(&error) => {
                        // Only Arca's own repeat ends here: what the owner asked for stays open.
                        pending.retain(|id| id.starts_with(RECOVERY_ACTION_PREFIX));
                        ("interrupted", None, Some(error))
                    }
                    Err(error) => ("recovery_failed", None, Some(error)),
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

    /// Whether an action failed only because Arca was ending, with the whole host or alone.
    fn interrupted(&self, error: &CallError) -> bool {
        self.host_stops.load(Ordering::SeqCst)
            || error.refusal().is_some_and(|(_, why)| {
                arca_runners::firecracker::helper::ended_with_the_service(why)
            })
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
        let mut settled_running = None;
        let mut repair_aborted = false;
        for (id, request) in begins {
            match ends.get(&id).map(|outcome| outcome.as_deref()) {
                Some(Some(
                    outcome @ ("stopped" | "already_stopped" | "started" | "restarted"
                    | "recovered_running"),
                )) => {
                    superseded.append(&mut pending);
                    action = None;
                    settled_running = Some(!matches!(outcome, "stopped" | "already_stopped"));
                    repair_aborted = false;
                }
                Some(Some("already_running")) => {
                    // An idempotent start need not mean an earlier start finished.
                    settled_running = Some(true);
                    repair_aborted = false;
                }
                Some(Some("recovery_aborted")) if id.starts_with(RECOVERY_ACTION_PREFIX) => {
                    repair_aborted = true;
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
            settled_running,
            repair_aborted,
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

    pub(crate) fn workspace_import(
        &self,
        tenant: &str,
        name: &str,
        phase: &str,
    ) -> Result<Value, CallError> {
        let (node, kernel) = self.workspace.as_ref().ok_or_else(disabled)?;
        crate::workspace::import::cutover(
            node,
            kernel,
            &self.changer("workspace_import")?,
            tenant,
            name,
            phase,
        )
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
            status: if running { "Running" } else { "Stopped" }.into(),
        })
    }

    fn workspace_action(
        node: &crate::config::NodeConfig,
        kernel: &Mutex<Kernel>,
        action: StateAction,
        record: &crate::service::ServiceConfig,
        lock: File,
        finish: impl FnOnce(crate::workspace::Starting) -> Result<(), CallError>,
    ) -> Result<Done, CallError> {
        use arca_microvm::stop::StopOutcome;

        let mut note = None;
        let start = |lock| {
            let mut starting = crate::workspace::start(node, kernel, record, lock)?;
            note = starting.note.take();
            finish(starting)
        };
        let (changed, outcome, shutdown) = match action {
            StateAction::Stop => {
                let shutdown = crate::workspace::stop_locked(node, record, &lock)?;
                crate::workspace::set_intended_running(node, record, &lock, false)?;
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
                let state = Self::workspace_state(node, record)?;
                if state.status == "Running" {
                    crate::workspace::set_intended_running(node, record, &lock, true)?;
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
                start(lock)?;
                (true, "started", None)
            }
            StateAction::Restart => {
                crate::workspace::check_boot_files(node, record)?;
                let shutdown = crate::workspace::stop_locked(node, record, &lock)?;
                start(lock)?;
                (true, "restarted", Some(shutdown))
            }
        };
        let state = Self::workspace_state(node, record)?;
        if action == StateAction::Stop && state.status != "Stopped" {
            return Err(crate::workspace::refused("the workspace is still running"));
        }
        let mut message = format!(
            "workspace {} is {}",
            record.name,
            state.status.to_ascii_lowercase()
        );
        // An imported VM has no agent of Arca's, so the request through Firecracker is the way it is asked.
        let imported = crate::workspace::imported(record);
        match shutdown {
            Some(StopOutcome::Firecracker) if !imported => {
                message.push_str(" after using the Firecracker shutdown fallback");
            }
            Some(StopOutcome::Guest | StopOutcome::Firecracker) => {
                message.push_str(" after a clean shutdown");
            }
            Some(StopOutcome::Killed) => {
                message.push_str(" after a forced shutdown (Firecracker received SIGKILL)");
                if imported {
                    message.push_str(&format!(
                        ": the guest did not shut down within {} seconds. A guest kernel without a keyboard driver never sees the request; the next start uses the node's current kernel",
                        arca_microvm::stop::IMPORTED_STOP_SECONDS
                    ));
                }
            }
            Some(StopOutcome::AlreadyStopped) | None => {}
        }
        if let Some(note) = note {
            message.push_str("; ");
            message.push_str(&note);
        }
        Ok(Done {
            state,
            changed,
            outcome,
            message,
        })
    }

    /// The state writer for this call: the configured family, and the tenant projects as they are now.
    fn changer(&self, verb: &str) -> Result<StateChanger, CallError> {
        let changer = self
            .changer
            .as_ref()
            .ok_or_else(|| crate::handlers::substrate_absent(verb))?;
        Ok(self
            .tenants
            .as_ref()
            .and_then(|tenants| tenants.snapshot().ok())
            .and_then(|projects| {
                changer
                    .with_tenants(projects.iter().map(String::as_str))
                    .ok()
            })
            .unwrap_or_else(|| changer.clone()))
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
        self.changer = Some(changer);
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
        let changer = self.changer("instance lifecycle")?;
        if !changer.allows(project) {
            return Err(not_arca(
                project,
                instance,
                "its project is outside the kernel's project family",
            ));
        }
        let state = changer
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
        let writes = if let Some(record) = self.workspace_record(project, instance)? {
            if action != StateAction::Stop {
                record
                    .ensure_not_removing()
                    .map_err(crate::workspace::refused)?;
            }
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
            if action != StateAction::Stop {
                record
                    .ensure_not_removing()
                    .map_err(crate::workspace::refused)?;
            }
            let (node, kernel) = self.workspace.as_ref().expect("workspace record");
            crate::workspace::import::check_lifecycle(node, &record)?;
            if node.incus.is_none() && action != StateAction::Stop {
                crate::handlers::recover_standalone_routes(
                    node,
                    kernel,
                    None,
                    &[record.entry_id()],
                    now_ms,
                )?;
            }
            record.backend.is_some().then_some(record)
        } else {
            None
        };
        if workspace.is_none() && self.changer.is_none() {
            return Err(crate::handlers::substrate_absent("instance lifecycle"));
        }
        let workspace_lock = workspace
            .as_ref()
            .map(|record| {
                let (node, _) = self.workspace.as_ref().expect("workspace record");
                crate::workspace::start_lock(node, record)
            })
            .transpose()?;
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
        let outcome = if let (Some(record), Some(lock)) = (&workspace, workspace_lock) {
            let (node, kernel) = self.workspace.as_ref().expect("workspace record");
            Self::workspace_action(node, kernel, action, record, lock, |starting| {
                // The guest accepted the start. Only this workspace stays locked.
                drop(lifecycle.take());
                drop(write.take());
                let ready = starting.wait();
                write = take_write();
                lifecycle = Some(take_lifecycle());
                starting.finish(kernel, record, ready)
            })
            .map_err(|refusal| Stopped {
                refusal,
                uuid: None,
                was: None,
            })
        } else {
            self.act(action, project, instance, &id)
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
                "outcome": match &stopped.refusal {
                    CallError::Refused { code, .. } if code == RESTART_UNKNOWN => "unknown",
                    CallError::Refused { code, .. } if code.ends_with("Failed") => "failed",
                    _ => "refused",
                },
                "code": match &stopped.refusal {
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
        // Without an end the next start of Arca does it again.
        let interrupted = workspace.is_some()
            && outcome
                .as_ref()
                .is_err_and(|stopped| self.interrupted(&stopped.refusal));
        if !interrupted && self.append(&end).is_err() {
            eprintln!("arca: the end of instance action {id} was not journalled");
        }
        // The gate is not held while a guest is waited for: another instance's action need not wait for it.
        drop(lifecycle);
        drop(write);
        let mut done = match outcome {
            Ok(done) => done,
            Err(stopped) => return Err(stopped.refusal),
        };
        if workspace.is_none()
            && action != StateAction::Stop
            && done.state.status == "Running"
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
        Ok(json!({
            "project": done.state.project,
            "instance": done.state.name,
            "action": action.as_str(),
            "status": done.state.status,
            "changed": done.changed,
            "message": done.message,
        }))
    }

    fn act(
        &self,
        action: StateAction,
        project: &str,
        instance: &str,
        id: &str,
    ) -> Result<Done, Stopped> {
        let before_read = |refusal| Stopped {
            refusal,
            uuid: None,
            was: None,
        };
        let seen = self.target(project, instance).map_err(before_read)?;
        let named = format!("the instance {instance} in project {project}");
        let (send, changed_words, outcome) = match (action, seen.status.as_str()) {
            (StateAction::Start, "Running") => {
                return Ok(Done {
                    message: format!("{named} is already running; nothing was started"),
                    state: seen,
                    changed: false,
                    outcome: "already_running",
                });
            }
            (StateAction::Stop, "Stopped") => {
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
            (StateAction::Stop, "Running") => {
                (StateAction::Stop, format!("stopped {named}"), "stopped")
            }
            (StateAction::Restart, "Running") => (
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
                    refusal: refused(
                        "InstanceStateUnsupported",
                        format!(
                            "{named} is {}; Arca starts, stops and restarts only a running or a stopped instance",
                            shown_status(status)
                        ),
                    ),
                    uuid: seen.uuid.clone(),
                    was: Some(seen.status.clone()),
                });
            }
        };
        if send == StateAction::Restart {
            return self.restart(&seen, &named, id);
        }
        let changer = self.changer(action.as_str()).map_err(before_read)?;
        match changer.change(&seen, send) {
            Ok(state) => Ok(Done {
                state,
                changed: true,
                outcome,
                message: changed_words,
            }),
            // The writer refused before it sent the change: the instance was recreated after the owner check. Nothing was
            // sent, so this is a refusal and not a failed change.
            Err(IncusError::Refused(why)) => Err(Stopped {
                refusal: changed_refusal(&named, &why),
                uuid: seen.uuid.clone(),
                was: Some(seen.status.clone()),
            }),
            Err(error) => {
                // What the instance is now is read again, so the refusal says what is true and not what was asked.
                let now = self
                    .changer(action.as_str())
                    .ok()
                    .and_then(|changer| changer.read(project, instance).ok())
                    .map(|state| shown_status(&state.status))
                    .unwrap_or_else(|| "in an unknown state".to_string());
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
                    refusal: refused(
                        match action {
                            StateAction::Start => "InstanceStartFailed",
                            StateAction::Stop => "InstanceStopFailed",
                            StateAction::Restart => "InstanceRestartFailed",
                        },
                        format!("{named} was not {verb}: {error}. It is {now} now.{grace}"),
                    ),
                    uuid: seen.uuid.clone(),
                    was: Some(seen.status.clone()),
                })
            }
        }
    }

    /// Restarts a running instance. A restart that fails once it was sent is followed by a read of the instance, and one
    /// that is stopped then is sent one plain start ([`InstanceLifecycle::start_after_restart`]). A restart Incus has not
    /// finished by the writer's deadline is waited on for half a deadline more: the instance's state means nothing while
    /// it runs, since Incus reports a restarting instance stopped until its start half comes up, and a start sent then
    /// would join that restart. One still running after that is sent nothing more.
    fn restart(&self, seen: &InstanceState, named: &str, id: &str) -> Result<Done, Stopped> {
        let stopped = |refusal| Stopped {
            refusal,
            uuid: seen.uuid.clone(),
            was: Some(seen.status.clone()),
        };
        let changer = self.changer("instance_restart").map_err(stopped)?;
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
                            Ok(state) if state.is_running() => {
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
                        return Err(stopped(refused(
                            RESTART_UNKNOWN,
                            format!(
                                "{named} has not finished restarting: {late}, and {} after it was sent {why}. Arca sent nothing more, so it does not start the instance twice. Its state is not known until Incus ends that restart; read it again then, and run instance_start if it is stopped. Arca forces nothing.",
                                spoken(first + first / 2)
                            ),
                        )));
                    }
                }
            }
        };
        // A request Incus did not answer in time names no operation: the restart may be running, so nothing is started.
        let unanswered = failure.unfinished.is_none()
            && failure.sent
            && matches!(failure.error, IncusError::Timeout);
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
            return Err(stopped(refused(
                RESTART_UNKNOWN,
                format!(
                    "{failed}; Incus may have taken the restart and still be working on it, so Arca sent nothing more. It is {now} now; read it again in a minute, and run instance_start if it is stopped. Arca forces nothing."
                ),
            )));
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
        let changer = self
            .changer("instance_restart")
            .map_err(|refusal| Stopped {
                refusal,
                uuid: seen.uuid.clone(),
                was: Some(seen.status.clone()),
            })?
            .with_deadline(deadline);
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
            && state.is_running()
            && state.uuid == seen.uuid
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
            refusal: refused(
                "InstanceRestartFailed",
                format!(
                    "{sent}, and that start failed too: {start_error}. It is {now} now. Arca sends no other start and forces nothing; run instance_start once what stops it is put right."
                ),
            ),
            uuid: seen.uuid.clone(),
            was: Some(seen.status.clone()),
        })
    }

    fn rotated_journal(&self) -> PathBuf {
        self.journal.with_extension("jsonl.1")
    }

    /// Appends one line and syncs it. A journal that is not a private regular file is refused, never replaced.
    fn append(&self, row: &Value) -> std::io::Result<()> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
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

pub(crate) fn require_tenant_tool(caller: &Caller, verb: &str) -> Result<(), CallError> {
    if !caller
        .tools
        .as_ref()
        .is_some_and(|tools| tools.iter().any(|tool| tool == verb))
    {
        return Err(refused(
            "NotAllowed",
            format!("{verb} inside a tenant is for a token whose tool allowlist names {verb}"),
        ));
    }
    Ok(())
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
        if let Some(answer) = crate::handlers::gpu_service_handlers::power(
            &self.kernel,
            self.action,
            &args,
            caller,
            (self.clock)(),
        )? {
            return Ok(answer);
        }
        if let Some(answer) = crate::handlers::workload_handlers::power(
            &self.kernel,
            self.action,
            &args,
            caller,
            (self.clock)(),
        )? {
            return Ok(answer);
        }
        lifecycle.require_workspace(&args, self.action.as_str())?;
        if lifecycle.changer.is_none() {
            crate::handlers::workload_handlers::caller_allowed(
                self.action.as_str(),
                &args,
                caller,
            )?;
        }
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
                require_tenant_tool(caller, self.action.as_str())?;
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

    pub(super) fn workspace_fixture(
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
            "source": {}, "pool": "pool1", "bridge": "arca-svc", "start": false,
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

    #[test]
    fn workspace_import_prepare_with_local_storage_leaves_the_source_running() {
        assert_import_leaves_the_source_running(
            "local",
            r#"case "$2 $3" in
                'workspace storage') printf '"local"';;
                'workspace rootfs-exists') printf true;;
                *) exit 1;;
            esac"#,
            "requires workspaceStorage=rbd",
        );
    }

    /// Once the source is stopped, it is too late to learn that the workspace cannot boot.
    #[test]
    fn workspace_import_prepare_with_a_refused_boot_file_leaves_the_source_running() {
        for (file, how) in [
            ("vmlinux", "echo \"vmlinux must be root's\" >&2; exit 1"),
            (
                "workspace.ext4",
                "echo \"workspace.ext4 must be root's\" >&2; exit 1",
            ),
            ("vmlinux", "printf false"),
            ("workspace.ext4", "printf false"),
        ] {
            let helper = format!(
                r#"case "$2 $3 $4" in
                    'workspace storage ') printf '"rbd"';;
                    'workspace rootfs-exists {file}') {how};;
                    'workspace rootfs-exists '*) printf true;;
                    *) exit 1;;
                esac"#
            );
            let why = if how.ends_with("exit 1") {
                " must be root's"
            } else {
                " is missing"
            };
            assert_import_leaves_the_source_running("file", &helper, &format!("{file}{why}"));
        }
    }

    fn assert_import_leaves_the_source_running(tag: &str, helper: &str, why: &str) {
        let dir = std::env::temp_dir().join(format!("arca-ws-import-{}-{tag}", std::process::id()));
        let (incus, mut node, mut kernel, mut record) = workspace_fixture(&dir, helper);
        node.kernel.workspace_microvm = Some(WorkspaceMicrovm {
            tenant: None,
            rootfs: "workspace.ext4".into(),
            live_move: false,
        });
        let tenant = "aaaaaaaa";
        record.name = "legacy".into();
        record.instance = "legacy".into();
        record.id = Some(crate::service::fresh_id().unwrap());
        record.pool = "incus".into();
        record.backend = None;
        record.tenant = Some(crate::service::TenantRef {
            id: tenant.into(),
            block: "192.0.2.0/29".into(),
            front: None,
            deploy: None,
        });
        let id = record.entry_id();
        kernel
            .propose(
                vec![EntryChange::Put(service_entry(
                    &id,
                    "arca.service",
                    json!(record),
                ))],
                now_ms(),
            )
            .unwrap();
        incus.add_instance(json!({
            "project":record.project, "name":record.instance, "type":"virtual-machine", "status":"Running",
            "config": {
                (arca_kernel::ownership::KERNEL_ENTRY_KEY): id,
                (crate::service::TEMPLATE_KEY): record.template,
                (crate::service::ADDRESS_KEY): record.ipv4,
                "boot.autostart": "true"
            },
            "devices": {"root":{"type":"disk","pool":"incus","path":"/"}}
        }));
        let family = ProjectFamily::new([record.project.as_str()], []).unwrap();
        let changer = StateChanger::new(incus.socket().into(), family.clone());
        let lifecycle = InstanceLifecycle::new(
            incus.socket().into(),
            family,
            || Ok(Default::default()),
            &dir,
        )
        .with_workspace(Arc::new(node), Arc::new(Mutex::new(kernel)));
        let handler = crate::workspace::import::Import(Some(Arc::new(lifecycle)));
        let error = handler
            .call(
                json!({"tenant":tenant,"name":record.name,"phase":"prepare"}),
                &Caller {
                    token_id: "admin".into(),
                    scope: arca_api::Scope::Admin,
                    tools: None,
                    limits: Default::default(),
                },
            )
            .unwrap_err();
        let refusal = error.refusal().unwrap().1;
        assert!(refusal.contains(why), "{refusal}");
        assert!(!dir.join(format!("workspace-import-{id}.json")).exists());
        let source = changer.read(&record.project, &record.instance).unwrap();
        assert_eq!(source.status, "Running");
        assert_eq!(source.own_config["boot.autostart"], "true");
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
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

    /// `note` is what the answer adds to "workspace workspace is running".
    fn assert_workspace_rootfs(
        action: StateAction,
        configured: Option<&str>,
        expected: &str,
        note: &str,
    ) {
        let tag = format!("{}-{}", action.as_str(), configured.unwrap_or("stored"));
        let dir = std::env::temp_dir().join(format!("arca-ws-{}-{tag}", std::process::id()));
        let helper = r#"
            dir=$1; shift
            case "$1 $2" in
                'workspace inspect')
                    running=false
                    if [ -f "$dir/booted" ]; then running=true; fi
                    printf '{"root":"%s","running":%s}' "$dir" "$running";;
                'workspace rootfs-exists')
                    if [ "$3" = refused.ext4 ]; then
                        printf 'refused.ext4 must belong to root\n' >&2
                        exit 1
                    fi
                    if [ -f "$dir/$3" ]; then printf true; else printf false; fi;;
                'workspace clean')
                    printf 'clean\n' >> "$dir/calls"
                    rm -f "$dir/jail";;
                'workspace boot')
                    if [ -e "$dir/jail" ]; then
                        printf 'the jail ws-%s exists already\n' "$3" >&2
                        exit 1
                    fi
                    printf 'boot\n' >> "$dir/calls"
                    printf '%s' "$5" > "$dir/booted"
                    printf '{"root":"%s"}' "$dir";;
                *) exit 1;;
            esac"#;
        let (incus, mut node, kernel, record) = workspace_fixture(&dir, helper);
        node.kernel.workspace_microvm = configured.map(|rootfs| WorkspaceMicrovm {
            tenant: None,
            rootfs: rootfs.into(),
            live_move: false,
        });
        // The stored root file may be gone when the start takes the current one.
        for file in ["vmlinux", expected] {
            fs::write(dir.join(file), []).unwrap();
        }
        fs::write(dir.join("jail"), []).unwrap();
        fs::write(dir.join("volume"), "retained").unwrap();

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
        let answer = if action == StateAction::Start {
            let handler = LifecycleHandler {
                action: ActionKind::InstanceStart,
                kernel: Arc::clone(&kernel),
                clock: Arc::new(now_ms),
                lifecycle: Some(Arc::clone(&lifecycle)),
            };
            handler.call(
                json!({"project": record.project, "instance": record.instance}),
                &Caller {
                    scope: Scope::Doctor,
                    token_id: "test".into(),
                    tools: None,
                    limits: Default::default(),
                },
            )
        } else {
            // The handler asks for an approval first.
            lifecycle.run(
                action,
                &record.project,
                &record.instance,
                "test",
                None,
                now_ms(),
            )
        }
        .unwrap();
        assert_eq!(answer["status"], "Running");
        assert_eq!(
            answer["message"],
            format!("workspace workspace is running{note}")
        );
        api.join().unwrap();
        let (gates_were_free, competing) = agent.join().unwrap();
        assert!(gates_were_free, "readiness must leave both node gates free");
        assert_eq!(competing.len(), 3);
        for result in competing {
            assert!(matches!(result, Err(CallError::Refused { code, message })
                if code == "WorkspaceMicrovm" && message.contains("still starting")));
        }
        assert_eq!(
            fs::read_to_string(dir.join("calls")).unwrap(),
            match action {
                StateAction::Restart => "clean\nclean\nboot\n",
                _ => "clean\nboot\n",
            }
        );
        assert_eq!(fs::read_to_string(dir.join("volume")).unwrap(), "retained");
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
        for action in [StateAction::Start, StateAction::Restart] {
            assert_workspace_rootfs(action, Some("current.ext4"), "current.ext4", "");
        }
    }

    #[test]
    fn starting_a_workspace_without_a_node_image_uses_its_stored_image() {
        for action in [StateAction::Start, StateAction::Restart] {
            assert_workspace_rootfs(action, None, "workspace.ext4", "");
        }
    }

    const MISSING: &str = "started with workspace.ext4; missing.ext4 was refused: \
         missing.ext4 is missing from the Firecracker image folder";
    const REFUSED: &str = "started with workspace.ext4; refused.ext4 was refused: \
         the root helper's workspace failed (exit status: 1): refused.ext4 must belong to root";

    /// Otherwise the owner takes the new image, perhaps a security fix, for the running one.
    #[test]
    fn a_start_that_falls_back_to_the_stored_image_says_so_in_its_answer_and_in_the_log() {
        const CHILD: &str = "ARCA_TEST_FALLBACK_LOG";
        if std::env::var_os(CHILD).is_some() {
            for action in [StateAction::Start, StateAction::Restart] {
                for (file, note) in [("missing.ext4", MISSING), ("refused.ext4", REFUSED)] {
                    let note = format!("; {note}");
                    assert_workspace_rootfs(action, Some(file), "workspace.ext4", &note);
                }
            }
            return;
        }
        let test = "lifecycle::tests::\
             a_start_that_falls_back_to_the_stored_image_says_so_in_its_answer_and_in_the_log";
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{log}");
        for note in [MISSING, REFUSED] {
            let line = format!("arca: workspace workspace {note}\n");
            assert_eq!(log.matches(&line).count(), 2, "{line}{log}");
        }
    }

    #[test]
    fn a_workspace_restart_with_a_refused_boot_file_leaves_the_guest_running() {
        for (configured, files, why) in [
            (None, "workspace.ext4", &["vmlinux is missing"][..]),
            (
                None,
                "refused:vmlinux workspace.ext4",
                &["vmlinux must belong to root"],
            ),
            (None, "vmlinux", &["workspace.ext4 is missing"]),
            (
                None,
                "vmlinux refused:workspace.ext4",
                &["workspace.ext4 must belong to root"],
            ),
            // The stored one is no way out, and the owner has to hear about both.
            (
                Some("new.ext4"),
                "vmlinux refused:new.ext4",
                &["workspace.ext4 is missing", "new.ext4 must belong to root"],
            ),
        ] {
            let backend = json!({"type": "firecracker", "rootfs": "workspace.ext4"});
            assert_restart_leaves_the_guest_running(backend, configured, files, why);
        }
    }

    #[test]
    fn an_imported_vms_restart_with_a_refused_kernel_leaves_the_guest_running() {
        for (files, why) in [
            ("", "vmlinux is missing"),
            ("refused:vmlinux", "vmlinux must belong to root"),
        ] {
            let backend = json!({
                "type": "imported", "vcpu": 1, "memMib": 512, "diskImage": "vm.ext4", "bytes": 4096
            });
            assert_restart_leaves_the_guest_running(backend, None, files, &[why]);
        }
    }

    /// Once the guest is stopped, it is too late to learn that it cannot boot again.
    fn assert_restart_leaves_the_guest_running(
        backend: Value,
        configured: Option<&str>,
        files: &str,
        why: &[&str],
    ) {
        let kind = backend["type"].as_str().unwrap().to_owned();
        let dir =
            std::env::temp_dir().join(format!("arca-ws-restart-{}-{kind}", std::process::id()));
        let helper = format!(
            r#"
            dir=$1; shift
            case "$1 $2" in
                'workspace inspect')
                    running=true
                    if [ -e "$dir/down" ]; then running=false; fi
                    printf '{{"root":"%s","running":%s}}' "$dir" "$running";;
                'workspace rootfs-exists')
                    case " {files} " in
                        *" refused:$3 "*) printf '%s must belong to root\n' "$3" >&2; exit 1;;
                        *" $3 "*) printf true;;
                        *) printf false;;
                    esac;;
                'workspace wait')
                    touch "$dir/down"
                    if [ "$4" = 35 ]; then printf true; fi;;
                'workspace clean') ;;
                *) exit 1;;
            esac"#
        );
        let (incus, mut node, kernel, mut record) = workspace_fixture(&dir, &helper);
        node.kernel.workspace_microvm = configured.map(|rootfs| WorkspaceMicrovm {
            tenant: None,
            rootfs: rootfs.into(),
            live_move: false,
        });
        record.backend = Some(serde_json::from_value(backend).unwrap());
        let lock = crate::workspace::start_lock(&node, &record).unwrap();
        let answer = InstanceLifecycle::workspace_action(
            &node,
            &Mutex::new(kernel),
            StateAction::Restart,
            &record,
            lock,
            |_| panic!("a refused file starts nothing"),
        );
        let running = crate::workspace::running(&node, &record).unwrap();
        drop(incus);
        fs::remove_dir_all(dir).unwrap();

        assert!(running, "{kind} {files}: the guest was stopped");
        let Err(error) = answer else {
            panic!("{kind} {files}: the restart was not refused");
        };
        let refusal = error.refusal().unwrap().1;
        for why in why {
            assert!(refusal.contains(why), "{why}: {refusal}");
        }
    }

    /// The old image's own trouble must not hide that the new one was refused.
    #[test]
    fn a_failed_start_with_the_stored_image_also_says_why_the_new_one_was_refused() {
        let dir = std::env::temp_dir().join(format!("arca-ws-both-{}", std::process::id()));
        let helper = r#"case "$2 $3" in
            'workspace inspect') printf '%s' '{"root":"/jail/root","running":false}';;
            'workspace rootfs-exists') printf '%s must belong to root\n' "$4" >&2; exit 1;;
            'workspace clean') ;;
            'workspace boot') printf '%s is damaged\n' "$6" >&2; exit 1;;
            *) exit 1;;
        esac"#;
        let (incus, mut node, kernel, record) = workspace_fixture(&dir, helper);
        node.kernel.workspace_microvm = Some(WorkspaceMicrovm {
            tenant: None,
            rootfs: "new.ext4".into(),
            live_move: false,
        });
        let lock = crate::workspace::start_lock(&node, &record).unwrap();
        let answer = crate::workspace::start(&node, &Mutex::new(kernel), &record, lock);
        drop(incus);
        fs::remove_dir_all(dir).unwrap();

        let Err(error) = answer else {
            panic!("the start was not refused");
        };
        let refusal = error.refusal().unwrap().1;
        for why in ["workspace.ext4 is damaged", "new.ext4 must belong to root"] {
            assert!(refusal.contains(why), "{why}: {refusal}");
        }
    }

    /// Another guest's helper, just being started, has a copy of the lock until it runs.
    #[test]
    fn a_lock_that_was_let_go_is_free_while_a_new_helper_still_has_a_copy() {
        let dir = std::env::temp_dir().join(format!("arca-ws-lock-{}", std::process::id()));
        let (incus, node, _, record) = workspace_fixture(&dir, "exit 1");
        let lock = crate::workspace::start_lock(&node, &record).unwrap();
        let copy = lock.try_clone().unwrap();
        drop(lock);
        let helper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            drop(copy);
        });
        let next = crate::workspace::start_lock(&node, &record);
        helper.join().unwrap();
        // One that an action really holds is refused.
        let held = crate::workspace::start_lock(&node, &record).is_err();
        drop(incus);
        fs::remove_dir_all(dir).unwrap();
        assert!(next.is_ok() && held);
    }

    /// Checking the images can take a while, and the host may stop meanwhile.
    #[test]
    fn no_workspace_boots_once_the_host_stops() {
        let dir = std::env::temp_dir().join(format!("arca-ws-hoststop-{}", std::process::id()));
        let helper = r#"case "$2 $3" in
            'workspace inspect') printf '%s' '{"root":"/jail/root","running":false}';;
            'workspace rootfs-exists') printf true;;
            'workspace clean') ;;
            'workspace boot') touch "$1/booted"; exit 1;;
            *) exit 1;;
        esac"#;
        let (incus, node, kernel, record) = workspace_fixture(&dir, helper);
        kernel.host_stops.store(true, Ordering::SeqCst);
        let lock = crate::workspace::start_lock(&node, &record).unwrap();
        let answer = crate::workspace::start(&node, &Mutex::new(kernel), &record, lock);
        let booted = dir.join("booted").exists();
        // The owner wanted it to run, and the next start of Arca reads that.
        let wanted = crate::workspace::intended_running(&node, &record).unwrap();
        drop(incus);
        fs::remove_dir_all(dir).unwrap();

        assert!(!booted && wanted);
        let Err(error) = answer else {
            panic!("the start was not refused");
        };
        let refusal = error.refusal().unwrap().1;
        assert!(refusal.contains("the host stops"), "{refusal}");
    }

    /// The host's stop writes while another action holds the gate. Two that rotated the file would lose its older half.
    #[test]
    fn two_writers_do_not_rotate_the_journal_twice() {
        let dir = std::env::temp_dir().join(format!("arca-ws-rotate-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let lifecycle = InstanceLifecycle::without_incus(&dir);
        for _ in 0..50 {
            lifecycle.append(&json!({})).unwrap();
            let journal = OpenOptions::new().write(true).open(&lifecycle.journal);
            journal.unwrap().set_len(MAX_JOURNAL_BYTES + 1).unwrap();
            let together = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        together.wait();
                        lifecycle.append(&json!({})).unwrap();
                    });
                }
            });
            let older = fs::metadata(lifecycle.rotated_journal()).unwrap().len();
            assert!(older > MAX_JOURNAL_BYTES, "{older}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn startup_recovery_leaves_a_ready_guest_running() {
        assert_startup_recovery("settled-ready", None, Some(0), "", None);
    }

    #[test]
    fn startup_recovery_leaves_a_live_unready_guest_running() {
        assert_startup_recovery("settled-unready", None, None, "", None);
    }

    #[test]
    fn startup_recovers_settled_running_after_a_host_crash() {
        assert_startup_recovery("post-crash-settled", None, None, "clean\nboot\n", None);
    }

    #[test]
    fn startup_recovers_legacy_started_workspace_without_a_journal() {
        assert_startup_recovery("post-crash-legacy", None, None, "clean\nboot\n", None);
    }

    #[test]
    fn startup_recovers_a_firecracker_workspace_without_incus() {
        assert_startup_recovery("post-crash-no-incus", None, None, "clean\nboot\n", None);
    }

    #[test]
    fn startup_recovers_running_marker_without_a_journal() {
        assert_startup_recovery("post-crash-marker", None, None, "clean\nboot\n", None);
    }

    #[test]
    fn startup_preserves_a_workspace_that_was_explicitly_stopped() {
        assert_startup_recovery("post-crash-stopped", None, None, "", None);
    }

    #[test]
    fn startup_preserves_a_workspace_that_was_never_started() {
        assert_startup_recovery("post-crash-never", None, None, "", None);
    }

    #[test]
    fn startup_recovers_other_workspaces_after_one_fails() {
        assert_startup_recovery(
            "post-crash-isolation",
            None,
            None,
            "clean\nclean\nboot\n",
            None,
        );
    }

    #[test]
    fn startup_does_not_repeat_an_interrupted_automatic_start() {
        assert_startup_recovery(
            "post-crash-aborted",
            Some("start"),
            None,
            "",
            Some("recovery_aborted"),
        );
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
            "stop\nclean\nclean\nboot\n",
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
        let (incus, node, kernel, record) = workspace_fixture(
            &dir,
            r#"case "$2 $3" in
                'workspace inspect') printf '%s' '{"root":"/jail/root","running":true}';;
                *) touch "$1/helper-changed"; exit 1;;
            esac"#,
        );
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

        let helper_changed = dir.join("helper-changed").exists();
        let journal = fs::read_to_string(&lifecycle.journal).unwrap();
        drop(incus);
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            !helper_changed,
            "superseded actions must never change the guest"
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
            "stop\nclean\nclean\nboot\n",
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
                        if [ -f "$dir/up" ] && { [ ! -s "$dir/up" ] || [ "$3" = "$(cat "$dir/up")" ]; }; then
                            running=true
                        fi
                        printf '{"root":"%s","running":%s}' "$dir" "$running";;
                    'workspace rootfs-exists') printf true;;
                    'workspace wait')
                        test ! -e "$dir/up";;
                    'workspace clean')
                        test ! -e "$dir/up" || exit 1
                        rm -f "$dir/mapped"
                        printf 'clean\n' >> "$dir/calls";;
                    'workspace boot')
                        if [ -e "$dir/up" ] || [ -e "$dir/mapped" ]; then
                            printf 'the jail ws-%s exists already\n' "$3" >&2
                            exit 1
                        fi
                        if [ -f "$dir/fail" ] && [ "$3" = "$(cat "$dir/fail")" ]; then
                            printf 'the workspace could not boot\n' >&2
                            exit 1
                        fi
                        printf '%s' "$3" > "$dir/up"
                        touch "$dir/ready" "$dir/mapped"
                        printf 'boot\n' >> "$dir/calls"
                        printf '{"root":"%s"}' "$dir";;
                    'workspace remove'|'workspace kill')
                        printf '%s\n' "$2" >> "$dir/calls"; exit 1;;
                    *) exit 1;;
                esac"#;
        let (incus, mut node, mut kernel, record) = workspace_fixture(&dir, helper);
        if tag == "post-crash-no-incus" {
            node.incus = None;
        }
        let post_crash = tag.starts_with("post-crash-");
        if (!post_crash && tag != "superseded") || tag == "post-crash-stopped" {
            fs::write(dir.join("up"), []).unwrap();
        }
        if tag != "superseded" && tag != "post-crash-never" {
            fs::write(dir.join("mapped"), []).unwrap();
        }
        if matches!(tag, "settled-ready" | "post-crash-stopped") {
            fs::write(dir.join("ready"), []).unwrap();
        }
        fs::write(dir.join("calls"), []).unwrap();
        fs::write(dir.join("volume"), "retained").unwrap();
        let mut isolation_records = Vec::new();
        if tag == "post-crash-isolation" {
            let mut other = record.clone();
            other.name = "workspace-other".into();
            other.instance = other.name.clone();
            other.id = Some(format!("svc_{}", "1".repeat(32)));
            other.ipv4 = "192.0.2.3".into();
            kernel
                .propose(
                    vec![EntryChange::Put(service_entry(
                        &other.entry_id(),
                        "arca.service",
                        serde_json::to_value(&other).unwrap(),
                    ))],
                    now_ms(),
                )
                .unwrap();
            isolation_records = crate::handlers::service_entries(kernel.entries())
                .into_iter()
                .map(|(_, record)| record)
                .collect();
            assert_eq!(isolation_records.len(), 2);
            fs::write(
                dir.join("fail"),
                isolation_records[0].id.as_deref().unwrap(),
            )
            .unwrap();
        }
        let state = dir.join("workspace-microvms").join(record.entry_id());
        if matches!(tag, "post-crash-legacy" | "post-crash-stopped") {
            fs::create_dir_all(&state).unwrap();
            fs::write(state.join("started"), "previous boot").unwrap();
        }
        let set_marker = |record: &ServiceConfig, running| {
            let lock = crate::workspace::start_lock(&node, record).unwrap();
            crate::workspace::set_intended_running(&node, record, &lock, running).unwrap();
            // Closing it is not enough: a helper that another test is just starting has a copy until it runs.
            lock.unlock().unwrap();
        };
        if matches!(tag, "post-crash-marker" | "post-crash-no-incus") {
            set_marker(&record, true);
        }
        if tag == "post-crash-settled" {
            set_marker(&record, false);
        }
        for record in &isolation_records {
            set_marker(record, true);
        }
        let kernel = Arc::new(Mutex::new(kernel));
        let writes = kernel.lock().unwrap().write_gate();
        let lifecycle = match &node.incus {
            Some(incus) => InstanceLifecycle::new(
                incus.socket.clone(),
                ProjectFamily::new(["arcak-svc"], []).unwrap(),
                || Ok(Default::default()),
                &dir,
            ),
            None => InstanceLifecycle::without_incus(&dir),
        };
        let lifecycle = Arc::new(lifecycle.with_workspace(Arc::new(node), kernel));
        let id = if matches!(tag, "repair" | "post-crash-aborted") {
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
        if matches!(
            tag,
            "settled-ready"
                | "settled-unready"
                | "post-crash-settled"
                | "post-crash-stopped"
                | "post-crash-aborted"
        ) {
            begin("settled", "start", record.id.as_deref());
            lifecycle
                .append(&json!({"kind": "end", "id": "settled", "outcome": "started"}))
                .unwrap();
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

        if tag == "post-crash-stopped" {
            let answer = lifecycle
                .run(
                    StateAction::Stop,
                    &record.project,
                    &record.instance,
                    "test",
                    None,
                    now_ms(),
                )
                .unwrap();
            assert_eq!(answer["status"], "Stopped");
            assert_eq!(answer["changed"], true);
            assert_eq!(fs::read(state.join("desired_state")).unwrap(), b"stopped");
            assert_eq!(
                fs::read_to_string(dir.join("calls")).unwrap(),
                "stop\nclean\n"
            );
            fs::write(dir.join("calls"), []).unwrap();
        }
        lifecycle.recover_workspaces();
        if tag == "post-crash-aborted" {
            lifecycle.recover_workspaces();
        }
        if tag == "post-crash-stopped" {
            assert!(
                !dir.join("up").exists(),
                "a settled stop must prevent recovery"
            );
            fs::rename(&lifecycle.journal, dir.join("saved-journal")).unwrap();
            lifecycle.recover_workspaces();
            assert!(
                !dir.join("up").exists(),
                "a stopped marker must prevent recovery without a journal"
            );
            fs::rename(dir.join("saved-journal"), &lifecycle.journal).unwrap();
        }

        drop(UnixStream::connect(dir.join(VSOCK_SOCKET)));
        drop(UnixStream::connect(dir.join(API_SOCKET)));
        drop(UnixStream::connect(dir.join(API_SOCKET)));
        let (probes, probes_before_stop, gates_free) = guest.join().unwrap();
        firecracker.join().unwrap();
        let calls = fs::read_to_string(dir.join("calls")).unwrap();
        let running = dir.join("up").exists();
        let mapped = dir.join("mapped").exists();
        let volume = fs::read_to_string(dir.join("volume")).unwrap();
        if expected.contains("boot") {
            let started = isolation_records.last().unwrap_or(&record);
            let (node, _) = lifecycle.workspace.as_ref().unwrap();
            assert_eq!(
                InstanceLifecycle::workspace_state(node, started)
                    .unwrap()
                    .status,
                "Running"
            );
            if let Some(failed) = isolation_records.first() {
                assert_eq!(
                    InstanceLifecycle::workspace_state(node, failed)
                        .unwrap()
                        .status,
                    "Stopped"
                );
            }
            let marker = dir
                .join("workspace-microvms")
                .join(started.entry_id())
                .join("desired_state");
            assert_eq!(fs::read(&marker).unwrap(), b"running");
            assert_eq!(
                fs::metadata(marker).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let journal = fs::read_to_string(lifecycle.rotated_journal()).unwrap_or_default()
            + &fs::read_to_string(&lifecycle.journal).unwrap_or_default();
        drop(incus);
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(calls, expected, "{tag}");
        assert_eq!(volume, "retained");
        assert_eq!(
            running,
            expected.contains("boot")
                || (!post_crash && tag != "superseded" && expected != "stop\nclean\n"),
            "{tag}"
        );
        assert_eq!(mapped, running || tag == "post-crash-aborted", "{tag}");
        match tag {
            "start" | "stop" | "already-running" => {
                assert!(probes_before_stop.unwrap() >= 2, "{tag}");
            }
            "transient" => assert_eq!(probes, 2, "{tag}"),
            "repair" => assert!(probes >= 2, "{tag}"),
            "post-crash-settled"
            | "post-crash-legacy"
            | "post-crash-marker"
            | "post-crash-no-incus"
            | "post-crash-isolation" => {
                assert_eq!(probes, 1, "{tag}");
            }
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
        if post_crash {
            let recovery: Vec<_> = rows
                .iter()
                .filter(|row| {
                    row["kind"] == "begin"
                        && row["id"]
                            .as_str()
                            .unwrap()
                            .starts_with(RECOVERY_ACTION_PREFIX)
                })
                .collect();
            let assert_recovery = |row: &Value, record: &ServiceConfig, outcome| {
                assert_eq!(row["workspace_id"], record.id.as_deref().unwrap());
                assert_eq!(row["action"], "start");
                assert!(row.get("proposal").is_none());
                assert!(row.get("token_id").is_none());
                assert_eq!(end(row["id"].as_str().unwrap()), Some(outcome));
            };
            match tag {
                "post-crash-settled"
                | "post-crash-legacy"
                | "post-crash-marker"
                | "post-crash-no-incus" => {
                    assert_eq!(recovery.len(), 1);
                    assert_recovery(recovery[0], &record, "started");
                }
                "post-crash-isolation" => {
                    assert_eq!(recovery.len(), 2);
                    assert_recovery(recovery[0], &isolation_records[0], "recovery_failed");
                    assert_recovery(recovery[1], &isolation_records[1], "started");
                }
                "post-crash-aborted" => assert_eq!(recovery.len(), 1),
                _ => assert!(recovery.is_empty()),
            }
        }
    }

    pub(super) fn answer_firecracker(request: &str, mut stream: BufReader<UnixStream>) {
        firecracker_body(request, &mut stream);
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 204 OK\r\n\r\n")
            .unwrap();
    }

    pub(super) fn firecracker_body(request: &str, stream: &mut BufReader<UnixStream>) -> Value {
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
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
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
}
