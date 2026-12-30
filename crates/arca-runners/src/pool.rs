//! The controller of one pool.
//!
//! Per size class it keeps `min(max, warm + assigned)` runners alive, where `assigned` is GitHub's count of the class's
//! jobs that are assigned and not finished, and as long as the pool's budget has room. Each runner is one machine:
//! made, handed one just-in-time configuration, watched until its runner exits, its logs read, destroyed. A machine is
//! never reused. A machine that never took a job is destroyed too, its runner removed from GitHub first, so GitHub
//! never hands a job to a runner whose machine is going. A runner with a job is never ended by the pool. A machine
//! whose destroy fails keeps its share of the budget and is destroyed again later.
//!
//! A machine a later run can find again ([`Launcher::place`]) is on record from before its runner starts until it is
//! over. At its start the pool takes those machines up and watches them to their end; a machine of the pool that it
//! does not know (one an earlier run left with no record) is destroyed, at the start and by a sweep every few minutes.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use crate::access::{Access, AccessError, JobRef, MintRequest};
use crate::config::PoolConfig;
use crate::launcher::{LaunchError, Launcher, MachineSpec, RunnerStart};
use crate::record::{JobRecord, MACHINE_RECORD_V, MachineRecord, Recorder};
use crate::scaleset::{ApiError, JobMessage, Message, ScaleSetClient, Statistics};
use crate::signin::SignInBoard;
use crate::time::{now_ms, parse_rfc3339};

/// How long a machine may take from its create until its agent answers.
pub const READY_TIMEOUT: Duration = Duration::from_secs(300);
/// The first pause between two readiness reads of a booting machine; it doubles up to [`READY_POLL_MAX`].
pub const READY_POLL_FIRST: Duration = Duration::from_millis(20);
pub const READY_POLL_MAX: Duration = Duration::from_millis(500);
/// How long a runner may go on after GitHub said its job finished before its machine is ended: a runner exits on its
/// own once its one job is done, so one still running is stuck. A runner whose job is still running is never ended.
pub const COMPLETED_GRACE: Duration = Duration::from_secs(600);
/// How long an idle runner waits for a job before its machine is replaced by a fresh one.
pub const IDLE_MAX: Duration = Duration::from_secs(3600);
/// How long an idle runner above the wanted count is kept before its machine goes.
pub const IDLE_GRACE: Duration = Duration::from_secs(300);
/// How often the pool looks for machines of its own that it does not know.
pub const SWEEP_EVERY: Duration = Duration::from_secs(300);
/// Failed reads in a row after which a runner without a job is given up. A runner with a job is never given up.
pub const WATCH_FAILURES_MAX: u32 = 60;
/// The pause after a failed read of a runner before the next.
pub const WATCH_RETRY: Duration = Duration::from_secs(5);
/// How long a runner that GitHub would not remove waits before the pool asks again.
pub const RETIRE_RETRY: Duration = Duration::from_secs(30);
/// The longest pause before a class tries again after failures.
pub const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// The pauses after GitHub answers 409 to a session, one per answer in a row, then the last again: another session is
/// open on the scale set (another node's, or one an earlier run left and could not close, which GitHub ends by itself
/// after some minutes).
pub const CONFLICT_PAUSES: [Duration; 5] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(30),
];
/// How long closing a session may take.
pub const CLOSE_WAIT: Duration = Duration::from_secs(5);
/// A read of a runner that says "not exited" sooner than this is followed by a pause of this long: a guest that never
/// got a start answers at once.
const WATCH_PAUSE: Duration = Duration::from_millis(100);

/// The pool's clocks. The defaults are the constants above; tests shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    pub ready: Duration,
    pub completed_grace: Duration,
    pub idle_max: Duration,
    pub idle_grace: Duration,
    pub sweep_every: Duration,
    pub retire_retry: Duration,
    pub watch_retry: Duration,
    /// The first pause after a failure; it doubles up to `backoff_max`.
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    /// The pauses after a session is refused because another is open.
    pub conflict: [Duration; 5],
    /// How long closing a session may take.
    pub close: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            ready: READY_TIMEOUT,
            completed_grace: COMPLETED_GRACE,
            idle_max: IDLE_MAX,
            idle_grace: IDLE_GRACE,
            sweep_every: SWEEP_EVERY,
            retire_retry: RETIRE_RETRY,
            watch_retry: WATCH_RETRY,
            backoff_base: Duration::from_secs(5),
            backoff_max: BACKOFF_MAX,
            conflict: CONFLICT_PAUSES,
            close: CLOSE_WAIT,
        }
    }
}

impl Timing {
    /// The pause after `failures` failures: the base doubled per failure, at most the max.
    fn backoff(&self, failures: u32) -> Duration {
        self.backoff_max
            .min(self.backoff_base.saturating_mul(1 << failures.min(10)))
    }

    /// The pause after the `conflicts`th 409 in a row, counted from 1.
    pub(crate) fn conflict_pause(&self, conflicts: usize) -> Duration {
        self.conflict[conflicts.clamp(1, self.conflict.len()) - 1]
    }
}

fn ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Where a machine is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Being made, booting, or being handed its runner.
    Booting,
    /// Its runner is registered and waits for a job.
    Idle,
    /// Its runner runs a job.
    Busy,
    /// Its runner exited or it is being ended: its logs are read and it is destroyed.
    Ending,
}

#[derive(Debug)]
struct Machine {
    /// The class's index in the config. None for a machine taken up whose class the config no longer has.
    class: Option<usize>,
    /// The class's name, its scale set's.
    scale_set: String,
    /// What the machine is charged to the budget, and gives back.
    cpu: u32,
    memory: u64,
    phase: Phase,
    created_ms: u64,
    runner_start_ms: Option<u64>,
    idle_since_ms: u64,
    started: Option<JobMessage>,
    completed: Option<JobMessage>,
    completed_ms: Option<u64>,
    mint_id: Option<u64>,
    runner_id: Option<u64>,
    cancel: Arc<AtomicBool>,
}

#[derive(Debug, Default, Clone, Copy)]
struct ClassState {
    scale_set_id: Option<u64>,
    assigned: i64,
    failures: u32,
    retry_at_ms: u64,
}

#[derive(Debug, Default)]
struct State {
    classes: Vec<ClassState>,
    machines: BTreeMap<String, Machine>,
    cpu_used: u32,
    memory_used: u64,
    stopping: bool,
}

/// One class as the pool sees it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassStatus {
    pub scale_set: String,
    pub scale_set_id: Option<u64>,
    pub assigned: i64,
    pub booting: u32,
    pub idle: u32,
    pub busy: u32,
    pub ending: u32,
}

/// The pool now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolStatus {
    pub classes: Vec<ClassStatus>,
    pub cpu_used: u32,
    pub memory_used_mib: u64,
}

/// One pool's controller.
pub struct Pool<A: Access, L: Launcher> {
    config: PoolConfig,
    client: Arc<ScaleSetClient<A>>,
    launcher: Arc<L>,
    signin: SignInBoard,
    recorder: Recorder,
    owner: String,
    timing: Timing,
    state: Mutex<State>,
}

impl<A: Access, L: Launcher> Pool<A, L> {
    /// A controller for `config`. `owner` names this node in GitHub's sessions.
    pub fn new(
        config: PoolConfig,
        client: Arc<ScaleSetClient<A>>,
        launcher: Arc<L>,
        signin: SignInBoard,
        recorder: Recorder,
        owner: &str,
    ) -> Arc<Self> {
        Self::with_timing(
            config,
            client,
            launcher,
            signin,
            recorder,
            owner,
            Timing::default(),
        )
    }

    /// The same, with its own clocks.
    pub fn with_timing(
        config: PoolConfig,
        client: Arc<ScaleSetClient<A>>,
        launcher: Arc<L>,
        signin: SignInBoard,
        recorder: Recorder,
        owner: &str,
        timing: Timing,
    ) -> Arc<Self> {
        let classes = vec![ClassState::default(); config.classes.len()];
        Arc::new(Self {
            config,
            client,
            launcher,
            signin,
            recorder,
            owner: owner.to_string(),
            timing,
            state: Mutex::new(State {
                classes,
                ..State::default()
            }),
        })
    }

    pub fn config(&self) -> &PoolConfig {
        &self.config
    }

    pub fn client(&self) -> &Arc<ScaleSetClient<A>> {
        &self.client
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn signin(&self) -> &SignInBoard {
        &self.signin
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn say(&self, text: &str) {
        eprintln!("arca: runners: pool {}: {text}", self.config.name);
    }

    pub(crate) fn timing(&self) -> &Timing {
        &self.timing
    }

    /// Runs one change of the pool's records on a blocking thread: a sync to a busy disk can take seconds.
    pub(crate) async fn record<T: Send + 'static>(
        self: &Arc<Self>,
        change: impl FnOnce(&Recorder) -> std::io::Result<T> + Send + 'static,
    ) -> std::io::Result<T> {
        let pool = Arc::clone(self);
        tokio::task::spawn_blocking(move || change(&pool.recorder))
            .await
            .unwrap_or_else(|error| Err(std::io::Error::other(error)))
    }

    /// Runs the pool until `stop` turns true: takes up the machines on record, removes what else an earlier run left,
    /// starts one listener per class, sweeps for unknown machines every few minutes and old logs every hour. On stop,
    /// the listeners close their sessions and the machines without a job go. A pool whose records cannot be read does
    /// not start: which machines run a job is not known.
    pub async fn run(self: Arc<Self>, stop: watch::Receiver<bool>) {
        let (taken, unreadable) = match self.take_up().await {
            Ok(found) => found,
            Err(error) => {
                self.say(&format!(
                    "its machine records could not be read, the pool does not start: {error}"
                ));
                return;
            }
        };
        self.sweep_unknown(true).await;
        for name in unreadable {
            self.forget(&name).await;
        }
        // Watched only now: a machine that ends at once is still one the sweep above knows.
        for (name, cancel) in taken {
            tokio::spawn(Arc::clone(&self).taken_up(name, cancel));
        }
        self.recorder.sweep();
        let mut listeners = Vec::new();
        for class in 0..self.config.classes.len() {
            listeners.push(tokio::spawn(crate::listener::listen(
                Arc::clone(&self),
                class,
                stop.clone(),
            )));
        }
        let mut stop_wait = stop.clone();
        let mut logs = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(3600),
            Duration::from_secs(3600),
        );
        let every = self.timing.sweep_every;
        let mut unknown = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        loop {
            tokio::select! {
                () = crate::listener::stopped(&mut stop_wait) => break,
                _ = logs.tick() => { self.recorder.sweep(); }
                _ = unknown.tick() => { self.sweep_unknown(false).await; }
            }
        }
        for listener in listeners {
            let _ = listener.await;
        }
        self.stop_machines().await;
    }

    /// Takes up what an earlier run's records name, before anything is ended or asked of GitHub's queue: a machine
    /// that lives is the pool's again, charged in full even above the budget; one that is gone is recorded and its
    /// runner removed. Returns the machines to watch, and the names of the records that cannot be read, whose
    /// machines the sweep ends as unknown ones.
    async fn take_up(
        self: &Arc<Self>,
    ) -> std::io::Result<(Vec<(String, Arc<AtomicBool>)>, Vec<String>)> {
        let found = self.record(Recorder::machines).await?;
        let mut taken = Vec::new();
        for record in found.machines {
            if self.launcher.place(&record.name).is_none() {
                self.gone(record).await;
                continue;
            }
            let class = self
                .config
                .classes
                .iter()
                .position(|class| class.scale_set_name() == record.scale_set);
            // Without a job on record the runner may still hold one: GitHub is asked to remove it, and keeps one that
            // does.
            let cancel = Arc::new(AtomicBool::new(record.job.is_none()));
            self.say(&format!("taking up machine {}", record.name));
            let mut state = self.lock();
            state.cpu_used = state.cpu_used.saturating_add(record.cpu);
            state.memory_used = state.memory_used.saturating_add(record.memory_mib);
            state.machines.insert(
                record.name.clone(),
                Machine {
                    class,
                    scale_set: record.scale_set,
                    cpu: record.cpu,
                    memory: record.memory_mib,
                    phase: if record.job.is_some() {
                        Phase::Busy
                    } else {
                        Phase::Idle
                    },
                    created_ms: record.created_ms,
                    runner_start_ms: Some(record.runner_start_ms),
                    idle_since_ms: now_ms(),
                    started: record.job,
                    completed: None,
                    completed_ms: None,
                    mint_id: Some(record.mint_id),
                    runner_id: Some(record.runner_id),
                    cancel: Arc::clone(&cancel),
                },
            );
            taken.push((record.name, cancel));
        }
        let mut unreadable = Vec::new();
        for file in found.unreadable {
            self.say(&format!(
                "the machine record machines/{file} cannot be read: its machine is ended"
            ));
            unreadable.push(file.strip_suffix(".json").unwrap_or(&file).to_string());
        }
        Ok((taken, unreadable))
    }

    /// A machine on record that is no more: its runner leaves GitHub, its job line is written and its record forgotten.
    async fn gone(self: &Arc<Self>, record: MachineRecord) {
        let name = record.name;
        let why = "the machine was gone when Arca started";
        self.say(&format!("machine {name}: {why}"));
        if let Err(error) = self.client.remove_runner(record.runner_id).await {
            self.say(&format!(
                "runner {name} could not be removed from GitHub: {error}"
            ));
        }
        let line = self.job_record(
            &name,
            record.scale_set,
            record.job.unwrap_or_default(),
            record.created_ms,
            Some(record.runner_start_ms),
            Some(why.to_string()),
        );
        self.write_job(&line);
        self.forget(&name).await;
    }

    /// Forgets a machine's record. One that stays is said: the next start would find it without its machine.
    async fn forget(self: &Arc<Self>, name: &str) {
        let forgotten = name.to_string();
        if let Err(error) = self
            .record(move |recorder| recorder.forget_machine(&forgotten))
            .await
        {
            self.say(&format!(
                "machine {name}: its record could not be removed: {error}"
            ));
        }
    }

    /// The job line of a machine that is over, with no exit and no logs.
    fn job_record(
        &self,
        name: &str,
        class: String,
        job: JobMessage,
        created_ms: u64,
        runner_start_ms: Option<u64>,
        note: Option<String>,
    ) -> JobRecord {
        JobRecord {
            runner: name.to_string(),
            class,
            launcher: self.launcher.kind().map(str::to_owned),
            repository: if job.owner_name.is_empty() {
                job.repository_name.clone()
            } else {
                format!("{}/{}", job.owner_name, job.repository_name)
            },
            workflow_ref: job.job_workflow_ref.clone(),
            run_id: job.workflow_run_id,
            job_id: job.job_id.clone(),
            job_name: job.job_display_name.clone(),
            event: job.event_name.clone(),
            result: job.result.clone(),
            queued_at: job.queue_time.clone(),
            assigned_at: job.runner_assign_time.clone(),
            finished_at: job.finish_time.clone(),
            queue_seconds: queue_seconds(&job),
            boot_seconds: runner_start_ms.map(|start| seconds(start.saturating_sub(created_ms))),
            connect_seconds: connect_seconds(&job.runner_assign_time, created_ms, runner_start_ms),
            machine_seconds: seconds(now_ms().saturating_sub(created_ms)),
            runner_exit: None,
            logs: None,
            note,
        }
    }

    fn write_job(&self, record: &JobRecord) {
        if let Err(error) = self.recorder.job(record) {
            self.say(&format!("the job record could not be written: {error}"));
        }
    }

    /// Destroys every machine of the pool that the pool does not know: at start, those with no record (a kernel that
    /// stopped leaves none behind for long); later, one an earlier run left that could not be listed or destroyed
    /// then. Its runner, if GitHub still lists it, is removed too. A machine is known from before its create until
    /// after its destroy, so a machine being made or ended is never taken for an unknown one.
    async fn sweep_unknown(&self, at_start: bool) {
        let launcher = Arc::clone(&self.launcher);
        let names = match blocking(move || launcher.existing()).await {
            Ok(names) => names,
            Err(error) => {
                self.say(&format!(
                    "the pool's machines could not be listed, the sweep tries again in {} s: {error}",
                    self.timing.sweep_every.as_secs()
                ));
                return;
            }
        };
        for name in names {
            if self.lock().machines.contains_key(&name) {
                continue;
            }
            let why = if at_start {
                "left by an earlier run"
            } else {
                "not known to the pool"
            };
            self.say(&format!("removing machine {name}, {why}"));
            let launcher = Arc::clone(&self.launcher);
            let gone = name.clone();
            if let Err(error) = blocking(move || launcher.destroy(&gone)).await {
                self.say(&format!("machine {name} could not be removed: {error}"));
            }
            if let Ok(Some(runner)) = self.client.get_runner_by_name(&name).await {
                let _ = self.client.remove_runner(runner.id).await;
            }
        }
    }

    /// Ends the machines whose runner has no job, and waits for every machine to be gone or busy.
    async fn stop_machines(&self) {
        {
            let mut state = self.lock();
            state.stopping = true;
            for machine in state.machines.values() {
                if machine.phase != Phase::Busy {
                    machine.cancel.store(true, Ordering::SeqCst);
                }
            }
        }
        for _ in 0..600 {
            let left = self
                .lock()
                .machines
                .values()
                .filter(|machine| machine.phase != Phase::Busy)
                .count();
            if left == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The scale set of a class: found by name in the runner group, made when there is none, and given the class's
    /// labels when GitHub's differ.
    pub(crate) async fn scale_set(&self, class: usize) -> Result<u64, ApiError> {
        let config = &self.config.classes[class];
        let group = match self.config.runner_group_id {
            Some(group) => group,
            None => self
                .client
                .access()
                .runner_group(&self.config.binding)
                .await
                .map_err(ApiError::Access)?
                .ok_or_else(|| {
                    ApiError::Access(AccessError::Refused(
                        "the GitHub connection has no runner group yet".to_string(),
                    ))
                })?,
        };
        let name = config.scale_set_name();
        let id = match self.client.get_scale_set(group, name).await? {
            Some(found) => {
                let mut theirs: Vec<&str> = found
                    .labels
                    .iter()
                    .map(|label| label.name.as_str())
                    .collect();
                let mut ours: Vec<&str> = config.labels.iter().map(String::as_str).collect();
                theirs.sort_unstable();
                ours.sort_unstable();
                if theirs != ours {
                    self.say(&format!(
                        "scale set {name}: setting its labels to {}",
                        config.labels.join(",")
                    ));
                    self.client
                        .update_scale_set(found.id, group, name, &config.labels)
                        .await?;
                }
                found.id
            }
            None => {
                self.say(&format!(
                    "scale set {name}: creating it in runner group {group}"
                ));
                self.client
                    .create_scale_set(group, name, &config.labels)
                    .await?
                    .id
            }
        };
        self.lock().classes[class].scale_set_id = Some(id);
        Ok(id)
    }

    /// How many runners GitHub may count on for a class: its machines now, plus what the free budget holds, up to
    /// its max; none while the launcher cannot make the class's machines yet.
    pub fn capacity(&self, class: usize) -> u32 {
        let config = &self.config.classes[class];
        // A class the launcher cannot make yet (its Firecracker snapshot is being made) has no room at all.
        if !self.launcher.class_ready(config.cpu, config.memory) {
            return 0;
        }
        let state = self.lock();
        let live = live_of(&state, class);
        let free_cpu = self.config.budget.cpu.saturating_sub(state.cpu_used) / config.cpu.max(1);
        let free_memory =
            self.config.budget.memory.saturating_sub(state.memory_used) / config.memory.max(1);
        let more = u32::try_from(u64::from(free_cpu).min(free_memory)).unwrap_or(u32::MAX);
        live.saturating_add(more).min(config.max)
    }

    /// Takes the statistics GitHub sent with a session or a message.
    pub fn statistics(&self, class: usize, statistics: Option<Statistics>) {
        if let Some(statistics) = statistics {
            self.lock().classes[class].assigned = statistics.total_assigned_jobs.max(0);
        }
    }

    /// Takes one message of a class's queue: jobs that started and finished, and the statistics.
    pub fn message(self: &Arc<Self>, class: usize, message: &Message) {
        let mut attach = Vec::new();
        {
            let mut state = self.lock();
            for job in &message.started {
                if let Some(machine) = state.machines.get_mut(&job.runner_name)
                    && machine.phase != Phase::Ending
                {
                    machine.phase = Phase::Busy;
                    machine.started = Some(job.clone());
                    if let Some(mint) = machine.mint_id {
                        attach.push((mint, job.clone()));
                    }
                }
            }
            for job in &message.completed {
                if let Some(machine) = state.machines.get_mut(&job.runner_name) {
                    machine.completed = Some(job.clone());
                    machine.completed_ms = Some(now_ms());
                }
            }
        }
        for job in &message.completed {
            let queued = queue_seconds(job)
                .map_or_else(String::new, |seconds| format!(", queued {seconds:.1}s"));
            self.say(&format!(
                "job {} of {} on {}: {}{queued}",
                job.job_display_name, job.repository_name, job.runner_name, job.result
            ));
        }
        for (mint, job) in attach {
            let access = Arc::clone(self.client.access());
            tokio::spawn(async move {
                access
                    .attach_job(
                        mint,
                        JobRef {
                            repo: format!("{}/{}", job.owner_name, job.repository_name),
                            run_id: u64::try_from(job.workflow_run_id).ok(),
                            job_id: Some(job.job_id.clone()),
                            job_name: Some(job.job_display_name.clone()),
                            workflow_ref: Some(job.job_workflow_ref.clone())
                                .filter(|text| !text.is_empty()),
                        },
                    )
                    .await;
            });
        }
        self.statistics(class, message.statistics);
        self.reconcile(class);
    }

    /// Puts each job the message says started on its machine's record, so a later run knows the machine holds it. A
    /// machine with no record is nothing to say.
    pub(crate) async fn keep_jobs(self: &Arc<Self>, message: &Message) {
        for job in &message.started {
            let noted = job.clone();
            if let Err(error) = self
                .record(move |recorder| recorder.note_job(&noted.runner_name, &noted))
                .await
            {
                self.say(&format!(
                    "machine {}: its job could not be recorded: {error}",
                    job.runner_name
                ));
            }
        }
    }

    /// Starts the machines a class wants and has room for, and ends one idle machine above what it wants.
    pub fn reconcile(self: &Arc<Self>, class: usize) {
        let config = &self.config.classes[class];
        let makeable = self.launcher.class_ready(config.cpu, config.memory);
        let mut spawn = Vec::new();
        {
            let mut state = self.lock();
            if state.stopping {
                return;
            }
            let now = now_ms();
            let assigned = u32::try_from(state.classes[class].assigned).unwrap_or(u32::MAX);
            let wanted = config.warm.saturating_add(assigned).min(config.max);
            let mut live = live_of(&state, class);
            while live < wanted
                && makeable
                // A machine taken up can end before the class's listener has its scale set.
                && state.classes[class].scale_set_id.is_some()
                && now >= state.classes[class].retry_at_ms
                && state.cpu_used + config.cpu <= self.config.budget.cpu
                && state.memory_used + config.memory <= self.config.budget.memory
            {
                let name = loop {
                    let name = machine_name(&self.config.name, class);
                    if !state.machines.contains_key(&name) {
                        break name;
                    }
                };
                let cancel = Arc::new(AtomicBool::new(false));
                state.cpu_used += config.cpu;
                state.memory_used += config.memory;
                state.machines.insert(
                    name.clone(),
                    Machine {
                        class: Some(class),
                        scale_set: config.scale_set_name().to_string(),
                        cpu: config.cpu,
                        memory: config.memory,
                        phase: Phase::Booting,
                        created_ms: now,
                        runner_start_ms: None,
                        idle_since_ms: now,
                        started: None,
                        completed: None,
                        completed_ms: None,
                        mint_id: None,
                        runner_id: None,
                        cancel: Arc::clone(&cancel),
                    },
                );
                spawn.push((name, cancel));
                live += 1;
            }
            if live > wanted {
                let grace = ms(self.timing.idle_grace);
                if let Some(extra) = state.machines.values().find(|machine| {
                    machine.class == Some(class)
                        && machine.phase == Phase::Idle
                        && now.saturating_sub(machine.idle_since_ms) > grace
                }) {
                    extra.cancel.store(true, Ordering::SeqCst);
                }
            }
        }
        for (name, cancel) in spawn {
            tokio::spawn(Arc::clone(self).machine(class, name, cancel));
        }
    }

    /// One new machine's whole life, and what follows it.
    async fn machine(self: Arc<Self>, class: usize, name: String, cancel: Arc<AtomicBool>) {
        let outcome = self.machine_life(class, &name, &cancel).await;
        self.finish(name, &cancel, outcome).await;
    }

    /// The rest of the life of a machine an earlier run made, and what follows it.
    async fn taken_up(self: Arc<Self>, name: String, cancel: Arc<AtomicBool>) {
        let outcome = self.watch(&name, &cancel).await;
        self.finish(name, &cancel, outcome).await;
    }

    /// What follows a machine's life: its logs, its destroy, the job line, its share of the budget, the class's backoff
    /// and a reconcile.
    async fn finish(
        self: Arc<Self>,
        name: String,
        cancel: &AtomicBool,
        outcome: Result<Option<i64>, String>,
    ) {
        if let Some(machine) = self.lock().machines.get_mut(&name) {
            machine.phase = Phase::Ending;
        }
        let exit = match &outcome {
            Ok(Some(code)) => Some(*code),
            _ => None,
        };
        let launcher = Arc::clone(&self.launcher);
        let pulled = name.clone();
        let logs = match blocking(move || launcher.collect_logs(&pulled)).await {
            Ok(Some(bytes)) => match self.recorder.logs(&name, &bytes) {
                Ok(path) => Some(path),
                Err(error) => {
                    self.say(&format!(
                        "machine {name}: its logs could not be kept: {error}"
                    ));
                    None
                }
            },
            Ok(None) | Err(_) => None,
        };
        let mut destroyed = self.destroy(&name).await;
        // GitHub's JobCompleted can trail the runner's exit by a poll: wait a little for it, so the record has the result.
        // A class that is gone has no listener to bring it.
        for _ in 0..150 {
            let waiting = self.lock().machines.get(&name).is_some_and(|machine| {
                machine.class.is_some() && machine.started.is_some() && machine.completed.is_none()
            });
            if !waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let machine = self.lock().machines.get(&name).map(|machine| {
            (
                machine.runner_id,
                machine.started.clone(),
                machine.completed.clone(),
                machine.created_ms,
                machine.runner_start_ms,
                machine.class,
                machine.scale_set.clone(),
            )
        });
        let Some((runner_id, started, completed, created_ms, runner_start_ms, class, scale_set)) =
            machine
        else {
            return;
        };
        let ran = started.is_some();
        if !ran && let Some(runner) = runner_id {
            // A runner that never took a job stays registered on GitHub until removed. An idle runner the pool ended
            // was removed before its machine went; this one exited or failed on its own.
            if let Err(error) = self.client.remove_runner(runner).await {
                self.say(&format!(
                    "runner {name} could not be removed from GitHub: {error}"
                ));
            }
        }
        // A runner that exits with an error before it took a job refused its configuration, or the image cannot run
        // it: a failure, as one before the runner started is.
        let refused = matches!(outcome, Ok(Some(code)) if code != 0) && !ran;
        let mut note = match &outcome {
            Ok(Some(code)) if refused => {
                Some(format!("the runner exited {code} before it took a job"))
            }
            Ok(_) => None,
            Err(why) => Some(why.clone()),
        };
        if let Err(error) = &destroyed {
            let failed = format!("the machine could not be destroyed, trying again: {error}");
            note = Some(note.map_or_else(|| failed.clone(), |why| format!("{why}; {failed}")));
        }
        if let Some(why) = &note {
            self.say(&format!("machine {name}: {why}"));
        }
        // A failure before the runner started, or a runner that refused its configuration, is the machine's, the
        // image's or the credential's: the class waits before the next try, longer each time, so a broken image or
        // credential does not spin. Set before anything below is awaited: a poll's reconcile meanwhile keeps to it.
        if let Some(class) = class {
            let mut state = self.lock();
            let class_state = &mut state.classes[class];
            if note.is_some()
                && (runner_start_ms.is_none() || refused)
                && !cancel.load(Ordering::SeqCst)
            {
                class_state.failures = class_state.failures.saturating_add(1);
                class_state.retry_at_ms = now_ms() + ms(self.timing.backoff(class_state.failures));
            } else if runner_start_ms.is_some() && !refused {
                class_state.failures = 0;
                class_state.retry_at_ms = 0;
            }
        }
        let job = completed.or(started).unwrap_or_default();
        self.write_job(&JobRecord {
            runner_exit: exit,
            logs,
            ..self.job_record(
                &name,
                scale_set,
                job,
                created_ms,
                runner_start_ms,
                note.clone(),
            )
        });
        // Forgotten before any further try to destroy: a machine that is left then has no record, and the next start
        // ends it.
        self.forget(&name).await;
        // A machine that is not destroyed keeps its share of the budget, ending, until a destroy succeeds.
        let mut tries: u32 = 0;
        while destroyed.is_err() {
            tries = tries.saturating_add(1);
            tokio::time::sleep(self.timing.backoff(tries)).await;
            destroyed = self.destroy(&name).await;
        }
        {
            let mut state = self.lock();
            let Some(machine) = state.machines.remove(&name) else {
                return;
            };
            state.cpu_used = state.cpu_used.saturating_sub(machine.cpu);
            state.memory_used = state.memory_used.saturating_sub(machine.memory);
        }
        if let Some(class) = class {
            self.reconcile(class);
        }
    }

    /// One destroy of a machine; a machine that is gone already is destroyed.
    async fn destroy(&self, name: &str) -> Result<(), LaunchError> {
        let launcher = Arc::clone(&self.launcher);
        let doomed = name.to_string();
        let result = blocking(move || launcher.destroy(&doomed)).await;
        if let Err(error) = &result {
            self.say(&format!("machine {name} could not be destroyed: {error}"));
        }
        result
    }

    /// Takes an idle runner off GitHub before its machine goes, so no job is handed to it on the way. `false` when
    /// GitHub kept it (it has just been given a job, or the call failed): the machine stays.
    async fn retire(&self, name: &str) -> bool {
        let runner = self
            .lock()
            .machines
            .get(name)
            .and_then(|machine| machine.runner_id);
        let Some(runner) = runner else {
            return true;
        };
        match self.client.remove_runner(runner).await {
            Ok(()) => {
                if let Some(machine) = self.lock().machines.get_mut(name) {
                    machine.runner_id = None;
                }
                true
            }
            Err(error) => {
                self.say(&format!(
                    "runner {name} is kept: GitHub did not remove it ({error})"
                ));
                false
            }
        }
    }

    /// Makes the machine, hands it its runner, and watches it. `Ok(Some(code))` when the runner exited, `Ok(None)`
    /// when the machine was ended without it, `Err` with what failed.
    async fn machine_life(
        self: &Arc<Self>,
        class: usize,
        name: &str,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Option<i64>, String> {
        let config = &self.config.classes[class];
        let spec = MachineSpec {
            name: name.to_string(),
            cpu: config.cpu,
            memory_mib: config.memory,
            disk_gib: config.disk_gib,
        };
        let scale_set_id = self.lock().classes[class]
            .scale_set_id
            .ok_or("the class has no scale set yet")?;
        // The machine boots (or is restored) while the signer mints its runner configuration: neither waits for the
        // other. A machine that is ready in a second would otherwise wait for GitHub's round trip after it.
        let boot = async {
            let launcher = Arc::clone(&self.launcher);
            blocking(move || launcher.create(&spec))
                .await
                .map_err(|error| format!("the machine could not be made: {error}"))?;
            let started = std::time::Instant::now();
            // The first reads come quickly, for a machine that is ready at once; then every half second at most.
            let mut pause = READY_POLL_FIRST;
            loop {
                if cancel.load(Ordering::SeqCst) {
                    return Ok(false);
                }
                let launcher = Arc::clone(&self.launcher);
                let probed = name.to_string();
                if blocking(move || launcher.ready(&probed))
                    .await
                    .map_err(|error| format!("the machine could not be read: {error}"))?
                {
                    return Ok(true);
                }
                if started.elapsed() > self.timing.ready {
                    return Err("the machine did not boot in time".to_string());
                }
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(READY_POLL_MAX);
            }
        };
        let mint = self.client.access().mint(MintRequest {
            binding: self.config.binding.clone(),
            scale_set_id,
            runner_name: name.to_string(),
            labels: config.labels.clone(),
            work_folder: self.config.work_folder.clone(),
            caller: format!("runner-pool:{}", self.config.name),
        });
        let (booted, minted) = tokio::join!(boot, mint);
        let minted = minted.map_err(|error| {
            if let Some(reason) = error.signin() {
                self.signin.failing_until_minted(&self.config.name, reason);
            }
            format!("no runner configuration: {error}")
        });
        // A runner minted for a machine that then failed or was ended is on GitHub: its id is kept, so it is removed.
        if let Ok(minted) = &minted {
            self.signin.minted(&self.config.name);
            let mut state = self.lock();
            if let Some(machine) = state.machines.get_mut(name) {
                machine.mint_id = Some(minted.mint_id);
                machine.runner_id = Some(minted.runner_id);
            }
        }
        if !booted? {
            return Ok(None);
        }
        let minted = minted?;
        // On record before the runner starts: from its start on, the machine may hold a job.
        if let Some(place) = self.launcher.place(name) {
            let created_ms = self
                .lock()
                .machines
                .get(name)
                .map_or_else(now_ms, |machine| machine.created_ms);
            let record = MachineRecord {
                v: MACHINE_RECORD_V,
                name: name.to_string(),
                scale_set: config.scale_set_name().to_string(),
                cpu: config.cpu,
                memory_mib: config.memory,
                slot: place.slot,
                root: place.root,
                created_ms,
                runner_start_ms: now_ms(),
                runner_id: minted.runner_id,
                mint_id: minted.mint_id,
                job: None,
            };
            if let Err(error) = self
                .record(move |recorder| recorder.save_machine(&record))
                .await
            {
                self.say(&format!(
                    "machine {name}: it could not be recorded, so a restart would not take it up: {error}"
                ));
            }
        }
        let launcher = Arc::clone(&self.launcher);
        let target = name.to_string();
        let start = RunnerStart {
            runner_dir: self.config.runner_dir.clone(),
            work_folder: self.config.work_folder.clone(),
        };
        let jit = minted.encoded_jit_config;
        blocking(move || launcher.start_runner(&target, &jit, &start))
            .await
            .map_err(|error| format!("the runner could not be started: {error}"))?;
        {
            let mut state = self.lock();
            if let Some(machine) = state.machines.get_mut(name) {
                machine.runner_start_ms = Some(now_ms());
                machine.idle_since_ms = now_ms();
                if machine.phase == Phase::Booting {
                    machine.phase = Phase::Idle;
                }
            }
        }
        self.watch(name, cancel).await
    }

    /// Waits for the runner of a started machine to exit, taking an idle one off GitHub and ending it when it is
    /// cancelled or old.
    async fn watch(&self, name: &str, cancel: &AtomicBool) -> Result<Option<i64>, String> {
        let grace = ms(self.timing.completed_grace);
        let idle_max = ms(self.timing.idle_max);
        let mut retire_after_ms = 0;
        let mut watch_failures: u32 = 0;
        loop {
            let now = now_ms();
            let (busy, idle_since, completed) =
                self.lock()
                    .machines
                    .get(name)
                    .map_or((false, now, None), |machine| {
                        (
                            machine.phase == Phase::Busy,
                            machine.idle_since_ms,
                            machine.completed_ms,
                        )
                    });
            if busy {
                // A runner with a job runs as long as the job does; only one GitHub says is over and that has not
                // exited is ended.
                if completed.is_some_and(|at| now.saturating_sub(at) > grace) {
                    return Err("the runner did not exit after its job finished".to_string());
                }
            } else if (cancel.load(Ordering::SeqCst) || now.saturating_sub(idle_since) > idle_max)
                && now >= retire_after_ms
            {
                if self.retire(name).await {
                    return Ok(None);
                }
                retire_after_ms = now.saturating_add(ms(self.timing.retire_retry));
            }
            let launcher = Arc::clone(&self.launcher);
            let watched = name.to_string();
            let asked = std::time::Instant::now();
            match blocking(move || launcher.runner_exited(&watched, Duration::from_secs(5))).await {
                Ok(Some(code)) => {
                    if let Some(machine) = self.lock().machines.get_mut(name) {
                        machine.phase = Phase::Ending;
                    }
                    return Ok(Some(code));
                }
                Ok(None) => {
                    watch_failures = 0;
                    if asked.elapsed() < WATCH_PAUSE {
                        tokio::time::sleep(WATCH_PAUSE).await;
                    }
                }
                // A failed read is not an exit: Incus restarting or stalled says nothing about the runner. A runner
                // with a job is watched until it exits; one without is given up only after many failures in a row.
                Err(error) => {
                    watch_failures = watch_failures.saturating_add(1);
                    if watch_failures == 1 || watch_failures.is_multiple_of(12) {
                        self.say(&format!(
                            "machine {name}: its runner could not be watched ({watch_failures} in a row), still waiting: {error}"
                        ));
                    }
                    // Given up, the runner is taken off GitHub first, as an idle one past its age is: GitHub keeps
                    // one it has just handed a job, and that runner is watched on.
                    if !busy && watch_failures >= WATCH_FAILURES_MAX {
                        if self.retire(name).await {
                            return Err(format!("the runner could not be watched: {error}"));
                        }
                        watch_failures = 0;
                    }
                    tokio::time::sleep(self.timing.watch_retry).await;
                }
            }
        }
    }

    /// The pool now.
    pub fn status(&self) -> PoolStatus {
        let state = self.lock();
        let classes = self
            .config
            .classes
            .iter()
            .enumerate()
            .map(|(index, class)| {
                let count = |phase: Phase| {
                    u32::try_from(
                        state
                            .machines
                            .values()
                            .filter(|machine| {
                                machine.class == Some(index) && machine.phase == phase
                            })
                            .count(),
                    )
                    .unwrap_or(u32::MAX)
                };
                ClassStatus {
                    scale_set: class.scale_set_name().to_string(),
                    scale_set_id: state.classes[index].scale_set_id,
                    assigned: state.classes[index].assigned,
                    booting: count(Phase::Booting),
                    idle: count(Phase::Idle),
                    busy: count(Phase::Busy),
                    ending: count(Phase::Ending),
                }
            })
            .collect();
        PoolStatus {
            classes,
            cpu_used: state.cpu_used,
            memory_used_mib: state.memory_used,
        }
    }
}

/// The class's machines that count toward what it wants: all but those ending, and an ending one whose job GitHub has
/// not reported finished yet, since GitHub's assigned count still holds that job.
fn live_of(state: &State, class: usize) -> u32 {
    u32::try_from(
        state
            .machines
            .values()
            .filter(|machine| {
                machine.class == Some(class)
                    && (machine.phase != Phase::Ending
                        || (machine.started.is_some() && machine.completed.is_none()))
            })
            .count(),
    )
    .unwrap_or(u32::MAX)
}

/// A machine's name, which is its runner's name on GitHub too: the pool, the class's index, and 8 random hex digits
/// (from the clock and a counter if the system's randomness fails).
fn machine_name(pool: &str, class: usize) -> String {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        let mixed = u32::try_from(now_ms() % (1 << 24)).unwrap_or(0) << 8
            ^ COUNT.fetch_add(1, Ordering::Relaxed);
        bytes = mixed.to_be_bytes();
    }
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{pool}-{class}-{hex}")
}

/// From GitHub's queue time to the runner's assignment, in seconds.
pub fn queue_seconds(job: &JobMessage) -> Option<f64> {
    let queued = parse_rfc3339(&job.queue_time)?;
    let assigned = parse_rfc3339(&job.runner_assign_time)?;
    Some(seconds(assigned.checked_sub(queued)?))
}

fn connect_seconds(
    assigned_at: &str,
    created_ms: u64,
    runner_start_ms: Option<u64>,
) -> Option<f64> {
    let assigned = parse_rfc3339(assigned_at).filter(|&assigned| assigned >= created_ms)?;
    Some(seconds(assigned.checked_sub(runner_start_ms?)?))
}

fn seconds(ms: u64) -> f64 {
    // Milliseconds of a job fit an f64 exactly.
    #[allow(clippy::cast_precision_loss)]
    let seconds = ms as f64 / 1000.0;
    seconds
}

/// Runs a launcher call on a blocking thread.
async fn blocking<T: Send + 'static>(
    call: impl FnOnce() -> Result<T, LaunchError> + Send + 'static,
) -> Result<T, LaunchError> {
    tokio::task::spawn_blocking(call)
        .await
        .unwrap_or_else(|_| Err(LaunchError("the launcher call panicked".to_string())))
}

#[cfg(test)]
mod tests {
    use super::{Timing, connect_seconds};
    use crate::time::parse_rfc3339;

    #[test]
    fn a_refused_session_is_tried_again_soon_then_less_often() {
        let timing = Timing::default();
        let pauses: Vec<u64> = (1..=7)
            .map(|conflicts| timing.conflict_pause(conflicts).as_secs())
            .collect();
        assert_eq!(pauses, [2, 5, 10, 20, 30, 30, 30]);
    }

    #[test]
    fn connect_seconds_measures_from_runner_start_to_assignment() {
        let assigned_at = "2026-01-01T00:00:00.500Z";
        let assigned_ms = parse_rfc3339(assigned_at).expect("assignment time");
        let created_ms = assigned_ms - 1_000;
        assert_eq!(
            connect_seconds(assigned_at, created_ms, Some(assigned_ms - 250)),
            Some(0.25)
        );
        assert_eq!(
            connect_seconds(assigned_at, created_ms, Some(assigned_ms)),
            Some(0.0)
        );
    }

    #[test]
    fn connect_seconds_omits_missing_invalid_and_skewed_times() {
        let assigned_at = "2026-01-01T00:00:00.500Z";
        let assigned_ms = parse_rfc3339(assigned_at).expect("assignment time");
        let created_ms = assigned_ms - 1_000;
        assert_eq!(connect_seconds(assigned_at, created_ms, None), None);
        for unavailable in ["", "0001-01-01T00:00:00Z", "invalid"] {
            assert_eq!(
                connect_seconds(unavailable, created_ms, Some(assigned_ms)),
                None
            );
        }
        assert_eq!(
            connect_seconds(assigned_at, created_ms, Some(assigned_ms + 1)),
            None
        );
        assert_eq!(
            connect_seconds(assigned_at, assigned_ms + 1, Some(assigned_ms)),
            None
        );
    }
}
