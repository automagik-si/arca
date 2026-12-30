//! Two hosts in one process for the tests: their disks, fences and guests follow the rules of the root helper, and every
//! step fails the test at once if two copies run or the only copy is deleted.
use super::*;
use crate::desired_store::EntryChange;
use arca_approval::passkey::{FileSignCounts, PASSKEY_COUNTS_FILE, parse_passkeys};
use arca_approval::{
    ARCA_NAMESPACE, ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier, SshSigVerifier,
};
use arca_kernel::identity::NodeKey;
use std::cell::RefCell;
use std::sync::{Condvar, atomic::AtomicU64};

use crate::test_passkey::{Assert, SoftPasskey, passkey_approval};

pub(super) const NODES: [&str; 2] = ["old-node", "new-node"];
pub(super) const USED: u64 = 1 << 30;

/// How a guest behaves on one host.
#[derive(Clone, Copy)]
pub(super) struct Guest {
    /// It answers from this long after its boot until `silent_ms`.
    pub answers: Answers,
    pub silent_ms: u64,
    pub dies_ms: u64,
    pub starts: bool,
    /// How long the start takes.
    pub start_ms: u64,
}

pub(super) const GOOD: Guest = Guest {
    answers: Answers {
        arp: true,
        ssh: true,
    },
    silent_ms: u64::MAX,
    dies_ms: u64::MAX,
    starts: true,
    start_ms: 0,
};

#[derive(Clone, Default)]
pub(super) struct Copy {
    pub disk: bool,
    pub staged: bool,
    pub admitted: bool,
    pub mark: Option<Mark>,
    pub arrival: Option<Arrival>,
    /// The trial's outcome, for the source: whether the machine stays. The fence is gone by then.
    pub outcome: Option<bool>,
    pub up_since: Option<u64>,
    pub boots: u32,
    pub guest: Option<Guest>,
    /// How much of its disk is in use, if not [`USED`].
    pub used: Option<u64>,
}

#[derive(Default)]
pub(super) struct State {
    /// By side and machine.
    pub copies: BTreeMap<(usize, String), Copy>,
    pub calls: Vec<String>,
    /// The call with this number ends its thread, before or after it acts.
    pub crash: Option<(u64, bool)>,
    /// This many of the calls whose name starts so fail.
    pub fail: Option<(&'static str, u32)>,
    /// Exact error returned when a guest does not start (`starts == false`).
    pub start_error: Option<&'static str>,
    /// Every call whose name starts so waits for the test, and the model's time with it.
    pub hold: Option<&'static str>,
    pub waits: bool,
    /// After this many of its steps on the first host, the source's thread waits for the test in the same way.
    pub pause: Option<u32>,
    /// After this many looks at the first host's records the next three looks fail.
    pub busy_after: Option<u32>,
    /// While a machine runs on the second host: after this many calls with this name the next one takes so many
    /// milliseconds.
    pub slow: Option<(&'static str, u32, u64)>,
    /// The next call with this name acts, but its answer is lost.
    pub lost: Option<&'static str>,
    /// Then so many steps whose names start so fail as well.
    pub lost_with: Option<(&'static str, u32)>,
    count: u64,
}

/// The model's time. It stands still while one of the daemon's threads works, and goes on to the next end of a sleep
/// once they all sleep. So a busy test machine is not a slow host.
#[derive(Default)]
struct Clock {
    time: AtomicU64,
    still: std::sync::atomic::AtomicBool,
    sleeps: Mutex<Sleeps>,
    woken: Condvar,
}

#[derive(Default)]
struct Sleeps {
    /// The daemon's threads that work.
    awake: usize,
    ends: Vec<u64>,
}

/// One of the daemon's threads, until it ends.
struct Awake(Arc<Clock>);

impl Drop for Awake {
    fn drop(&mut self) {
        self.0.sleeps().awake -= 1;
        self.0.woken.notify_all();
    }
}

thread_local! {
    static AWAKE: RefCell<Option<Awake>> = const { RefCell::new(None) };
}

impl Clock {
    fn sleeps(&self) -> MutexGuard<'_, Sleeps> {
        self.sleeps.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> u64 {
        self.time.load(Ordering::SeqCst)
    }

    fn pass(&self, ms: u64) {
        self.time.fetch_add(ms, Ordering::SeqCst);
    }

    /// Whether this is a thread of the daemon. The test's own thread only looks on.
    fn counts(self: &Arc<Self>) -> bool {
        let ours = thread::current()
            .name()
            .is_some_and(|name| name.starts_with("arca-"));
        if ours {
            AWAKE.with_borrow_mut(|awake| {
                awake.get_or_insert_with(|| {
                    self.sleeps().awake += 1;
                    Awake(self.clone())
                });
            });
        }
        ours
    }

    fn sleep(self: &Arc<Self>, ms: u64) {
        let counts = usize::from(self.counts());
        let began = std::time::Instant::now();
        let mut sleeps = self.sleeps();
        let end = self.now() + ms;
        sleeps.ends.push(end);
        sleeps.awake -= counts;
        while self.now() < end {
            // The test's thread needs a moment to see each state. One that works and waits for a sleeper would
            // otherwise wait for ever.
            let quiet = sleeps.awake == 0 && began.elapsed() >= Duration::from_micros(300);
            let stuck = began.elapsed() >= Duration::from_secs(1);
            let still = self.still.load(Ordering::SeqCst);
            if (quiet || stuck) && !still && sleeps.ends.iter().min() == Some(&end) {
                self.time.store(end, Ordering::SeqCst);
                self.woken.notify_all();
                break;
            }
            let wait = Duration::from_micros(300);
            sleeps = self
                .woken
                .wait_timeout(sleeps, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let mine = sleeps.ends.iter().position(|one| *one == end).unwrap();
        sleeps.ends.swap_remove(mine);
        sleeps.awake += counts;
    }
}

pub(super) struct World {
    clock: Arc<Clock>,
    pub state: Mutex<State>,
    pub dirs: [PathBuf; 2],
    kernels: [std::sync::OnceLock<Arc<Mutex<Kernel>>>; 2],
}

pub(super) struct Crash;

impl World {
    pub fn new() -> Arc<Self> {
        let base = std::env::temp_dir().join(format!("cold-{:x}", getrandom::u64().unwrap()));
        let dirs = NODES.map(|name| base.join(name));
        for dir in &dirs {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut make = std::fs::DirBuilder::new();
            make.recursive(true).mode(0o700).create(dir).unwrap();
        }
        let clock = Arc::new(Clock::default());
        clock.pass(1_800_000_000_000);
        Arc::new(Self {
            clock,
            state: Mutex::default(),
            dirs,
            kernels: Default::default(),
        })
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn copy(&self, side: usize, id: &str) -> Copy {
        let key = (side, id.to_string());
        self.state().copies.get(&key).cloned().unwrap_or_default()
    }

    pub fn change(&self, side: usize, id: &str, change: impl FnOnce(&mut Copy)) {
        change(self.state().copies.entry((side, id.into())).or_default());
    }

    pub fn now(&self) -> u64 {
        self.clock.now()
    }

    /// Let no sleep end, so that the owner's cards do not expire while a node waits for the other one.
    pub fn hold_time(&self, still: bool) {
        self.clock.still.store(still, Ordering::SeqCst);
    }

    pub fn calls(&self, side: usize, name: &str) -> usize {
        let start = format!("{side} {name}");
        let state = self.state();
        state
            .calls
            .iter()
            .filter(|call| call.starts_with(&start))
            .count()
    }

    /// One step of one host. It may be the one that fails or ends its process.
    pub fn step<T>(
        &self,
        side: usize,
        name: &str,
        id: &str,
        act: impl FnOnce(&mut State, u64) -> Result<T, String>,
    ) -> Result<T, String> {
        let daemon = self.clock.counts();
        let held = |state: &State| {
            state.hold.is_some_and(|what| name.starts_with(what))
                || (daemon && side == 0 && state.pause == Some(0))
        };
        let mut state = self.state();
        while held(&state) {
            state.waits = true;
            drop(state);
            thread::sleep(Duration::from_millis(1));
            state = self.state();
        }
        if daemon && side == 0 {
            state.pause = state.pause.map(|left| left - 1);
        }
        let now = self.now();
        for copy in state.copies.values_mut() {
            let dies = copy.guest.unwrap_or(GOOD).dies_ms;
            if copy.up_since.is_some_and(|since| now - since >= dies) {
                copy.up_since = None;
            }
        }
        state.count += 1;
        state.calls.push(format!("{side} {name} {id}"));
        let crash = state.crash.filter(|(at, _)| *at == state.count);
        if crash.is_some() {
            state.crash = None;
        }
        if let Some((_, false)) = crash {
            drop(state);
            std::panic::panic_any(Crash);
        }
        if side == 0 && name == "status" {
            state.busy_after = match state.busy_after {
                Some(0) => {
                    state.fail = Some(("status", 3));
                    None
                }
                looks => looks.map(|looks| looks - 1),
            };
        }
        if let Some((what, left)) = &mut state.fail
            && *left > 0
            && name.starts_with(*what)
        {
            *left -= 1;
            return Err(format!("{name} failed"));
        }
        let ran = |copy: &Copy| copy.up_since.is_some();
        let ran = side == 1 && state.copies.get(&(1, id.to_string())).is_some_and(ran);
        let result = act(&mut state, now);
        if ran
            && let Some((what, before, ms)) = &mut state.slow
            && name.starts_with(*what)
        {
            if *before == 0 {
                self.clock.pass(*ms);
                state.slow = None;
            } else {
                *before -= 1;
            }
        }
        let both: Vec<&Copy> = (0..2)
            .filter_map(|side| state.copies.get(&(side, id.to_string())))
            .collect();
        let running = both.iter().filter(|copy| copy.up_since.is_some()).count();
        assert!(running < 2, "two copies of {id} run: {:?}", state.calls);
        assert!(
            both.is_empty() || both.iter().any(|copy| copy.disk),
            "no copy of {id} is left: {:?}",
            state.calls
        );
        if crash.is_some() {
            drop(state);
            std::panic::panic_any(Crash);
        }
        if state.lost == Some(name) {
            state.lost = None;
            state.fail = state.lost_with.take().or(state.fail);
            return Err(format!("the answer of {name} is lost"));
        }
        result
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.dirs[0].parent().unwrap());
    }
}

/// One of the two hosts.
pub(super) struct Side {
    pub world: Arc<World>,
    pub side: usize,
}

fn copy<'a>(state: &'a mut State, side: usize, id: &str) -> &'a mut Copy {
    state.copies.entry((side, id.into())).or_default()
}

fn need(holds: bool, why: &str) -> Result<(), String> {
    if holds { Ok(()) } else { Err(why.into()) }
}

impl Host for Side {
    fn now(&self) -> u64 {
        self.world.now()
    }

    fn sleep(&self, time: Duration) {
        self.world.clock.sleep(time.as_millis() as u64);
    }

    fn free_memory(&self) -> Result<u64, String> {
        Ok(64 << 30)
    }

    fn run(&self, command: WorkspaceCommand) -> Result<(), String> {
        let (name, id, word) = match command {
            WorkspaceCommand::ColdPrepare { id, .. } => ("prepare", id, String::new()),
            WorkspaceCommand::ColdDiscard(id) => ("discard", id, String::new()),
            WorkspaceCommand::ColdBegin(id) => ("begin", id, String::new()),
            WorkspaceCommand::ColdDecide { id, word, .. } => ("decide", id, word),
            WorkspaceCommand::HotFinish(id) => ("finish", id, String::new()),
            WorkspaceCommand::Kill(id) => ("kill", id, String::new()),
            other => panic!("{other:?}"),
        };
        self.world
            .step(self.side, &format!("{name} {word}"), &id, |state, _| {
                let one = copy(state, self.side, &id);
                let stopped = one.up_since.is_none();
                match (name, word.as_str(), one.arrival) {
                    ("prepare", _, None | Some(Arrival::Admitted)) => {
                        need(
                            !one.disk || one.mark == Some(Mark::Retired),
                            "a disk is here",
                        )?;
                        (one.admitted, one.arrival) = (true, None);
                    }
                    ("discard", _, None) => (one.admitted, one.staged) = (false, false),
                    ("begin", _, Some(Arrival::Trying)) => {
                        one.disk |= std::mem::take(&mut one.staged);
                        (one.mark, one.admitted) = (None, false);
                    }
                    ("decide", "runs", Some(Arrival::Trying)) => {
                        need(!stopped, "the guest does not run")?;
                        (one.arrival, one.outcome) = (None, Some(true));
                    }
                    ("decide", "never-served", Some(Arrival::Trying))
                    | ("decide", "keep-source", Some(Arrival::Held)) => {
                        need(stopped, "the guest runs")?;
                        (one.arrival, one.outcome) = (None, Some(false));
                        // A copy that no trial began with leaves an older disk as it was.
                        one.disk &= one.staged;
                    }
                    ("decide", "undecided", Some(Arrival::Trying)) => {
                        need(stopped, "the guest runs")?;
                        one.arrival = Some(Arrival::Held);
                    }
                    ("decide", "keep-target", Some(Arrival::Held)) => {
                        one.arrival = Some(Arrival::Trying);
                    }
                    ("kill", ..) => one.up_since = None,
                    ("finish", ..) => {
                        need(one.mark == Some(Mark::Retired), "it was not moved")?;
                        (one.disk, one.mark) = (false, None);
                    }
                    _ => return Err(format!("{name} {word} is refused: {:?}", one.arrival)),
                }
                Ok(())
            })
    }

    fn disk(&self, id: &str) -> Result<Status, String> {
        self.world.step(self.side, "status", id, |state, _| {
            let one = copy(state, self.side, id);
            Ok(Status {
                guest: if one.up_since.is_some() {
                    GuestState::Running
                } else {
                    GuestState::Stopped
                },
                mark: one.mark,
                arrival: one.arrival,
                admitted: one.admitted,
                bytes: one.disk.then_some(20 << 30),
                used_bytes: one.disk.then_some(one.used.unwrap_or(USED)),
                staged_bytes: one.staged.then_some(USED),
                free_bytes: 100 << 30,
            })
        })
    }

    fn answers(&self, id: &str, _: &str) -> Result<Answers, String> {
        self.world.step(self.side, "answers", id, |state, now| {
            let one = copy(state, self.side, id);
            let guest = one.guest.unwrap_or(GOOD);
            let speaks = one.up_since.is_some_and(|up| now - up < guest.silent_ms);
            Ok(if speaks {
                guest.answers
            } else {
                Answers::default()
            })
        })
    }

    fn lock(&self, record: &ServiceConfig) -> Result<File, String> {
        let id = record.id.as_deref().unwrap();
        self.world.step(self.side, "lock", id, |_, _| {
            workspace::lock_lifecycle(&self.world.dirs[self.side], id).map_err(said)
        })
    }

    fn start(&self, record: &ServiceConfig, _lock: File) -> Result<(), String> {
        let id = record.id.as_deref().unwrap();
        self.world.step(self.side, "start", id, |state, now| {
            let start_error = state.start_error.unwrap_or("Firecracker did not start");
            let one = copy(state, self.side, id);
            let slow = one.guest.unwrap_or(GOOD).start_ms;
            self.world.clock.pass(slow);
            need(one.disk && one.mark.is_none(), "this copy is fenced")?;
            need(
                matches!(one.arrival, None | Some(Arrival::Trying)),
                "this copy may not start",
            )?;
            need(one.guest.unwrap_or(GOOD).starts, start_error)?;
            one.boots += 1;
            one.up_since = one.up_since.or(Some(now));
            Ok(())
        })
    }

    fn stop(&self, record: &ServiceConfig, _: &File) -> Result<StopOutcome, String> {
        let id = record.id.as_deref().unwrap();
        self.world.step(self.side, "stop", id, |state, _| {
            let was = copy(state, self.side, id).up_since.take();
            Ok(was.map_or(StopOutcome::AlreadyStopped, |_| {
                self.world.clock.pass(35_000);
                StopOutcome::Guest
            }))
        })
    }

    fn intend(&self, record: &ServiceConfig, _: &File, running: bool) -> Result<(), String> {
        let id = record.id.as_deref().unwrap();
        self.world
            .step(self.side, &format!("intend {running}"), id, |_, _| Ok(()))
    }

    fn remove(&self, record: &ServiceConfig) -> Result<(), String> {
        let id = record.id.as_deref().unwrap();
        self.world.step(self.side, "remove", id, |state, _| {
            let one = copy(state, self.side, id);
            need(one.arrival.is_none(), "a move to here is not settled")?;
            need(
                matches!(one.mark, None | Some(Mark::Retired)),
                "a move from here is not settled",
            )?;
            (one.disk, one.mark, one.up_since) = (false, None, None);
            Ok(())
        })?;
        self.world.step(self.side, "unrecord", id, |_, now| {
            let gone = EntryChange::Remove(EntryId(record.entry_id()));
            let mut kernel = self.world.kernels[self.side].get().unwrap().lock().unwrap();
            kernel
                .propose(vec![gone], now)
                .map(|_| ())
                .map_err(|_| "not removed".into())
        })
    }
}

/// The way from one host to the other, whose daemon starts again when it ends.
pub(super) struct Line {
    pub world: Arc<World>,
    pub from: usize,
    pub to: usize,
    pub own: String,
    pub target: Mutex<Arc<target::Target>>,
    pub key: String,
    pub down: std::sync::atomic::AtomicBool,
}

pub(super) const PEER: &str = "source-link-key";

pub(super) fn target_on(world: &Arc<World>, side: usize) -> Arc<target::Target> {
    let host = Side {
        world: world.clone(),
        side,
    };
    let kernel = world.kernels[side].get().unwrap().clone();
    target::Target::new(config(world, side), kernel, Arc::new(host))
}

/// The Link identity of one host.
pub(super) fn link_key(world: &World, side: usize) -> String {
    let link = arca_link::State::new(&world.dirs[side]).unwrap();
    link.secret().unwrap().public().to_string()
}

impl Line {
    fn up(&self) -> Result<(), String> {
        need(!self.down.load(Ordering::SeqCst), "nobody answers")
    }
}

impl source::Wire for Line {
    fn own_key(&self) -> Result<String, String> {
        Ok(self.own.clone())
    }

    fn peer(&self, name: &str) -> Result<source::Peer, String> {
        need(name == NODES[self.to], "no such node is paired")?;
        Ok(source::Peer {
            name: name.into(),
            key: self.key.clone(),
        })
    }

    fn ask(&self, _: &source::Peer, request: &Value) -> Result<Value, link::AskError> {
        self.up().map_err(link::AskError::Unreachable)?;
        let target = self.target.lock().unwrap().clone();
        let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            target.answer(&self.own, request)
        }));
        match answer {
            Ok(answer) => answer.map_err(|why| link::AskError::Refused(said(why))),
            Err(end) => {
                assert!(end.is::<Crash>(), "the target panicked");
                let target = target_on(&self.world, self.to);
                *self.target.lock().unwrap() = target.clone();
                target.resume();
                Err(link::AskError::Unreachable("it went away".into()))
            }
        }
    }

    fn send(
        &self,
        peer: &source::Peer,
        id: &str,
        plan: &str,
        last: bool,
        watch: &mut (dyn FnMut(source::Passed) + Send),
    ) -> Result<Round, String> {
        self.up()?;
        let half = source::Passed {
            compared: 10 << 30,
            sent: USED / 2,
        };
        // A source that is fenced sends nothing, and a target that does not expect the disk takes nothing.
        if self.world.copy(self.from, id).mark.is_none() && self.world.copy(self.to, id).admitted {
            self.world.clock.pass(10_000);
            watch(half);
        }
        let name = if last { "send last" } else { "send" };
        let (from, to) = (self.from, self.to);
        self.world.step(from, name, id, |state, _| {
            let here = copy(state, from, id);
            need(here.disk && here.mark.is_none(), "this copy is fenced")?;
            need(!last || here.up_since.is_none(), "the guest runs")?;
            let there = copy(state, to, id);
            need(
                there.admitted && there.arrival.is_none(),
                "not approved there",
            )?;
            there.staged = true;
            if last {
                there.arrival = Some(Arrival::Trying);
                copy(state, from, id).mark = Some(Mark::Activated);
            }
            Ok(())
        })?;
        if last {
            let _ = self.ask(peer, &json!({"op": "trial", "digest": plan, "id": id}));
        }
        Ok(Round {
            sent_bytes: USED,
            handed_over: last,
        })
    }

    fn settle(&self, _: &source::Peer, id: &str) -> Result<Settled, String> {
        let up = self.up();
        let (from, to) = (self.from, self.to);
        self.world.step(from, "settle", id, |state, _| {
            let mark = copy(state, from, id).mark;
            let moved = match mark {
                None => return Err("this workspace has no move to settle".into()),
                Some(Mark::Retired) => true,
                Some(_) => {
                    up?;
                    let there = copy(state, to, id);
                    let moved = there
                        .outcome
                        .take()
                        .ok_or_else(|| format!("no answer yet: {:?}", there.arrival))?;
                    copy(state, from, id).mark = moved.then_some(Mark::Retired);
                    moved
                }
            };
            serde_json::from_value(json!({"moved": moved, "source_state": "Stopped"}))
                .map_err(|error| error.to_string())
        })
    }
}

/// The configuration of one node, which has 40 instances, 100 CPUs, 200 GiB and 1000 GiB for tenants.
pub(super) fn config(world: &World, side: usize) -> Arc<NodeConfig> {
    let mut cfg = fit::tests::node();
    cfg.state_dir = world.dirs[side].clone();
    // The two hosts have different addresses, so a machine that moves gets a new one.
    if side == 0 {
        cfg.kernel.service_cidr = Some("10.1.0.0/24".into());
    }
    cfg.approval_host = Some(NODES[side].into());
    Arc::new(cfg)
}

pub(super) fn owner() -> SoftPasskey {
    SoftPasskey::from_seed(7)
}

pub(super) fn kernel(world: &World, side: usize) -> Arc<Mutex<Kernel>> {
    let dir = &world.dirs[side];
    let mut plugins = arca_reconcile::PluginSet::new();
    plugins.add::<crate::service::Service>().unwrap();
    register_tenant_plugin(&mut plugins, false).unwrap();
    let lines = format!("{}\n", owner().line(ARCA_NAMESPACE));
    let passkeys = PasskeyVerifier::new(
        parse_passkeys(lines.as_bytes()).unwrap(),
        FileSignCounts::open(&dir.join(PASSKEY_COUNTS_FILE)).unwrap(),
    );
    let kernel = Kernel::open(
        dir,
        NodeKey::load_or_create(&dir.join("node.key")).unwrap(),
        plugins,
        ApprovalVerifier::new(
            NODES[side].into(),
            OwnerKeys::new(SshSigVerifier::new(vec![]), passkeys),
            FileNonces::open(&dir.join("nonces")).unwrap(),
        ),
        NODES[side].into(),
        None,
        |_| Ok(Box::new(NoIncusProvider)),
        world.now(),
    );
    let kernel = Arc::new(Mutex::new(kernel.unwrap()));
    assert!(world.kernels[side].set(kernel.clone()).is_ok());
    kernel
}

/// The owner's approval on one node of `proposal`, whose arguments are `args`.
pub(super) fn approve(
    world: &World,
    side: usize,
    action: ActionKind,
    proposal: &str,
    args: &Value,
) -> String {
    let digest = crate::action_proposal::action_args_digest(action.as_str(), args).unwrap();
    let nonce = format!("{:032x}", getrandom::u64().unwrap());
    let statement = action_statement(
        NODES[side],
        proposal,
        action.as_str(),
        &digest,
        world.now(),
        &nonce,
    );
    let statement = statement.unwrap();
    let proof = owner().assert(&Assert::over(ARCA_NAMESPACE, statement.as_bytes()));
    passkey_approval(&statement, &proof)
}

/// Wait in real time, briefly, for something that a thread does.
pub(super) fn wait_for<T>(mut look: impl FnMut() -> Option<T>) -> T {
    for _ in 0..20_000 {
        if let Some(found) = look() {
            return found;
        }
        thread::sleep(Duration::from_millis(1));
    }
    panic!("it did not happen");
}
