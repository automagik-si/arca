//! Two hosts in one process for the tests: their disks, fences and guests follow the rules of the root helper, and every
//! step fails the test at once if two copies run or the only copy is deleted.
use super::*;
use arca_approval::passkey::{FileSignCounts, PASSKEY_COUNTS_FILE, parse_passkeys};
use arca_approval::{
    ARCA_NAMESPACE, ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier, SshSigVerifier,
};
use arca_kernel::identity::NodeKey;
use std::sync::atomic::AtomicU64;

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
}

pub(super) const GOOD: Guest = Guest {
    answers: Answers {
        arp: true,
        ssh: true,
    },
    silent_ms: u64::MAX,
    dies_ms: u64::MAX,
    starts: true,
};

#[derive(Clone, Default)]
pub(super) struct Copy {
    pub disk: bool,
    pub staged: bool,
    pub admitted: bool,
    pub mark: Option<&'static str>,
    pub arrival: Option<&'static str>,
    pub up_since: Option<u64>,
    pub boots: u32,
    pub guest: Option<Guest>,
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
    count: u64,
}

pub(super) struct World {
    time: AtomicU64,
    pub state: Mutex<State>,
    pub dirs: [PathBuf; 2],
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
        Arc::new(Self {
            time: AtomicU64::new(1_800_000_000_000),
            state: Mutex::default(),
            dirs,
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
        self.time.load(Ordering::SeqCst)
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
        let now = self.now();
        let mut state = self.state();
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
        if let Some((what, left)) = &mut state.fail
            && *left > 0
            && name.starts_with(*what)
        {
            *left -= 1;
            return Err(format!("{name} failed"));
        }
        let result = act(&mut state, now);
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
        let ms = time.as_millis() as u64;
        self.world.time.fetch_add(ms, Ordering::SeqCst);
        thread::sleep(Duration::from_micros(300));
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
            other => panic!("{other:?}"),
        };
        self.world
            .step(self.side, &format!("{name} {word}"), &id, |state, _| {
                let one = copy(state, self.side, &id);
                let stopped = one.up_since.is_none();
                match (name, word.as_str(), one.arrival) {
                    ("prepare", _, None | Some("Admitted")) => {
                        need(!one.disk || one.mark == Some("Retired"), "a disk is here")?;
                        (one.admitted, one.arrival) = (true, None);
                    }
                    ("discard", _, None) => (one.admitted, one.staged) = (false, false),
                    ("begin", _, Some("Trying")) => {
                        one.disk |= std::mem::take(&mut one.staged);
                        one.mark = None;
                    }
                    ("decide", "runs", Some("Trying")) => {
                        need(!stopped, "the guest does not run")?;
                        one.arrival = Some("Resumed");
                    }
                    ("decide", "never-served", Some("Trying"))
                    | ("decide", "keep-source", Some("Held")) => {
                        need(stopped, "the guest runs")?;
                        (one.arrival, one.disk) = (Some("Aborted"), false);
                    }
                    ("decide", "undecided", Some("Trying")) => {
                        need(stopped, "the guest runs")?;
                        one.arrival = Some("Held");
                    }
                    ("decide", "keep-target", Some("Held")) => one.arrival = Some("Trying"),
                    ("finish", ..) => {
                        need(one.mark == Some("Retired"), "it was not moved")?;
                        one.disk = false;
                    }
                    _ => return Err(format!("{name} {word} is refused: {:?}", one.arrival)),
                }
                Ok(())
            })
    }

    fn disk(&self, id: &str) -> Result<Disk, String> {
        self.world.step(self.side, "status", id, |state, _| {
            let one = copy(state, self.side, id);
            Ok(Disk {
                guest: if one.up_since.is_some() {
                    "running"
                } else {
                    "stopped"
                }
                .into(),
                mark: one.mark.map(Into::into),
                arrival: one.arrival.map(Into::into),
                bytes: one.disk.then_some(20 << 30),
                used_bytes: one.disk.then_some(USED),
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
        workspace::lock_lifecycle(&self.world.dirs[self.side], id).map_err(said)
    }

    fn start(&self, record: &ServiceConfig, _lock: File) -> Result<(), String> {
        let id = record.id.as_deref().unwrap();
        self.world.step(self.side, "start", id, |state, now| {
            let one = copy(state, self.side, id);
            need(one.disk && one.mark.is_none(), "this copy is fenced")?;
            need(
                matches!(one.arrival, None | Some("Trying" | "Resumed")),
                "this copy may not start",
            )?;
            need(
                one.guest.unwrap_or(GOOD).starts,
                "Firecracker did not start",
            )?;
            one.boots += 1;
            one.up_since = one.up_since.or(Some(now));
            Ok(())
        })
    }

    fn stop(&self, record: &ServiceConfig, _: &File) -> Result<StopOutcome, String> {
        let id = record.id.as_deref().unwrap();
        self.world.step(self.side, "stop", id, |state, _| {
            let was = copy(state, self.side, id).up_since.take();
            Ok(was.map_or(StopOutcome::AlreadyStopped, |_| StopOutcome::Guest))
        })
    }

    fn intend(&self, record: &ServiceConfig, _: &File, running: bool) -> Result<(), String> {
        let id = record.id.as_deref().unwrap();
        self.world
            .step(self.side, &format!("intend {running}"), id, |_, _| Ok(()))
    }
}

/// The configuration of one node, which has 40 instances, 100 CPUs, 200 GiB and 1000 GiB for tenants.
pub(super) fn config(world: &World, side: usize) -> Arc<NodeConfig> {
    let mut cfg = fit::tests::node();
    cfg.state_dir = world.dirs[side].clone();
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
    Arc::new(Mutex::new(kernel.unwrap()))
}

/// The owner's approval on the first node of `proposal`, whose arguments are `args`.
pub(super) fn approve(world: &World, action: ActionKind, proposal: &str, args: &Value) -> String {
    let digest = crate::action_proposal::action_args_digest(action.as_str(), args).unwrap();
    let nonce = format!("{:032x}", getrandom::u64().unwrap());
    let statement = action_statement(
        NODES[0],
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
