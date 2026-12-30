//! The cold move of an imported virtual machine between two nodes without Incus, over Arca Link.
//!
//! The verbs, plans, journal and status are those of [`crate::instance_move`], which hands over to this module when the
//! node has no Incus. The disk and the signed handover belong to `arca-fc-migrate` and the root helper: their records
//! alone say which host may boot the machine. This module decides when a round runs and when the guest stops, keeps the
//! owner's approval, makes the tenants and records on the target, and checks the guest there.
//!
//! - `fit`: what the target would do with a whole batch, or why it cannot take it. Changes nothing.
//! - `link`: how the two daemons speak.
//! - `source`: the plan, the cards, the move itself and what the owner chooses afterwards.
//! - `target`: the target's answers, its saved batches, and the trial of a guest.
use super::*;
use crate::service::ServiceConfig;
use crate::workspace;
use arca_fc_migrate::cold::{Arrival, GuestState, Mark, Round, Status};
use arca_fc_migrate::{handover::Settled, transport::MigrateFrame};
use arca_kernel::desired::Entry;
use arca_microvm::stop::StopOutcome;
use serde::Serialize;
use std::fs::File;

#[path = "cold_move/fit.rs"]
pub(crate) mod fit;
#[path = "cold_move/link.rs"]
pub(crate) mod link;
#[path = "cold_move/source.rs"]
pub(crate) mod source;
#[path = "cold_move/target.rs"]
pub(crate) mod target;

/// The `mode` of a plan that this module made.
const MODE: &str = "link";
/// How long a machine's lock or records may stay with something else, such as the start-up recovery.
const LOCK_WAIT: Duration = Duration::from_secs(120);

/// Whether the card of this action needs the owner's passkey because the other node must check the approval too.
pub(crate) fn needs_passkey(state: &Path, action: ActionKind, args: &Value) -> bool {
    action == ActionKind::InstanceMove
        && args["plan"]
            .as_str()
            .and_then(|digest| crate::instance_move::Plans::at(state).get(digest))
            .is_some_and(|plan| is_ours(&plan))
}

pub(crate) fn is_ours(plan: &Value) -> bool {
    plan["mode"] == MODE
}

/// An open move that still needs what this node has of a machine: it comes, it goes, or it waits for the owner's choice.
struct Open {
    id: String,
    /// How it ends.
    way: String,
}

pub(super) fn read_journal(
    journal: &crate::instance_move::Journal,
) -> Result<Vec<Value>, CallError> {
    journal.try_lines().map_err(|why| {
        eprintln!("arca: cold-move: cannot read move journal: {why}");
        crate::workspace::refused(
            "the move journal of this node does not read here, so what open moves still need is not known",
        )
    })
}

fn moving(state: &Path, id: &str) -> Result<Option<Open>, CallError> {
    let lines = read_journal(&crate::instance_move::Journal::at(state))?;
    let records = crate::instance_move::fold(&lines);
    if let Some(id) = source::leaving(&records, id) {
        let way = "see instance_move_status".into();
        return Ok(Some(Open { id, way }));
    }
    let batches = target::batches(state)?;
    Ok(target::arriving(&batches, id).map(|saved| Open {
        id: saved.move_id(),
        way: saved.way(id),
    }))
}

/// Refuse to remove a machine that an open move uses. Without its record a machine can start on neither node.
pub(crate) fn refuse_moving(state: &Path, record: &ServiceConfig) -> Result<(), CallError> {
    let (Some(id), Some(crate::service::ServiceBackend::Imported { .. })) =
        (&record.id, &record.backend)
    else {
        return Ok(());
    };
    match moving(state, id)? {
        Some(open) => Err(crate::instance_move::refused(
            "InstanceMoving",
            format!(
                "{} is in move {}, which has not ended; {}",
                record.name, open.id, open.way
            ),
        )),
        None => Ok(()),
    }
}

/// What a guest answers on its address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Answers {
    pub arp: bool,
    pub ssh: bool,
}

/// The owner's choice for a held machine: the copy that stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Keep {
    Source,
    Target,
}

/// What the move does to this host's machines. The tests put a model of two hosts in its place.
pub(crate) trait Host: Send + Sync {
    fn now(&self) -> u64;
    fn sleep(&self, time: Duration);
    fn free_memory(&self) -> Result<u64, String>;
    /// Run a helper command that only succeeds or fails.
    fn run(&self, command: WorkspaceCommand) -> Result<(), String>;
    fn disk(&self, id: &str) -> Result<Status, String>;
    fn answers(&self, id: &str, address: &str) -> Result<Answers, String>;
    /// Take the machine's lock without waiting.
    fn lock(&self, record: &ServiceConfig) -> Result<File, String>;
    fn start(&self, record: &ServiceConfig, lock: File) -> Result<(), String>;
    fn stop(&self, record: &ServiceConfig, lock: &File) -> Result<StopOutcome, String>;
    fn intend(&self, record: &ServiceConfig, lock: &File, running: bool) -> Result<(), String>;
    /// Delete the record of a machine whose disk is gone, and what else is kept of it. The caller holds the write gate.
    fn remove(&self, record: &ServiceConfig) -> Result<(), String>;
}

/// Answer the paired nodes, and go on with the moves and trials that a restart of this node cut.
pub(crate) fn serve(moves: &Arc<crate::instance_move::Moves>) -> io::Result<()> {
    let (cfg, kernel) = (moves.cfg.clone(), moves.kernel.clone());
    let node = Arc::new(Node {
        cfg: cfg.clone(),
        kernel: kernel.clone(),
    });
    let source = Arc::new(source::Source::new(node.clone(), node.clone()));
    let _ = moves.link.set(source.clone());
    let state = cfg.state_dir.clone();
    let target = target::Target::new(cfg, kernel, node);
    let _ = moves.arrivals.set(target.clone());
    let answers = target.clone();
    link::serve(
        &state,
        Arc::new(move |peer, request| answers.answer(peer, request)),
    )?;
    source.recover(moves);
    thread::Builder::new()
        .name("arca-vm-trials".into())
        .spawn(move || target.resume())
        .map(|_| ())
}

/// Take the machine's lock, and wait while something else holds it.
fn lock_patiently(host: &dyn Host, record: &ServiceConfig) -> Result<File, String> {
    let end = host.now() + LOCK_WAIT.as_millis() as u64;
    loop {
        match host.lock(record) {
            Ok(lock) => return Ok(lock),
            Err(why) if host.now() >= end => return Err(why),
            Err(_) => host.sleep(Duration::from_secs(1)),
        }
    }
}

/// Read the machine's state, and ask again while a step of another machine keeps the records busy.
fn disk_patiently(host: &dyn Host, id: &str) -> Result<Status, String> {
    let end = host.now() + LOCK_WAIT.as_millis() as u64;
    loop {
        match host.disk(id) {
            Ok(disk) => return Ok(disk),
            Err(why) if host.now() >= end => return Err(why),
            Err(_) => host.sleep(Duration::from_secs(1)),
        }
    }
}

/// This node, through its root helper.
pub(crate) struct Node {
    pub cfg: Arc<NodeConfig>,
    pub kernel: Arc<Mutex<Kernel>>,
}

fn said(error: CallError) -> String {
    error
        .refusal()
        .map_or("the node could not do it", |(_, why)| why)
        .to_string()
}

impl Node {
    fn helper(&self, command: WorkspaceCommand) -> Result<String, String> {
        let (_, helper) = workspace::runner(&self.cfg).map_err(said)?;
        ExecHelper::new(helper.to_vec())
            .and_then(|helper| helper.run(&HelperCommand::Workspace(command)))
            .map_err(|error| error.to_string())
    }

    fn read<T: serde::de::DeserializeOwned>(&self, command: WorkspaceCommand) -> Result<T, String> {
        serde_json::from_str(&self.helper(command)?).map_err(|error| error.to_string())
    }
}

impl Host for Node {
    fn now(&self) -> u64 {
        now_ms()
    }

    fn sleep(&self, time: Duration) {
        thread::sleep(time);
    }

    fn free_memory(&self) -> Result<u64, String> {
        let text = std::fs::read_to_string("/proc/meminfo").map_err(|error| error.to_string())?;
        text.lines()
            .find_map(|line| line.strip_prefix("MemAvailable:"))
            .and_then(|rest| rest.trim().strip_suffix("kB")?.trim().parse::<u64>().ok())
            .map(|kib| kib << 10)
            .ok_or_else(|| "the free memory of this host is not known".into())
    }

    fn run(&self, command: WorkspaceCommand) -> Result<(), String> {
        self.helper(command).map(|_| ())
    }

    fn disk(&self, id: &str) -> Result<Status, String> {
        self.read(WorkspaceCommand::ColdStatus(id.into()))
    }

    fn answers(&self, id: &str, address: &str) -> Result<Answers, String> {
        let address = address.parse().map_err(|_| "not an address".to_string())?;
        let id = id.into();
        self.read(WorkspaceCommand::GuestAnswers { id, address })
    }

    fn lock(&self, record: &ServiceConfig) -> Result<File, String> {
        workspace::start_lock(&self.cfg, record).map_err(said)
    }

    fn start(&self, record: &ServiceConfig, lock: File) -> Result<(), String> {
        workspace::start(&self.cfg, &self.kernel, record, lock)
            .map(|_| ())
            .map_err(said)
    }

    fn stop(&self, record: &ServiceConfig, lock: &File) -> Result<StopOutcome, String> {
        workspace::stop_locked(&self.cfg, record, lock).map_err(said)
    }

    fn intend(&self, record: &ServiceConfig, lock: &File, running: bool) -> Result<(), String> {
        workspace::set_intended_running(&self.cfg, record, lock, running).map_err(said)
    }

    fn remove(&self, record: &ServiceConfig) -> Result<(), String> {
        workspace_services::remove(&self.cfg, &self.kernel, record, now_ms()).map_err(said)
    }
}

fn words(failure: crate::Failure) -> String {
    use crate::Failure::{Config, Refused, Runtime, Tool, Unauthorized, Usage};
    match failure {
        Usage(why) | Config(why) | Runtime(why) | Unauthorized(why) | Refused(why) => why,
        Tool(value) => value.to_string(),
    }
}

impl Node {
    /// A name can be paired anew. The plan is for one identity.
    fn same(&self, peer: &source::Peer) -> Result<(), String> {
        if source::Wire::peer(self, &peer.name)? == *peer {
            Ok(())
        } else {
            Err(format!(
                "{} is another node now than when the plan was made",
                peer.name
            ))
        }
    }

    fn carry(
        &self,
        peer: &source::Peer,
        command: WorkspaceCommand,
        watch: &mut (dyn FnMut(&MigrateFrame) + Send),
    ) -> Result<MigrateFrame, String> {
        self.same(peer)?;
        crate::fc_migrate::carry(&self.cfg, &peer.name, command, false, watch).map_err(words)
    }
}

impl source::Wire for Node {
    fn own_key(&self) -> Result<String, String> {
        arca_link::State::open(&self.cfg.state_dir)
            .and_then(|state| state.existing_id())
            .map_err(|error| error.to_string())?
            .map(|id| id.to_string())
            .ok_or_else(|| "Arca Link was never set up here".into())
    }

    fn peer(&self, name: &str) -> Result<source::Peer, String> {
        let key = crate::fc_migrate::paired(&self.cfg, name)
            .map_err(|_| format!("no single node named {name} is paired with this one"))?;
        let name = name.to_string();
        Ok(source::Peer { name, key })
    }

    fn ask(&self, peer: &source::Peer, request: &Value) -> Result<Value, link::AskError> {
        self.same(peer).map_err(link::AskError::Unreachable)?;
        link::ask(&self.cfg.state_dir, &peer.name, request)
    }

    fn send(
        &self,
        peer: &source::Peer,
        id: &str,
        plan: &str,
        last: bool,
        watch: &mut (dyn FnMut(source::Passed) + Send),
    ) -> Result<Round, String> {
        let command = WorkspaceCommand::ColdSend {
            id: id.into(),
            peer: peer.key.clone(),
            plan: plan.into(),
            last,
        };
        let mut passed = source::Passed::default();
        let result = self.carry(peer, command, &mut |frame| match frame {
            MigrateFrame::ExtentChunk { chunk, .. } => passed.sent += u64::from(chunk.raw_len),
            MigrateFrame::KeepAlive => {
                passed.compared += arca_fc_migrate::cold::PART_BYTES;
                watch(passed);
            }
            _ => {}
        })?;
        match result {
            MigrateFrame::ColdResult { result } => result,
            _ => Err("the copy ended without a result".into()),
        }
    }

    fn settle(&self, peer: &source::Peer, id: &str) -> Result<Settled, String> {
        let command = WorkspaceCommand::HotSettle {
            id: id.into(),
            peer: peer.key.clone(),
        };
        match self.carry(peer, command, &mut |_| ())? {
            MigrateFrame::SettleResult { result } => result,
            _ => Err("the other node's answer does not read".into()),
        }
    }
}

#[cfg(test)]
#[path = "cold_move/source_tests.rs"]
mod source_tests;
#[cfg(test)]
#[path = "cold_move/target_tests.rs"]
mod target_tests;
#[cfg(test)]
#[path = "cold_move/world.rs"]
mod world;
