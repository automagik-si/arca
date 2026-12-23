//! The cold move of an imported virtual machine between two nodes without Incus, over Arca Link.
//!
//! The verbs, plans, journal and status are those of [`crate::instance_move`], which hands over to this module when the
//! node has no Incus. The disk and the signed handover belong to `arca-fc-migrate` and the root helper: their records
//! alone say which host may boot the machine. This module decides when a round runs and when the guest stops, keeps the
//! owner's approval, makes the tenants and records on the target, and checks the guest there.
//!
//! - `fit`: what the target would do with a whole batch, or why it cannot take it. Changes nothing.
//! - `link`: how the two daemons speak.
//! - `target`: the target's answers, its saved batches, and the trial of a guest.
use super::*;
use crate::service::ServiceConfig;
use crate::workspace;
use arca_kernel::desired::Entry;
use arca_microvm::stop::StopOutcome;
use serde::Serialize;
use std::fs::File;

#[path = "cold_move/fit.rs"]
pub(crate) mod fit;
#[path = "cold_move/link.rs"]
pub(crate) mod link;
#[path = "cold_move/target.rs"]
pub(crate) mod target;

/// The `mode` of a plan that this module made.
const MODE: &str = "link";
/// How long a machine's lock may stay with something else, such as the start-up recovery.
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

/// The helper's `cold-status`: what this host's records and disks say about a machine.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(crate) struct Disk {
    pub guest: String,
    /// The fence of a machine that is leaving this host, or left it.
    pub mark: Option<String>,
    /// The fence of a machine that is arriving here.
    pub arrival: Option<String>,
    pub bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub staged_bytes: Option<u64>,
    pub free_bytes: u64,
}

/// What the move does to this host's machines. The tests put a model of two hosts in its place.
pub(crate) trait Host: Send + Sync {
    fn now(&self) -> u64;
    fn sleep(&self, time: Duration);
    fn free_memory(&self) -> Result<u64, String>;
    /// Run a helper command that only succeeds or fails.
    fn run(&self, command: WorkspaceCommand) -> Result<(), String>;
    fn disk(&self, id: &str) -> Result<Disk, String>;
    fn answers(&self, id: &str, address: &str) -> Result<Answers, String>;
    /// Take the machine's lock without waiting.
    fn lock(&self, record: &ServiceConfig) -> Result<File, String>;
    fn start(&self, record: &ServiceConfig, lock: File) -> Result<(), String>;
    fn stop(&self, record: &ServiceConfig, lock: &File) -> Result<StopOutcome, String>;
    fn intend(&self, record: &ServiceConfig, lock: &File, running: bool) -> Result<(), String>;
}

/// Answer the paired nodes, and go on with the trials that a restart of this node cut.
pub(crate) fn serve(cfg: Arc<NodeConfig>, kernel: Arc<Mutex<Kernel>>) -> io::Result<()> {
    let node = Node {
        cfg: cfg.clone(),
        kernel: kernel.clone(),
    };
    let state = cfg.state_dir.clone();
    let target = target::Target::new(cfg, kernel, Arc::new(node));
    let answers = target.clone();
    link::serve(
        &state,
        Arc::new(move |peer, request| answers.answer(peer, request)),
    )?;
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

    fn disk(&self, id: &str) -> Result<Disk, String> {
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
}

#[cfg(test)]
#[path = "cold_move/target_tests.rs"]
mod target_tests;
#[cfg(test)]
#[path = "cold_move/world.rs"]
mod world;
