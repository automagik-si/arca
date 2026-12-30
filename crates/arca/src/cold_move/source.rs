//! The node that gives the machines away.
//!
//! The move's journal says what this node began, and the helper's mark says whether a machine is still its own. After a
//! restart those two are enough: [`Source::run`] looks at them for each machine and goes on from there.
use super::fit::{self, Expect, Fit, Moved, Step};
use super::link::AskError;
use super::*;
use crate::instance_move::{
    InstanceRecord, MoveRecord, Moves, Wanted, fold, invalid, plan_digest, refused,
};
use arca_fc_migrate::cold::Round;
use arca_fc_migrate::handover::Settled;

const MINUTE: u64 = 60_000;
/// A round without any progress for this long ends the move of a machine that still runs here.
const COPY_PATIENCE: u64 = 30 * MINUTE;
/// The same for the last round, while the guest is stopped.
const LAST_PATIENCE: u64 = 10 * MINUTE;
/// How long the target may take to answer a request that nothing runs without.
const ASK_PATIENCE: u64 = 10 * MINUTE;
/// The longest time between two tries to tell a target what did not stay there.
const DROP_WAIT: u64 = 5 * 60;

/// The paired node that takes the machines, as the plan names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Peer {
    pub name: String,
    pub key: String,
}

/// How far one round is.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Passed {
    /// Bytes of the disk that both sides compared.
    pub compared: u64,
    pub sent: u64,
}

/// What the move asks of the other node. The tests put the target of a model in its place.
pub(crate) trait Wire: Send + Sync {
    fn own_key(&self) -> Result<String, String>;
    /// The paired node with this name.
    fn peer(&self, name: &str) -> Result<Peer, String>;
    fn ask(&self, peer: &Peer, request: &Value) -> Result<Value, AskError>;
    fn send(
        &self,
        peer: &Peer,
        id: &str,
        plan: &str,
        last: bool,
        watch: &mut (dyn FnMut(Passed) + Send),
    ) -> Result<Round, String>;
    fn settle(&self, peer: &Peer, id: &str) -> Result<Settled, String>;
}

/// The arguments of a plan, or the same read back from one that was approved.
pub(crate) struct Asked {
    pub target: String,
    pub rounds: u64,
    pub lower: bool,
    pub machines: Vec<(Wanted, Option<fit::Into>)>,
}

/// What a plan call found.
struct Found {
    /// Every reason against it, by project and name.
    blocked: Vec<(Wanted, Vec<String>)>,
    /// The reasons that belong to no machine.
    reasons: Vec<String>,
    fitting: Vec<String>,
    plan: Option<Value>,
}

/// The approval of a card, which the target checks itself.
#[derive(Debug, Clone)]
pub(crate) struct Signed {
    pub args: Value,
    pub proposal: String,
    pub approval: String,
}

/// Why a machine did not go over.
enum Failed {
    /// It runs here as before, or runs here again.
    Back(String),
    Held(Vec<Value>, String),
}

pub(crate) struct Source {
    pub host: Arc<dyn Host>,
    pub wire: Arc<dyn Wire>,
    /// Whether a thread of [`Source::tidy`] is at work.
    tidying: Mutex<bool>,
}

fn known<T>(what: &str, value: Result<T, String>) -> Result<T, String> {
    value.map_err(|why| format!("{what} is not known ({why})"))
}

impl Source {
    pub(crate) fn new(host: Arc<dyn Host>, wire: Arc<dyn Wire>) -> Self {
        Self {
            host,
            wire,
            tidying: Mutex::default(),
        }
    }

    /// Look at everything, here and on the target, and change nothing but what an earlier move left there.
    fn look(&self, moves: &Moves, asked: &Asked) -> Result<Found, CallError> {
        let mut found = Found {
            blocked: Vec::new(),
            reasons: Vec::new(),
            fitting: Vec::new(),
            plan: None,
        };
        let entries = lock(&moves.kernel)?.entries().to_vec();
        let records = fold(&super::read_journal(&moves.journal)?);
        let peer = self.wire.peer(&asked.target);
        let own = known("this node's Link identity", self.wire.own_key());
        let mut vms: Vec<Moved> = Vec::new();
        for (wanted, into) in &asked.machines {
            let (vm, mut whys) = self.machine(moves, &entries, wanted);
            for record in records.values().filter(|one| one.ended_at.is_none()) {
                if record.instances.iter().any(|one| {
                    vm.as_ref().is_some_and(|vm| {
                        one.project == vm.record.project && one.name == vm.record.name
                    })
                }) {
                    whys.push(format!("it is in move {}, which has not ended", record.id));
                }
            }
            if let Some(mut vm) = vm {
                vm.into = into.clone();
                // A machine that got a tenant of its own when it came goes home to the one that it left.
                if into.is_none()
                    && let Ok(peer) = &peer
                {
                    match target::origin(&moves.cfg.state_dir, vm.id(), &peer.key) {
                        Ok(Some(home)) if home != vm.tenant.id => {
                            vm.into = Some(fit::Into {
                                id: home,
                                label: None,
                                expect: Expect::Home,
                            });
                        }
                        Ok(_) => {}
                        Err(why) => whys.push(said(why)),
                    }
                }
                if vms.iter().any(|other| other.id() == vm.id()) {
                    whys.push("it is named twice".into());
                } else {
                    vms.push(vm);
                }
            }
            found.blocked.push((wanted.clone(), whys));
        }
        found.reasons.extend(own.as_ref().err().cloned());
        let peer = match peer {
            Ok(peer) => Some(peer),
            Err(why) => {
                found.reasons.push(why);
                None
            }
        };
        let mut answer = None;
        if let (Some(peer), false) = (&peer, vms.is_empty()) {
            for record in records.values().filter(|one| one.target == peer.name) {
                self.clean(moves, peer, record, &vms);
            }
            let keys: Vec<String> = lock(&moves.kernel)?
                .owner_passkey_lines()
                .into_iter()
                .map(|key| key.fingerprint)
                .collect();
            let ask = json!({"op": "fit", "vms": vms, "lower": asked.lower, "passkeys": keys});
            let fit = self.wire.ask(peer, &ask).map_err(|error| match error {
                AskError::Unreachable(why) => {
                    format!(
                        "{} could not be asked, so what it has room for is not known: {why}",
                        peer.name
                    )
                }
                AskError::Refused(why) => why,
            });
            match fit.and_then(|fit| {
                serde_json::from_value::<Fit>(fit).map_err(|_| {
                    format!(
                        "{}'s answer does not read; do both nodes run the same version of Arca?",
                        peer.name
                    )
                })
            }) {
                Ok(fit) => answer = Some(fit),
                Err(why) => found.reasons.push(why),
            }
        }
        if let Some(fit) = &answer {
            found.fitting = fit.fitting.clone();
            found
                .reasons
                .extend(fit.refusals.get("").cloned().unwrap_or_default());
            for (wanted, whys) in &mut found.blocked {
                let id = vms.iter().find(|vm| called(vm, wanted)).map(Moved::id);
                for why in id.and_then(|id| fit.refusals.get(id)).into_iter().flatten() {
                    if !whys.contains(why) {
                        whys.push(why.clone());
                    }
                }
            }
        }
        found.blocked.retain(|(_, whys)| !whys.is_empty());
        if found.blocked.is_empty()
            && found.reasons.is_empty()
            && let (Some(fit), Some(peer), Ok(own)) = (answer, peer, own)
        {
            let host = crate::cmd_serve::approval_host(&moves.cfg)
                .map_err(|_| workspace::refused("this node's host name is not known"))?;
            let instances: Vec<Value> = vms
                .iter()
                .map(|vm| {
                    json!({
                        "project": vm.record.project, "name": vm.record.name, "uuid": vm.id(),
                        "status": if vm.running { "Running" } else { "Stopped" },
                        "bytes": disk_bytes(vm),
                        "oldAddress": vm.record.ipv4, "newAddress": fit.addresses.get(vm.id()),
                    })
                })
                .collect();
            let mut plan = json!({
                "mode": MODE, "rounds": asked.rounds, "lowerLimits": asked.lower,
                "source": {"node": host, "linkKey": own},
                "target": {"name": peer.name, "linkKey": peer.key},
                "vms": vms, "fit": fit, "instances": instances, "twins": twins(&entries, &vms),
            });
            let now = moves.now();
            // A plan runs once, and a move that failed may leave everything as it was. So the next one names that move.
            while let Some(ran) = {
                let digest = plan_digest(&plan);
                records.values().find(|record| record.plan == digest)
            } {
                plan["after"] = json!(ran.id);
            }
            plan["digest"] = json!(plan_digest(&plan));
            plan["createdAt"] = json!(now);
            plan["expiresAt"] = json!(now + crate::instance_move::PLAN_TTL_MS);
            found.plan = Some(plan);
        }
        Ok(found)
    }

    /// One machine as it is here now, and why it cannot move. What cannot be read is a reason too.
    fn machine(
        &self,
        moves: &Moves,
        entries: &[Entry],
        wanted: &Wanted,
    ) -> (Option<Moved>, Vec<String>) {
        let mut whys = Vec::new();
        let services = service_entries(entries);
        let here = services.iter().map(|(_, record)| record).find(|record| {
            record.project == wanted.project
                && (record.name == wanted.name || record.instance == wanted.name)
        });
        let Some(record) = here.cloned() else {
            return (None, vec!["this node has no such service".into()]);
        };
        whys.extend(fit::unmovable(&record));
        let id = record.id.clone().unwrap_or_default();
        let hosts: Vec<String> = services
            .iter()
            .filter_map(|(_, other)| other.edge.as_ref())
            .flat_map(|edge| &edge.routes)
            .filter(|route| {
                [&route.workspace_id, &route.workload_id].contains(&&record.id)
                    || (route.project == record.project && route.instance == record.instance)
            })
            .map(|route| route.hostname.clone())
            .collect();
        if !hosts.is_empty() {
            whys.push(format!(
                "the node's edge has routes to it ({}), which do not move yet",
                hosts.join(", ")
            ));
        }
        let folder = moves.cfg.state_dir.join("secrets").join(record.entry_id());
        match std::fs::read_dir(folder) {
            Ok(files) => match files.collect::<Result<Vec<_>, _>>() {
                Ok(files) => {
                    let names: Vec<String> = files
                        .into_iter()
                        .map(|file| file.file_name().to_string_lossy().into_owned())
                        .filter(|name| !record.secret_refs.contains_key(name))
                        .collect();
                    if !names.is_empty() {
                        whys.push(format!(
                            "it has secrets in Arca ({}), which does not move yet",
                            names.join(", ")
                        ));
                    }
                }
                Err(error) => whys.push(format!("whether it has secrets is not known ({error})")),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => whys.push(format!("whether it has secrets is not known ({error})")),
        }
        let tenant = record
            .tenant
            .as_ref()
            .and_then(|tenant| tenants::scope_of(&moves.cfg, &tenant.id, entries).ok());
        if record.tenant.is_none() {
            whys.push("it is in no tenant, and only a tenant's machine moves yet".into());
        } else if tenant.is_none() {
            whys.push("its tenant on this node is not known".into());
        }
        let disk = known("the state of its disk", self.host.disk(&id))
            .map_err(|why| whys.push(why))
            .ok();
        if let Some(disk) = &disk {
            match (disk.mark, disk.arrival) {
                (Some(Mark::Retired), _) => whys.push("it was moved away already".into()),
                (Some(_), _) => whys.push("an earlier move of it is not settled".into()),
                (None, Some(_)) => whys.push("its own move to this node is not over".into()),
                (None, None) if disk.bytes.is_none() => {
                    whys.push("this node has no local disk of it".into());
                }
                (None, None) => {}
            }
            if !matches!(disk.guest, GuestState::Running | GuestState::Stopped) {
                whys.push("whether it runs is not known".into());
            }
        }
        let vm = tenant.map(|scope| Moved {
            running: disk
                .as_ref()
                .is_some_and(|disk| disk.guest == GuestState::Running),
            used_bytes: disk.and_then(|disk| disk.used_bytes).unwrap_or_default(),
            tenant: fit::Tenant {
                id: scope.id,
                label: scope.config.label,
                caps: scope.config.caps,
                block: scope.config.block,
            },
            into: None,
            record,
        });
        (vm, whys)
    }

    /// Let the target forget machines that never stayed there.
    fn clean(&self, moves: &Moves, peer: &Peer, record: &MoveRecord, vms: &[Moved]) {
        for one in record.instances.iter().filter(|one| owes_drop(record, one)) {
            if vms.iter().any(|vm| one.uuid.as_deref() == Some(vm.id())) {
                self.drop_there(moves, peer, record, one);
            }
        }
    }

    fn drop_there(&self, moves: &Moves, peer: &Peer, record: &MoveRecord, one: &InstanceRecord) {
        let ask = json!({"op": "drop", "digest": record.plan, "id": one.uuid});
        if self.wire.ask(peer, &ask).is_ok() {
            note(moves, &record.id, one, "dropped", json!({}));
        }
    }

    /// Ask the targets again and again to forget the machines that never stayed there, until each one has done it. Until
    /// then a target must take the move for open, and refuses to remove what it has of them.
    fn tidy(self: &Arc<Self>, moves: &Arc<Moves>) {
        let mut tidying = self.tidying.lock().unwrap_or_else(PoisonError::into_inner);
        if *tidying {
            return;
        }
        match untold(moves) {
            Ok(list) if list.is_empty() => return,
            Ok(_) => {}
            Err(why) => {
                eprintln!("arca: cold-move tidy: cannot read move journal: {why}");
                return;
            }
        }
        let (source, moves) = (self.clone(), moves.clone());
        let spawned = thread::Builder::new()
            .name("arca-vm-drops".into())
            .spawn(move || {
                let mut wait = 5;
                loop {
                    match untold(&moves) {
                        Ok(records) => {
                            for record in records {
                                let Ok(plan) = plan_of(&moves, &record) else {
                                    continue;
                                };
                                if let Ok(vms) = machines(&plan) {
                                    source.clean(&moves, &peer_of(&record, &plan), &record, &vms);
                                }
                            }
                        }
                        Err(why) => {
                            eprintln!("arca: cold-move tidy: cannot read move journal: {why}");
                        }
                    }
                    source.host.sleep(Duration::from_secs(wait));
                    wait = (wait * 2).min(DROP_WAIT);
                    // A move that ends from here on sees that no thread is at work.
                    let mut tidying =
                        (source.tidying.lock()).unwrap_or_else(PoisonError::into_inner);
                    match untold(&moves) {
                        Ok(list) if list.is_empty() => {
                            *tidying = false;
                            return;
                        }
                        Ok(_) => {}
                        Err(why) => {
                            eprintln!("arca: cold-move tidy: cannot read move journal: {why}");
                        }
                    }
                }
            });
        *tidying = spawned.is_ok();
    }

    /// The answer of `instance_move_plan`.
    pub(crate) fn plan(&self, moves: &Moves, args: &Value) -> Result<Value, CallError> {
        let machines = crate::instance_move::parse_refs(&args["instances"], true)?;
        let asked = Asked {
            target: crate::instance_move::target_arg(args)?,
            rounds: args["rounds"]
                .as_u64()
                .unwrap_or(crate::instance_move::DEFAULT_ROUNDS),
            lower: args["lowerLimits"] == true,
            machines: machines
                .into_iter()
                .zip(args["instances"].as_array().into_iter().flatten())
                .map(|(wanted, arg)| {
                    if arg.get("spotCheck").is_some() {
                        return Err(invalid(
                            "spotCheck: Arca does not look inside an imported virtual machine",
                        ));
                    }
                    let into = match arg.get("tenant") {
                        Some(tenant) => Some(own_tenant(moves, tenant)?),
                        None => None,
                    };
                    Ok((wanted, into))
                })
                .collect::<Result<_, CallError>>()?,
        };
        let found = self.look(moves, &asked)?;
        let count = asked.machines.len();
        let message = if found.plan.is_some() {
            format!(
                "planned {count} machine(s) to {}: propose it with action_propose instance_move and the digest; the plan expires an hour after it was first made",
                asked.target
            )
        } else {
            let mut words = vec![format!(
                "not planned: {} of {count} machine(s) cannot move to {} as they stand",
                found.blocked.len(),
                asked.target
            )];
            words.extend(found.reasons.iter().cloned());
            if !found.fitting.is_empty() {
                words.push(format!(
                    "these tenants would fit together as they are: {}",
                    found.fitting.join(", ")
                ));
            }
            words.join(". ")
        };
        let plan = match found.plan {
            Some(plan) => Some(
                moves
                    .plans
                    .save(plan, moves.now())
                    .map_err(|_| internal())?,
            ),
            None => None,
        };
        let field = |name: &str| plan.as_ref().map_or(Value::Null, |plan| plan[name].clone());
        let blocked: Vec<Value> = found
            .blocked
            .iter()
            .map(|(one, whys)| json!({"project": one.project, "name": one.name, "reasons": whys}))
            .collect();
        Ok(json!({
            "go": plan.is_some(), "phase": if plan.is_some() { "planned" } else { "blocked" },
            "digest": field("digest"), "expiresAt": field("expiresAt"), "target": asked.target,
            "blocked": blocked, "reasons": found.reasons, "fitting": found.fitting,
            "preflight": {}, "message": message, "plan": plan,
        }))
    }

    /// Why an approved plan may not start now. It asks the target, so an owner's approval is not spent in vain.
    fn still_holds(&self, moves: &Moves, plan: &Value) -> Result<(), CallError> {
        let vms = machines(plan)?;
        let asked = Asked {
            target: plan["target"]["name"].as_str().unwrap_or_default().into(),
            rounds: plan["rounds"].as_u64().unwrap_or_default(),
            lower: plan["lowerLimits"] == true,
            machines: vms
                .iter()
                .map(|vm| {
                    let wanted = Wanted {
                        project: vm.record.project.clone(),
                        name: vm.record.name.clone(),
                        spot_check: String::new(),
                    };
                    (wanted, vm.into.clone())
                })
                .collect(),
        };
        let found = self.look(moves, &asked)?;
        let changed = |why: String| {
            refused(
                "PlanChanged",
                format!("nothing moved: {why}. Plan the move again for a new card"),
            )
        };
        let Some(fresh) = found.plan else {
            let whys = found
                .blocked
                .into_iter()
                .map(|(one, whys)| format!("{}/{}: {}", one.project, one.name, whys.join("; ")));
            let whys: Vec<String> = found.reasons.into_iter().chain(whys).collect();
            return Err(changed(whys.join(". ")));
        };
        // A guest that runs writes, so its disk may use more by now.
        let steady = |plan: &Value| {
            let mut plan = plan.clone();
            // Only what the disk used then says whether a plan is the same as one that ran.
            plan["after"] = Value::Null;
            for list in ["vms", "instances"] {
                for one in plan[list].as_array_mut().into_iter().flatten() {
                    one["usedBytes"] = Value::Null;
                    one["bytes"] = Value::Null;
                }
            }
            plan_digest(&plan)
        };
        if steady(plan) != steady(&fresh) {
            return Err(changed(
                "a machine, a tenant or the target changed since the plan was made".into(),
            ));
        }
        Ok(())
    }

    /// Start an approved plan. The grant is spent once nothing speaks against it.
    pub(crate) fn begin(
        self: &Arc<Self>,
        moves: &Arc<Moves>,
        plan: &Value,
        args: Value,
        grant: &str,
    ) -> Result<Value, CallError> {
        let digest = plan["digest"].as_str().unwrap_or_default().to_string();
        let id = Moves::move_id(&digest);
        if plan_digest(plan) != digest {
            return Err(refused(
                "PlanChanged",
                "the plan file is not the one that was approved",
            ));
        }
        self.still_holds(moves, plan)?;
        let _starting = moves.starting.lock().map_err(|_| internal())?;
        for record in fold(&super::read_journal(&moves.journal)?).values() {
            if record.plan == digest {
                return Err(refused(
                    "AlreadyRun",
                    format!("this plan already ran as move {id}"),
                ));
            }
            for one in record
                .instances
                .iter()
                .filter(|_| record.ended_at.is_none())
            {
                if machines(plan)?
                    .iter()
                    .any(|vm| one.uuid.as_deref() == Some(vm.id()))
                {
                    return Err(refused(
                        "InstanceMoving",
                        format!("{} is in move {}, which has not ended", one.name, record.id),
                    ));
                }
            }
        }
        let signed = sign(moves, ActionKind::InstanceMove, args, grant)?;
        let now = moves.now();
        let rounds = plan["rounds"].as_u64().unwrap_or_default();
        let instances: Vec<Value> = machines(plan)?
            .iter()
            .map(|vm| {
                json!({
                    "project": vm.record.project, "name": vm.record.name, "uuid": vm.id(),
                    "roundsTotal": rounds_of(vm.running, rounds) + 1, "bytesTotal": vm.used_bytes,
                    "oldAddress": vm.record.ipv4,
                    "newAddress": plan["fit"]["addresses"][vm.id()],
                })
            })
            .collect();
        let written = moves.note(json!({"event": "plan", "at": now, "move": id, "plan": plan}))
            && moves.note(json!({
                "event": "begin", "at": now, "move": id, "plan": digest, "mode": MODE,
                "target": plan["target"]["name"], "proposal": signed.proposal, "instances": instances,
            }));
        if !written {
            return Err(refused(
                "JournalUnwritable",
                "the move journal could not be written, so the move did not begin and nothing moved",
            ));
        }
        self.spawn(moves, &id, Some(signed))?;
        Ok(json!({
            "move": id, "plan": digest, "target": plan["target"]["name"], "phase": "copying",
            "instances": Moves::refs_of(plan),
            "message": format!("the move {id} has started; follow it with instance_move_status {{\"move\": \"{id}\"}}"),
        }))
    }

    fn spawn(
        self: &Arc<Self>,
        moves: &Arc<Moves>,
        id: &str,
        signed: Option<Signed>,
    ) -> Result<(), CallError> {
        if let Ok(mut running) = moves.running.lock() {
            if running.iter().any(|one| one == id) {
                return Ok(());
            }
            running.push(id.to_string());
        }
        let (source, moves, id) = (self.clone(), moves.clone(), id.to_string());
        thread::Builder::new()
            .name(format!("arca-{id}"))
            .spawn(move || {
                source.run(&moves, &id, signed);
                if let Ok(mut running) = moves.running.lock() {
                    running.retain(|one| *one != id);
                }
                source.tidy(&moves);
            })
            .map(|_| ())
            .map_err(|_| internal())
    }

    /// Go on with every move that a restart of this node cut.
    pub(crate) fn recover(self: &Arc<Self>, moves: &Arc<Moves>) {
        let lines = match moves.journal.try_lines() {
            Ok(lines) => lines,
            Err(why) => {
                eprintln!("arca: cold-move recovery: cannot read move journal: {why}");
                return;
            }
        };
        for record in fold(&lines).into_values() {
            if record.link
                && record.ended_at.is_none()
                && self.spawn(moves, &record.id, None).is_err()
            {
                eprintln!("arca: move {} could not go on", record.id);
            }
        }
        self.tidy(moves);
    }

    /// The whole move, one machine after the other, from wherever it stands.
    fn run(&self, moves: &Moves, id: &str, signed: Option<Signed>) {
        let lines = match moves.journal.try_lines() {
            Ok(lines) => lines,
            Err(why) => {
                eprintln!("arca: cold-move {id}: cannot read move journal: {why}");
                return;
            }
        };
        let plan = lines
            .iter()
            .rev()
            .find(|line| line["event"] == "plan" && line["move"] == id)
            .map(|line| line["plan"].clone());
        let read = || match moves.journal.try_lines() {
            Ok(lines) => fold(&lines).remove(id),
            Err(why) => {
                eprintln!("arca: cold-move {id}: cannot read move journal: {why}");
                None
            }
        };
        let (Some(plan), Some(record)) = (plan, read()) else {
            return;
        };
        let Ok(vms) = machines(&plan) else { return };
        let peer = peer_of(&record, &plan);
        let opened = record.opened || {
            let open = signed.as_ref().map(|signed| {
                let ask = json!({"op": "open", "plan": plan, "args": signed.args,
                    "proposal": signed.proposal, "approval": signed.approval});
                self.ask_patiently(&peer, &ask).map(|_| ())
            });
            match open.unwrap_or_else(|| {
                Err("this node restarted before the target had your approval".into())
            }) {
                Ok(()) => moves.note(json!({"event": "opened", "at": moves.now(), "move": id})),
                Err(why) => {
                    for one in &record.instances {
                        let why = format!("nothing was stopped or moved: {why}");
                        end(moves, id, one, "rolled_back", &why, json!({}));
                    }
                    false
                }
            }
        };
        // The owner's choice for held machines goes over before anything looks at them again.
        let mut chosen = Ok(());
        if let Some(signed) = signed.filter(|signed| opened && signed.args.get("keep").is_some()) {
            let ask = json!({"op": "keep", "digest": record.plan, "args": signed.args,
                "proposal": signed.proposal, "approval": signed.approval});
            chosen = self.ask_patiently(&peer, &ask).map(|_| ());
        }
        for vm in &vms {
            let Some(record) = read() else { return };
            let Some(one) = record
                .instances
                .iter()
                .find(|one| one.uuid.as_deref() == Some(vm.id()))
            else {
                continue;
            };
            if one.result.is_some() {
                continue;
            }
            let bad = |one: &&InstanceRecord| {
                one.stopping_at.is_some()
                    && one
                        .result
                        .as_deref()
                        .is_some_and(|result| result != "moved")
            };
            if one.stopping_at.is_none()
                && let Some(bad) = record.instances.iter().find(bad)
            {
                let why = format!(
                    "it was not started because {} failed after its stop; it is as it was",
                    bad.name
                );
                end(moves, id, one, "rolled_back", &why, json!({}));
                continue;
            }
            if let (Some(_), Err(why)) = (&one.keep, &chosen) {
                end(
                    moves,
                    id,
                    one,
                    "held",
                    &format!("your choice did not reach the target: {why}"),
                    json!({}),
                );
                continue;
            }
            match self.machine_goes(moves, &peer, &record, &plan, vm, one) {
                Ok(down) => end(moves, id, one, "moved", "", json!({"downtimeMs": down})),
                Err(Failed::Back(why)) => end(moves, id, one, "rolled_back", &why, json!({})),
                Err(Failed::Held(checks, why)) => {
                    note(
                        moves,
                        id,
                        one,
                        "verify",
                        json!({"ok": false, "checks": checks}),
                    );
                    end(moves, id, one, "held", &why, json!({}));
                }
            }
            moves.clear_live(id, &one.project, &one.name);
        }
        let Some(record) = read() else { return };
        self.clean(moves, &peer, &record, &vms);
        let results: Vec<&str> = record
            .instances
            .iter()
            .filter_map(|one| one.result.as_deref())
            .collect();
        let moved = results.iter().filter(|result| **result == "moved").count();
        moves.note(json!({"event": "end", "at": moves.now(), "move": id,
            "moved": moved, "of": results.len()}));
        moves.late_result(record.proposal.as_deref(), &results);
    }

    fn ask_patiently(&self, peer: &Peer, ask: &Value) -> Result<Value, String> {
        let end = self.host.now() + ASK_PATIENCE;
        loop {
            match self.wire.ask(peer, ask) {
                Ok(answer) => return Ok(answer),
                Err(AskError::Unreachable(_)) if self.host.now() < end => {
                    self.host.sleep(Duration::from_secs(5));
                }
                Err(why) => return Err(why.to_string()),
            }
        }
    }

    /// Move one machine from wherever it stands. Answers how long it was down.
    fn machine_goes(
        &self,
        moves: &Moves,
        peer: &Peer,
        record: &MoveRecord,
        plan: &Value,
        vm: &Moved,
        one: &InstanceRecord,
    ) -> Result<Option<u64>, Failed> {
        let id = &record.id;
        let disk = loop {
            match disk_patiently(&*self.host, vm.id()) {
                Ok(disk) => break disk,
                Err(why) if one.stopping_at.is_none() => return Err(Failed::Back(why)),
                Err(why) => show(moves, id, one, "cutover", &why),
            }
        };
        if disk.mark.is_some() {
            return self.settle(moves, peer, record, vm, one);
        }
        if one.stopping_at.is_some() {
            // Without a mark the target never got the machine, or gave it back.
            let why = if one.handed {
                "the target gave the machine back"
            } else {
                "this node restarted while it handed the machine over"
            };
            return Err(self.back(moves, id, vm, one, why.into()));
        }
        let rounds = rounds_of(vm.running, plan["rounds"].as_u64().unwrap_or_default());
        for round in one.rounds_done + 1..=rounds {
            self.round(moves, peer, record, vm, one, round, false)
                .map_err(Failed::Back)?;
        }
        let lock = self
            .cutover(moves, peer, record, plan, vm, one)
            .map_err(Failed::Back)?;
        let stopped = self.host.stop(&vm.record, &lock);
        let word = match &stopped {
            Ok(StopOutcome::AlreadyStopped) => "was_stopped",
            Ok(StopOutcome::Killed) => "power_cut",
            Ok(_) => "guest_powered_off",
            Err(why) => {
                drop(lock);
                return Err(self.back(
                    moves,
                    id,
                    vm,
                    one,
                    format!("it could not be stopped: {why}"),
                ));
            }
        };
        note(
            moves,
            id,
            one,
            "cutover",
            json!({"step": "stopped", "stop": word, "wasRunning": vm.running}),
        );
        let last = self.round(moves, peer, record, vm, one, rounds + 1, true);
        let fenced = loop {
            match self.host.disk(vm.id()) {
                Ok(disk) => break disk.mark.is_some(),
                Err(_) => self.host.sleep(Duration::from_secs(2)),
            }
        };
        drop(lock);
        match last {
            Err(why) if !fenced => {
                return Err(self.back(moves, id, vm, one, format!("the last round failed: {why}")));
            }
            _ => note(moves, id, one, "cutover", json!({"step": "handed"})),
        };
        self.settle(moves, peer, record, vm, one)
    }

    /// Everything that must hold just before the stop. It writes down that the stop begins.
    fn cutover(
        &self,
        moves: &Moves,
        peer: &Peer,
        record: &MoveRecord,
        plan: &Value,
        vm: &Moved,
        one: &InstanceRecord,
    ) -> Result<File, String> {
        show(moves, &record.id, one, "cutover", "");
        let lock = lock_patiently(&*self.host, &vm.record)?;
        let entries = super::lock(&moves.kernel).map_err(said)?.entries().to_vec();
        let same = service_entries(&entries)
            .iter()
            .any(|(_, here)| json!(here) == json!(vm.record));
        if !same {
            return Err("its settings changed since the plan was made".into());
        }
        let planned = if vm.running {
            GuestState::Running
        } else {
            GuestState::Stopped
        };
        // After a restart of this node its machines may still be starting.
        let end = self.host.now() + LOCK_WAIT.as_millis() as u64;
        let lock = {
            let mut lock = Some(lock);
            loop {
                let guest = disk_patiently(&*self.host, vm.id())?.guest;
                if guest == planned {
                    break match lock {
                        Some(lock) => lock,
                        None => lock_patiently(&*self.host, &vm.record)?,
                    };
                }
                if self.host.now() >= end {
                    return Err(match guest {
                        GuestState::Unknown => "whether it runs is not known",
                        _ if vm.running => "it ran when the plan was made and does not run now",
                        _ => "it was stopped when the plan was made and is not now",
                    }
                    .into());
                }
                drop(lock.take());
                self.host.sleep(Duration::from_secs(2));
            }
        };
        let mut saw = Answers::default();
        for _ in 0..if vm.running { 3 } else { 0 } {
            let now = self
                .host
                .answers(vm.id(), &vm.record.ipv4)
                .map_err(|why| format!("what it answers here could not be asked: {why}"))?;
            saw = Answers {
                arp: saw.arp || now.arp,
                ssh: saw.ssh || now.ssh,
            };
            if saw.arp && saw.ssh {
                break;
            }
            self.host.sleep(Duration::from_secs(1));
        }
        let ask = json!({"op": "stopping", "digest": plan["digest"], "id": vm.id(),
            "answers": saw, "running": vm.running});
        self.ask_patiently(peer, &ask)?;
        let step = json!({"step": "stopping", "wasRunning": vm.running, "answers": saw});
        if !note(moves, &record.id, one, "cutover", step) {
            return Err("the move journal could not be written".into());
        }
        Ok(lock)
    }

    /// One round, again and again while it gets anywhere.
    #[allow(clippy::too_many_arguments)]
    fn round(
        &self,
        moves: &Moves,
        peer: &Peer,
        record: &MoveRecord,
        vm: &Moved,
        one: &InstanceRecord,
        round: u64,
        last: bool,
    ) -> Result<(), String> {
        let host = &*self.host;
        let (total, used) = (disk_bytes(vm), vm.used_bytes);
        let began = host.now();
        let patience = if last { LAST_PATIENCE } else { COPY_PATIENCE };
        let (mut moved_on, mut wait, mut before) = (began, 5, 0);
        let sent = loop {
            let start = host.now();
            let mut seen = Passed::default();
            let mut watch = |now: Passed| {
                seen = now;
                let ms = host.now().saturating_sub(start).max(1);
                let rate = now.sent.saturating_mul(1000) / ms;
                moves.set_live(&record.id, &one.project, &one.name, |live| {
                    live.round = round;
                    live.phase = if last { "cutover" } else { "copying" }.into();
                    live.done = before;
                    live.processed = Some(now.sent);
                    live.speed = Some(rate).filter(|rate| *rate > 0);
                    live.left = time_left(ms, now, total, used, round == 1);
                    live.note = None;
                });
            };
            match self
                .wire
                .send(peer, vm.id(), &record.plan, last, &mut watch)
            {
                Ok(done) => break before + done.sent_bytes,
                // The helper was cut, but the machine was already handed over.
                Err(_) if last && host.disk(vm.id()).is_ok_and(|disk| disk.mark.is_some()) => {
                    break before + seen.sent;
                }
                Err(why) => {
                    before += seen.sent;
                    if seen.sent > 0 {
                        (moved_on, wait) = (host.now(), 5);
                    }
                    if host.now().saturating_sub(moved_on) >= patience {
                        return Err(format!(
                            "a copy round got nowhere for {} minutes: {why}",
                            patience / MINUTE
                        ));
                    }
                    moves.set_live(&record.id, &one.project, &one.name, |live| {
                        (live.left, live.speed) = (None, None);
                        live.note = Some(format!("the copy was cut and goes on by itself: {why}"));
                    });
                    host.sleep(Duration::from_secs(wait));
                    wait = (wait * 2).min(60);
                }
            }
        };
        let elapsed = host.now().saturating_sub(began).max(1);
        note(
            moves,
            &record.id,
            one,
            "round",
            json!({
                "round": round, "mode": if round == 1 { "full" } else { "delta" }, "bytes": sent,
                "elapsedMs": elapsed, "rateBytesPerSecond": sent.saturating_mul(1000) / elapsed,
                "final": last,
            }),
        );
        moves.clear_live(&record.id, &one.project, &one.name);
        Ok(())
    }

    /// The machine is fenced here. Only the target's signature says what it becomes, however long that takes.
    fn settle(
        &self,
        moves: &Moves,
        peer: &Peer,
        record: &MoveRecord,
        vm: &Moved,
        one: &InstanceRecord,
    ) -> Result<Option<u64>, Failed> {
        let ask = json!({"op": "trial", "digest": record.plan, "id": vm.id()});
        let mut wait = 2;
        let mut told = Value::Null;
        show(moves, &record.id, one, "checking_on_target", "");
        loop {
            let state = self.wire.ask(peer, &ask);
            if let Ok(now) = &state {
                told = now.clone();
            }
            let reason = told["reason"].as_str().unwrap_or_default().to_string();
            let checks = told["checks"].as_array().cloned().unwrap_or_default();
            match state
                .as_ref()
                .map(|now| now["state"].as_str().unwrap_or_default())
            {
                Ok("held") => {
                    let again = one
                        .keep
                        .as_ref()
                        .map_or("", |_| "it is still held after your choice: ");
                    return Err(Failed::Held(checks, format!("{again}{reason}")));
                }
                // The reason says why a trial does not get on.
                Ok("trying") => show(moves, &record.id, one, "checking_on_target", &reason),
                _ => {
                    // This also works without the target when its answer was already here.
                    let settled = lock_patiently(&*self.host, &vm.record)
                        .and_then(|_lock| self.wire.settle(peer, vm.id()));
                    let mark = self.host.disk(vm.id()).map(|disk| disk.mark);
                    match (settled, mark) {
                        (Ok(Settled { moved: true, .. }), _) | (_, Ok(Some(_)))
                            if self.is_retired(vm) =>
                        {
                            return Ok(self.gone(moves, record, vm, one, checks, &reason));
                        }
                        (_, Ok(None)) => {
                            let why = if reason.is_empty() {
                                "the target gave the machine back".into()
                            } else {
                                reason
                            };
                            return Err(self.back(moves, &record.id, vm, one, why));
                        }
                        (Err(why), _) => show(moves, &record.id, one, "checking_on_target", &why),
                        _ => {}
                    }
                }
            }
            self.host.sleep(Duration::from_secs(wait));
            wait = (wait * 2).min(30);
        }
    }

    fn is_retired(&self, vm: &Moved) -> bool {
        (self.host.disk(vm.id())).is_ok_and(|disk| disk.mark == Some(Mark::Retired))
    }

    fn gone(
        &self,
        moves: &Moves,
        record: &MoveRecord,
        vm: &Moved,
        one: &InstanceRecord,
        checks: Vec<Value>,
        reason: &str,
    ) -> Option<u64> {
        // The fence keeps it from starting here. This only spares each start of this node the try.
        let _ = lock_patiently(&*self.host, &vm.record)
            .and_then(|lock| self.host.intend(&vm.record, &lock, false));
        let stopped = moves
            .journal
            .try_lines()
            .map_err(|why| {
                eprintln!("arca: cold-move: cannot read move journal for downtime: {why}")
            })
            .ok()
            .and_then(|lines| fold(&lines).remove(&record.id))
            .and_then(|record| {
                record
                    .instances
                    .into_iter()
                    .find(|two| two.uuid == one.uuid)
            })
            .and_then(|one| one.stopping_at)
            .filter(|_| vm.running);
        let down = stopped.map(|at| moves.now().saturating_sub(at));
        note(
            moves,
            &record.id,
            one,
            "verify",
            json!({
                "ok": true, "checks": checks, "downtimeMs": down, "note": reason,
            }),
        );
        down
    }

    /// The machine is this node's again. Start it if it ran, and do not stop trying.
    fn back(
        &self,
        moves: &Moves,
        id: &str,
        vm: &Moved,
        one: &InstanceRecord,
        why: String,
    ) -> Failed {
        let mut wait = 2;
        loop {
            let tried = self.not_removed(moves, vm).and_then(|()| {
                if !vm.running {
                    return Ok(());
                }
                let lock = lock_patiently(&*self.host, &vm.record)?;
                if self.host.disk(vm.id())?.guest == GuestState::Running {
                    return Ok(());
                }
                self.host.start(&vm.record, lock)
            });
            match tried {
                Ok(()) if !vm.running => {
                    return Failed::Back(format!("{why}. It is stopped here, as it was"));
                }
                Ok(()) => return Failed::Back(format!("{why}. It runs here again")),
                Err(error) => show(
                    moves,
                    id,
                    one,
                    "rolling_back",
                    &format!("{why}. It is not ready here yet: {error}"),
                ),
            }
            self.host.sleep(Duration::from_secs(wait));
            wait = (wait * 2).min(60);
        }
    }

    /// While the disk was fenced, a release that does not know moves may have been asked to remove the machine. It writes that
    /// into the record before its helper refuses, and nothing takes it back. Such a machine would never start by itself or
    /// move again. This release refuses a removal during a move, so the word can only be from there.
    fn not_removed(&self, moves: &Moves, vm: &Moved) -> Result<(), String> {
        let writes = lock(&moves.kernel).map_err(said)?.write_gate();
        let _write = writes.lock().map_err(|_| "the node is busy".to_string())?;
        let mut kernel = lock(&moves.kernel).map_err(said)?;
        let Some(mut record) = record_of(kernel.entries(), vm).filter(|record| record.removing)
        else {
            return Ok(());
        };
        (record.removing, record.start) = (false, vm.record.start);
        let change = service_wiring::change(&record).map_err(said)?;
        let outcomes = kernel
            .propose(vec![change], self.host.now())
            .map_err(|_| "its record could not be saved".to_string())?;
        if service_wiring::failed_for(&outcomes, &[&record.entry_id()]) {
            return Err("its record could not be saved".into());
        }
        Ok(())
    }

    /// Delete the old copy of a machine that runs on the target. A cut in between leaves the record for the next finish.
    fn delete(&self, moves: &Moves, vm: &Moved) -> Result<(), String> {
        if !self.is_retired(vm) {
            return Err("this node does not know it as moved away".into());
        }
        let lock = lock_patiently(&*self.host, &vm.record)?;
        // The helper refuses any copy that is not fenced as moved away.
        self.host.run(WorkspaceCommand::HotFinish(vm.id().into()))?;
        drop(lock);
        self.forget(moves, vm)
    }

    /// Remove the record that the machine had here when it moved. One that a later move made for it stays.
    pub(super) fn forget(&self, moves: &Moves, vm: &Moved) -> Result<(), String> {
        let writes = lock(&moves.kernel).map_err(said)?.write_gate();
        let _write = writes.lock().map_err(|_| "the node is busy".to_string())?;
        let entries = lock(&moves.kernel).map_err(said)?.entries().to_vec();
        match record_of(&entries, vm) {
            Some(record) => self.host.remove(&record),
            None => Ok(()),
        }
    }

    /// The owner's card for a finish: delete the sources of what moved, or choose the copy of what is held.
    pub(crate) fn finish(
        self: &Arc<Self>,
        moves: &Arc<Moves>,
        record: &MoveRecord,
        args: Value,
        grant: &str,
    ) -> Result<Value, CallError> {
        let mut record = record.clone();
        let records = fold(&super::read_journal(&moves.journal)?);
        note_later(&moves.cfg.state_dir, &records, &mut record)?;
        let record = &record;
        let plan = plan_of(moves, record)?;
        let peer = peer_of(record, &plan);
        let vms = machines(&plan)?;
        let state = |id: &str| {
            let ask = json!({"op": "trial", "digest": record.plan, "id": id});
            self.wire
                .ask(&peer, &ask)
                .map(|now| now["state"].as_str().unwrap_or_default().to_string())
        };
        let id = &record.id;
        if let Some(keep) = args.get("keep").cloned() {
            let chosen = held(record, &args)?;
            for one in &chosen {
                match state(one.uuid.as_deref().unwrap_or_default()) {
                    Ok(state) if state == "held" => {}
                    Ok(_) => {
                        return Err(workspace::refused(format!(
                            "{} is not held on the target",
                            one.name
                        )));
                    }
                    Err(why) => return Err(workspace::refused(format!("nothing changed: {why}"))),
                }
            }
            let signed = sign(moves, ActionKind::InstanceMoveFinish, args, grant)?;
            for one in &chosen {
                note(
                    moves,
                    id,
                    one,
                    "choice",
                    json!({"keep": keep, "proposal": signed.proposal}),
                );
            }
            self.spawn(moves, id, Some(signed))?;
            return Ok(json!({
                "move": id, "deleted": [], "kept": [], "snapshotsDeleted": [], "at": moves.now(),
                "message": format!("the copy on the {} stays, as you chose; follow it with instance_move_status {{\"move\": \"{id}\"}}", keep.as_str().unwrap_or_default()),
            }));
        }
        let signed = lock(&moves.kernel)?.consume_action_grant(
            ActionKind::InstanceMoveFinish.as_str(),
            &args,
            grant,
        );
        if !signed {
            return Err(not_approved());
        }
        let (mut deleted, mut kept) = (Vec::new(), Vec::new());
        for one in open_moves(record) {
            let label = format!("{}/{}", one.project, one.name);
            let Some(vm) = vms.iter().find(|vm| one.uuid.as_deref() == Some(vm.id())) else {
                continue;
            };
            let done = match (
                super::moving(&moves.cfg.state_dir, vm.id()),
                self.host.disk(vm.id()),
            ) {
                (Err(why), _) => Err(said(why)),
                (Ok(Some(other)), _) => {
                    Err(format!("it is in move {}, which has not ended", other.id))
                }
                (_, Err(why)) => Err(format!("what is left of it here is not known: {why}")),
                // An earlier finish was cut, or a way home that failed here used up the old disk.
                (_, Ok(disk)) if (disk.mark, disk.arrival, disk.bytes) == (None, None, None) => {
                    self.forget(moves, vm)
                }
                (_, Ok(_)) => match state(vm.id()) {
                    Ok(state) if state == "runs" => self.delete(moves, vm),
                    Ok(_) => Err(format!("its copy was not read back on {}", record.target)),
                    Err(why) => Err(format!(
                        "its copy was not read back on {}: {why}",
                        record.target
                    )),
                },
            };
            match done {
                Ok(()) => deleted.push(label),
                Err(why) => kept.push(format!("{label}: {why}, so it was kept")),
            }
        }
        let at = moves.now();
        moves.note(
            json!({"event": "finish", "at": at, "move": id, "deleted": deleted,
            "kept": kept, "snapshotsDeleted": []}),
        );
        let message = format!(
            "move {id}: {} source(s) deleted on this host, {} kept",
            deleted.len(),
            kept.len()
        );
        Ok(json!({
            "move": id, "deleted": deleted, "kept": kept, "snapshotsDeleted": [], "at": at,
            "phase": crate::instance_move::finish_phase(!kept.is_empty()), "message": message,
        }))
    }
}

/// The record that the machine had here when it moved, and not one that a later move made for it.
fn record_of(entries: &[Entry], vm: &Moved) -> Option<ServiceConfig> {
    (service_entries(entries).into_iter())
        .map(|(_, record)| record)
        .find(|record| (&record.id, record.created) == (&vm.record.id, vm.record.created))
}

/// Whether the target of this move still has to forget the machine, which is this node's as before.
fn owes_drop(record: &MoveRecord, one: &InstanceRecord) -> bool {
    record.link && one.result.as_deref() == Some("rolled_back") && !one.dropped
}

/// The moves that ended, and whose target was not told so yet.
fn untold(moves: &Moves) -> Result<Vec<MoveRecord>, String> {
    Ok(fold(&moves.journal.try_lines()?)
        .into_values()
        .filter(|record| record.ended_at.is_some())
        .filter(|record| record.instances.iter().any(|one| owes_drop(record, one)))
        .collect())
}

/// The target as the plan names it.
fn peer_of(record: &MoveRecord, plan: &Value) -> Peer {
    let key = plan["target"]["linkKey"].as_str().unwrap_or_default();
    Peer {
        name: record.target.clone(),
        key: key.into(),
    }
}

fn called(vm: &Moved, wanted: &Wanted) -> bool {
    vm.is_called(&json!(wanted.project), &json!(wanted.name))
}

fn machines(plan: &Value) -> Result<Vec<Moved>, CallError> {
    serde_json::from_value(plan["vms"].clone())
        .map_err(|_| workspace::refused("the plan's machines do not read"))
}

fn plan_of(moves: &Moves, record: &MoveRecord) -> Result<Value, CallError> {
    super::read_journal(&moves.journal)?
        .into_iter()
        .rev()
        .find(|line| line["event"] == "plan" && line["move"] == *record.id)
        .map(|mut line| line["plan"].take())
        .ok_or_else(|| workspace::refused("the move's plan is not in the journal"))
}

fn disk_bytes(vm: &Moved) -> u64 {
    match vm.record.backend {
        Some(crate::service::ServiceBackend::Imported { bytes, .. }) => bytes,
        _ => 0,
    }
}

/// A stopped machine changes nothing, so one round and the last one are enough.
fn rounds_of(running: bool, rounds: u64) -> u64 {
    if running { rounds.max(1) } else { 1 }
}

/// By what is still to compare. In the first round, what is still to send may be less: a disk ends in empty space.
fn time_left(ms: u64, now: Passed, total: u64, used: u64, first: bool) -> Option<u64> {
    let left = |done: u64, all: u64| {
        let ms = u128::from(ms) * u128::from(all.saturating_sub(done)) / u128::from(done);
        u64::try_from(ms).unwrap_or(u64::MAX)
    };
    let compared = (now.compared > 0).then(|| left(now.compared, total))?;
    Some(if first && now.sent > 0 {
        compared.min(left(now.sent, used))
    } else {
        compared
    })
}

/// The tenant that a call chose for one machine.
fn own_tenant(moves: &Moves, arg: &Value) -> Result<fit::Into, CallError> {
    let word = |key: &str| arg[key].as_str().map(str::to_string);
    let (id, label) = (word("id"), word("label"));
    if label
        .as_deref()
        .is_some_and(|label| !arca_api::limits::tenant_label_ok(label))
    {
        return Err(invalid(
            "tenant.label: expected 1 to 63 characters on one line",
        ));
    }
    if id
        .as_deref()
        .is_some_and(|id| !arca_kernel::ownership::tenant_id_ok(id))
    {
        return Err(invalid(
            "tenant.id: expected 8 lowercase base32 characters (a to z, 2 to 7)",
        ));
    }
    Ok(match (id, label) {
        (Some(id), label) => fit::Into {
            id,
            label,
            expect: Expect::Any,
        },
        (None, Some(label)) => {
            let taken: Vec<String> = tenants::tenants(lock(&moves.kernel)?.entries())
                .into_iter()
                .map(|(_, tenant)| tenant.id)
                .collect();
            fit::Into {
                id: tenants::fresh_id(&taken)?,
                label: Some(label),
                expect: Expect::New,
            }
        }
        (None, None) => {
            return Err(invalid(
                "tenant: name a new tenant's label, or the ID of one on the target",
            ));
        }
    })
}

/// Other services here that came from the same image as a machine of the batch, by its ID.
fn twins(entries: &[Entry], vms: &[Moved]) -> BTreeMap<String, Vec<String>> {
    let image = |record: &ServiceConfig| json!(record.backend)["diskImage"].clone();
    vms.iter()
        .filter(|vm| !vm.running)
        .map(|vm| {
            let names = service_entries(entries)
                .into_iter()
                .filter(|(_, other)| other.id != vm.record.id && image(other).is_string())
                .filter(|(_, other)| image(other) == image(&vm.record))
                .map(|(_, other)| other.name)
                .collect::<Vec<_>>();
            (vm.id().to_string(), names)
        })
        .filter(|(_, names)| !names.is_empty())
        .collect()
}

pub(super) fn not_approved() -> CallError {
    refused(
        "NotApproved",
        "this action runs only from an approved proposal: propose it with action_propose, and it runs once the owner approves it",
    )
}

/// Spend the grant, and keep the owner's signed text for the target.
fn sign(moves: &Moves, action: ActionKind, args: Value, grant: &str) -> Result<Signed, CallError> {
    let mut kernel = lock(&moves.kernel)?;
    let approval = kernel.grant_approval(grant);
    let proposal = kernel.action_grant_id(grant);
    let (Some(approval), Some(proposal)) = (approval, proposal) else {
        return Err(not_approved());
    };
    if !kernel.consume_action_grant(action.as_str(), &args, grant) {
        return Err(not_approved());
    }
    Ok(Signed {
        args,
        proposal,
        approval,
    })
}

fn note(moves: &Moves, id: &str, one: &InstanceRecord, event: &str, more: Value) -> bool {
    let mut line = json!({"event": event, "at": moves.now(), "move": id,
        "project": one.project, "name": one.name});
    if let (Some(line), Value::Object(more)) = (line.as_object_mut(), more) {
        line.extend(more);
    }
    moves.note(line)
}

fn end(moves: &Moves, id: &str, one: &InstanceRecord, result: &str, why: &str, more: Value) {
    let mut line = json!({"result": result, "reason": Some(why).filter(|why| !why.is_empty())});
    if let (Some(line), Value::Object(more)) = (line.as_object_mut(), more) {
        line.extend(more);
    }
    note(moves, id, one, "result", line);
}

fn show(moves: &Moves, id: &str, one: &InstanceRecord, phase: &str, why: &str) {
    moves.set_live(id, &one.project, &one.name, |live| {
        live.phase = phase.into();
        live.left = None;
        live.note = (!why.is_empty()).then(|| why.into());
    });
}

/// The held machines that a choice is for.
fn held<'a>(record: &'a MoveRecord, args: &Value) -> Result<Vec<&'a InstanceRecord>, CallError> {
    let named = |one: &InstanceRecord, list: &[Value]| {
        list.iter()
            .any(|item| item["project"] == *one.project && item["name"] == *one.name)
    };
    let list = args["instances"].as_array();
    let is_held = |one: &InstanceRecord| one.result.as_deref() == Some("held");
    for item in list.into_iter().flatten() {
        if !(record.instances.iter())
            .any(|one| is_held(one) && named(one, std::slice::from_ref(item)))
        {
            return Err(refused(
                "NotHeld",
                format!(
                    "{} is not held in move {}",
                    item["name"].as_str().unwrap_or("?"),
                    record.id
                ),
            ));
        }
    }
    let chosen: Vec<_> = (record.instances.iter())
        .filter(|one| is_held(one) && list.is_none_or(|list| named(one, list)))
        .collect();
    if chosen.is_empty() || record.ended_at.is_none() {
        return Err(refused(
            "NotHeld",
            format!(
                "move {} holds no machine now, so there is nothing to choose",
                record.id
            ),
        ));
    }
    Ok(chosen)
}

/// The move from this node that a machine is in, or that holds its copy here for the owner's choice.
pub(super) fn leaving(records: &BTreeMap<String, MoveRecord>, id: &str) -> Option<String> {
    (records.values())
        .find(|record| {
            let open = |one: &InstanceRecord| {
                record.ended_at.is_none() || one.result.as_deref() == Some("held")
            };
            record.link
                && (record.instances.iter()).any(|one| one.uuid.as_deref() == Some(id) && open(one))
        })
        .map(|record| record.id.clone())
}

/// Note what later moves did with the machines that moved. What came back, or is used by a move that is still open, is
/// not this move's to delete.
pub(crate) fn note_later(
    state: &Path,
    records: &BTreeMap<String, MoveRecord>,
    record: &mut MoveRecord,
) -> Result<(), CallError> {
    if !record.link {
        return Ok(());
    }
    let arrived = target::batches(state)?;
    note_later_with(&arrived, records, record);
    Ok(())
}

pub(crate) fn note_later_with(
    arrived: &[target::Saved],
    records: &BTreeMap<String, MoveRecord>,
    record: &mut MoveRecord,
) {
    if !record.link {
        return;
    }
    let since = record.started_at;
    let moved = |one: &&mut InstanceRecord| one.result.as_deref() == Some("moved");
    for one in record.instances.iter_mut().filter(moved) {
        let id = one.uuid.as_deref().unwrap_or_default();
        one.came_home = target::came(arrived, id, since);
        one.later = leaving(records, id)
            .or_else(|| target::arriving(arrived, id).map(target::Saved::move_id));
    }
}

/// The machines that moved and whose old copy is still here.
fn open_moves(record: &MoveRecord) -> impl Iterator<Item = &InstanceRecord> {
    let done = |one: &InstanceRecord| {
        let label = format!("{}/{}", one.project, one.name);
        let line = record.finished.as_ref();
        line.and_then(|line| line["deleted"].as_array())
            .is_some_and(|list| list.iter().any(|deleted| *deleted == *label))
    };
    (record.instances.iter())
        .filter(move |one| one.result.as_deref() == Some("moved") && !one.came_home && !done(one))
}

/// Whether nothing of a finished move waits for the owner any more.
pub(crate) fn is_over(record: &MoveRecord) -> bool {
    open_moves(record).next().is_none()
        && !(record.instances.iter()).any(|one| one.result.as_deref() == Some("held"))
}

fn waiting(waits: &[&InstanceRecord]) -> String {
    let one = |one: &&InstanceRecord| {
        let later = one.later.as_deref().unwrap_or_default();
        format!("{} is in move {later}, which has not ended", one.name)
    };
    waits.iter().map(one).collect::<Vec<_>>().join("; ")
}

fn old_copy(one: &InstanceRecord) -> String {
    format!(
        "the stopped virtual machine {}/{} on this host, with its disk",
        one.project, one.name
    )
}

pub(crate) fn finish_view(record: &MoveRecord) -> (bool, String, Vec<String>) {
    let (waits, free): (Vec<_>, Vec<_>) = open_moves(record).partition(|one| one.later.is_some());
    let deletes: Vec<String> = free.into_iter().map(old_copy).collect();
    let held: Vec<&str> = (record.instances.iter())
        .filter(|one| one.result.as_deref() == Some("held"))
        .map(|one| one.name.as_str())
        .collect();
    let why = if record.ended_at.is_none() {
        "the move still runs; it is offered only after its checks pass".to_string()
    } else if !held.is_empty() {
        format!(
            "{} waits for your choice: finish the move with keep source or keep target",
            held.join(", ")
        )
    } else if !deletes.is_empty() {
        format!(
            "the moved machines passed their checks: the owner may finish the move with a card; each source is deleted only once its copy is read back on {}",
            record.target
        )
    } else if !waits.is_empty() {
        waiting(&waits)
    } else if record.instances.iter().any(|one| one.came_home) {
        "a machine of it came back in a later move, so nothing of this one is left here to delete"
            .into()
    } else if record.finished.is_some() {
        "the move was finished".into()
    } else {
        "no machine of this move passed its checks, so there is nothing to finish".into()
    };
    if record.ended_at.is_none() {
        return (false, why, Vec::new());
    }
    (!deletes.is_empty(), why, deletes)
}

const LOSES_TARGET: &str = "what the guest wrote on the target after its start there";
const LOSES_SOURCE: &str = "the source's copy as it was at the stop; the target's copy has all of it, and what it wrote since";

/// What the status says of a machine beside the fields of every move.
pub(crate) fn describe(one: &InstanceRecord, row: &mut Value) {
    row["stop"] = json!(one.stop);
    row["oldAddress"] = json!(one.old_address);
    row["newAddress"] = json!(one.new_address);
    row["choices"] = if one.result.as_deref() == Some("held") {
        json!([
            {"keep": "source", "loses": LOSES_TARGET},
            {"keep": "target", "loses": LOSES_SOURCE},
        ])
    } else {
        json!([])
    };
}

fn tenant_words(id: &str, label: Option<&String>) -> String {
    label.map_or_else(|| id.to_string(), |label| format!("{label} ({id})"))
}

/// The rows of the owner's card for a plan.
pub(crate) fn card_rows(plan: &Value) -> Result<Vec<(String, String)>, CallError> {
    use crate::move_preflight::human;
    let vms = machines(plan)?;
    let fit: Fit = serde_json::from_value(plan["fit"].clone())
        .map_err(|_| workspace::refused("the plan's target does not read"))?;
    let target = plan["target"]["name"].as_str().unwrap_or("?");
    let rounds = plan["rounds"].as_u64().unwrap_or_default();
    let mut rows = Vec::new();
    for vm in &vms {
        let new = fit.addresses.get(vm.id()).map_or("?", String::as_str);
        let old = &vm.record.ipv4;
        let address = if new == old {
            format!("it keeps its address {old}")
        } else {
            format!("its address {old} becomes {new}")
        };
        let how = if vm.running {
            format!(
                "copied while it runs, in {rounds} round(s), then stopped for a last one and started on {target}"
            )
        } else {
            format!("stopped here; copied, started on {target} for the check, and stopped again")
        };
        rows.push((
            format!("Move {}/{}", vm.record.project, vm.record.name),
            format!(
                "{} of its {} disk in use; {how}; {address}",
                human(vm.used_bytes),
                human(disk_bytes(vm))
            ),
        ));
    }
    if vms
        .iter()
        .any(|vm| fit.addresses.get(vm.id()) != Some(&vm.record.ipv4))
    {
        rows.push((
            "New addresses".into(),
            format!("a guest that takes its address from Arca when it starts gets the new one. One that has the old address fixed inside fails the check on {target}. Its kernel starts with the new one and may answer for a moment: then it stays stopped on both nodes until you choose a copy. If it never answered, it runs here again"),
        ));
    }
    for step in &fit.tenants {
        let into: Vec<&Moved> = vms.iter().filter(|vm| vm.goal() == step.id).collect();
        let alone = into.iter().all(|vm| vm.into.is_some());
        let changed = fit::changes(&step.before, &step.caps);
        let mut words = match step.step {
            Step::Create if alone => format!("made on {target} with that node's default limits"),
            Step::Create => format!("made on {target} with its limits here"),
            _ => format!("already on {target}, and this move did not make it"),
        };
        if !changed.is_empty() {
            words += &format!(
                ", changed to what the moved machines need: {}",
                changed.join(", ")
            );
        }
        if step.step != Step::Create {
            words += &if step.there.is_empty() {
                "; it is empty there".to_string()
            } else {
                format!("; it already holds {}", step.there.join(", "))
            };
        }
        rows.push((
            format!("Tenant {}", tenant_words(&step.id, step.label.as_ref())),
            words,
        ));
    }
    for vm in vms.iter().filter(|vm| vm.goal() != vm.tenant.id) {
        let step = fit.tenants.iter().find(|step| step.id == vm.goal());
        let new = tenant_words(vm.goal(), step.and_then(|step| step.label.as_ref()));
        let old = tenant_words(&vm.tenant.id, vm.tenant.label.as_ref());
        let alone = step.is_some_and(|step| step.step == Step::Create && step.there.is_empty())
            && vms.iter().filter(|other| other.goal() == vm.goal()).count() == 1;
        let joins = if alone {
            "becomes the only machine of the new tenant"
        } else {
            "goes into tenant"
        };
        rows.push((
            format!("{} leaves its tenant", vm.record.name),
            format!("it leaves {old} and {joins} {new}. It can no longer reach the other machines of {old} over their private network, nor they it. Access rights are given per tenant: whoever had them only through {old} has none to it now. The rest of {old} stays here as it is"),
        ));
    }
    if vms.iter().any(|vm| vm.running) {
        rows.push((
            "Stop".into(),
            format!(
                "each running guest is asked to shut down; after {} s without an end its power is cut. Then both nodes read its whole disk once more for the last round, so the bigger the disk, the longer it is away",
                arca_microvm::stop::IMPORTED_STOP_SECONDS
            ),
        ));
    }
    rows.push((
        "Check".into(),
        "on the target the machine must stay up for a minute and answer on its new address as it did here, network and SSH, within 3 minutes. Arca does not look inside".into(),
    ));
    rows.push((
        "If the check fails".into(),
        "if the guest never started or never answered there, nobody can have used it, so its copy there is removed and it runs here again. Otherwise it is stopped on both nodes, both disks stay, and you choose one".into(),
    ));
    if vms.len() > 1 {
        rows.push((
            "Order".into(),
            "one machine after the other. If one fails after its stop, the rest are not started and stay as they are here".into(),
        ));
    }
    for (id, names) in plan["twins"].as_object().into_iter().flatten() {
        let name = vms
            .iter()
            .find(|vm| vm.id() == id)
            .map_or("?", |vm| &vm.record.name);
        let names: Vec<&str> = names
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        rows.push((
            format!("{name} is started"),
            format!("it is stopped now, and it came from the same image as {}. If it holds the same keys or jobs, it will do the same work for as long as the check runs", names.join(", ")),
        ));
    }
    rows.push((
        "Source".into(),
        "each moved machine stays here, stopped and fenced, until you finish the move. Going back later is the same move in the other direction".into(),
    ));
    Ok(rows)
}

/// What a proposed move or finish is checked for, and the rows of its card.
pub(crate) fn proposal(
    cfg: &NodeConfig,
    action: ActionKind,
    args: &Value,
    now: u64,
) -> Result<Vec<(String, String)>, CallError> {
    if action == ActionKind::InstanceMove {
        let plans = crate::instance_move::Plans::at(&cfg.state_dir);
        let plan = crate::instance_move::approved_plan(&plans, args, now)?;
        return card_rows(&plan);
    }
    let lines = super::read_journal(&crate::instance_move::Journal::at(&cfg.state_dir))?;
    let id = args["move"].as_str().unwrap_or_default();
    let records = fold(&lines);
    let Some(mut record) = (records.get(id).cloned()).filter(|record| record.link) else {
        return target::proposal(&cfg.state_dir, id, args);
    };
    note_later(&cfg.state_dir, &records, &mut record)?;
    if let Some(keep) = args["keep"].as_str() {
        let target = &record.target;
        let (stays, loses) = if keep == "target" {
            (
                format!("the copy on {target}; it is started there"),
                LOSES_SOURCE,
            )
        } else {
            (
                format!("the copy here; it runs here again and the one on {target} is deleted"),
                LOSES_TARGET,
            )
        };
        let mut rows: Vec<_> = held(&record, args)?
            .into_iter()
            .map(|one| (format!("Keep {}/{}", one.project, one.name), stays.clone()))
            .collect();
        rows.push(("Lost".into(), loses.into()));
        return Ok(rows);
    }
    let (available, why, deletes) = finish_view(&record);
    let waits: Vec<_> = open_moves(&record)
        .filter(|one| one.later.is_some())
        .collect();
    if !available {
        let code = if waits.is_empty() {
            "NotVerified"
        } else {
            "InstanceMoving"
        };
        return Err(refused(
            code,
            format!("move {id} cannot be finished: {why}"),
        ));
    }
    let mut rows: Vec<_> = deletes
        .into_iter()
        .map(|what| ("Delete".to_string(), what))
        .collect();
    if !waits.is_empty() {
        rows.push(("Kept for now".into(), waiting(&waits)));
    }
    rows.push((
        "Moved to".into(),
        format!("{}, where each machine passed its checks. A source is deleted only when its copy is read back there. The image it was imported from stays", record.target),
    ));
    Ok(rows)
}
