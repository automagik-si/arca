//! The node that takes the machines.
//!
//! It keeps each approved batch in a file of its own, and writes there before it acts: that a guest was tried, that it
//! answered, what the owner chose. With the helper's records that is enough to go on after a restart at any point.
use super::fit::{self, Batch, Fit, Moved, Step};
use super::*;
use crate::desired_store::EntryChange;
use arca_mvm_engine::helper::workspace::validate_id;

const BATCHES: &str = "vm-moves";
const MAX_MACHINES: usize = 50;
/// A guest runs once its Firecracker was up this long and it gives every answer that it gave on its source.
const STEADY_MS: u64 = 60_000;
const TRIAL_MS: u64 = 180_000;
const LOOK: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum End {
    Runs,
    /// The guest may have worked here. It is stopped, and both disks stay until the owner chose.
    Held,
    GivenBack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Choice {
    keep: Keep,
    proposal: String,
}

/// One machine of a batch, as this node remembers it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Machine {
    /// What the guest answered on its source just before the stop, and whether it ran there.
    saw: Option<Answers>,
    running: bool,
    /// Its disk may have been booted here.
    tried: bool,
    answered: bool,
    choice: Option<Choice>,
    end: Option<End>,
    reason: Option<String>,
    checks: Value,
    /// The record of a machine that comes home, as it was before this batch.
    replaced: Option<Value>,
    dropped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Saved {
    digest: String,
    /// The Link identity of the source.
    peer: String,
    /// The `created` of the records that this batch made.
    opened_at: u64,
    plan: Value,
    machines: BTreeMap<String, Machine>,
}

impl Saved {
    fn moved(&self) -> Result<Vec<Moved>, CallError> {
        parse(&self.plan["vms"], "the plan's machines do not read")
    }

    fn fit(&self) -> Result<Fit, CallError> {
        parse(&self.plan["fit"], "the plan's target does not read")
    }
}

fn parse<T: serde::de::DeserializeOwned>(value: &Value, why: &str) -> Result<T, CallError> {
    serde_json::from_value(value.clone()).map_err(|_| workspace::refused(why))
}

fn word<'a>(request: &'a Value, key: &str) -> Result<&'a str, CallError> {
    request[key]
        .as_str()
        .ok_or_else(|| workspace::refused(format!("the move request has no {key}")))
}

pub(crate) struct Target {
    cfg: Arc<NodeConfig>,
    kernel: Arc<Mutex<Kernel>>,
    host: Arc<dyn Host>,
    /// Held while a batch file is read, changed and written.
    files: Mutex<()>,
    trials: Mutex<BTreeSet<String>>,
}

/// Ends the entry of a trial when its thread ends, however it does.
struct Running(Arc<Target>, String);

impl Drop for Running {
    fn drop(&mut self) {
        let mut trials = self.0.trials.lock().unwrap_or_else(PoisonError::into_inner);
        trials.remove(&self.1);
    }
}

impl Target {
    pub(crate) fn new(
        cfg: Arc<NodeConfig>,
        kernel: Arc<Mutex<Kernel>>,
        host: Arc<dyn Host>,
    ) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            kernel,
            host,
            files: Mutex::default(),
            trials: Mutex::default(),
        })
    }

    /// Answer the node with this Link identity.
    pub(crate) fn answer(
        self: &Arc<Self>,
        peer: &str,
        request: &Value,
    ) -> Result<Value, CallError> {
        match request["op"].as_str() {
            Some("fit") => {
                let batch = Batch {
                    machines: parse(&request["vms"], "the machines do not read")?,
                    lower_limits: request["lower"] == true,
                };
                let accepted: BTreeSet<String> =
                    parse(&request["passkeys"], "the passkeys do not read")?;
                let mut fit = self.fit(&batch, None)?;
                let known = lock(&self.kernel)?.owner_passkey_lines();
                if !known.iter().any(|key| accepted.contains(&key.fingerprint)) {
                    fit.refusals.entry(String::new()).or_default().push(
                        "the two nodes have no owner passkey in common, so the target could not check your approval; add the same passkey on both".into(),
                    );
                }
                Ok(json!(fit))
            }
            Some("open") => self.open(peer, request),
            Some("stopping") => {
                let (digest, id) = self.named(peer, request)?;
                let saw = parse(&request["answers"], "the guest's answers do not read")?;
                self.change(&digest, &id, |machine| {
                    machine.saw = Some(saw);
                    machine.running = request["running"] == true;
                })?;
                Ok(json!({}))
            }
            Some("trial") => {
                let (digest, id) = self.named(peer, request)?;
                self.trial(&digest, &id)
            }
            Some("keep") => self.keep(peer, request),
            Some("drop") => self.discard(peer, request),
            _ => Err(workspace::refused(
                "this node does not know the move request",
            )),
        }
    }

    /// Go on with every trial that a restart cut. The source may ask about them too.
    pub(crate) fn resume(self: &Arc<Self>) {
        for saved in self.batches() {
            for (id, machine) in &saved.machines {
                if machine.end.is_none()
                    && !machine.dropped
                    && let Err(error) = self.trial(&saved.digest, id)
                {
                    eprintln!(
                        "arca: the trial of {id} waits for its source: {}",
                        said(error)
                    );
                }
            }
        }
    }

    fn path(&self, digest: &str) -> PathBuf {
        let name = format!("{digest}.json");
        self.cfg.state_dir.join(BATCHES).join(name)
    }

    fn batches(&self) -> Vec<Saved> {
        let files = std::fs::read_dir(self.cfg.state_dir.join(BATCHES));
        files
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|file| {
                let name = file.file_name().into_string().ok()?;
                self.load(name.strip_suffix(".json")?).ok()
            })
            .collect()
    }

    fn load(&self, digest: &str) -> Result<Saved, CallError> {
        let unknown = || workspace::refused("this node knows no such move");
        if !crate::instance_move::digest_ok(digest) {
            return Err(unknown());
        }
        let bytes = std::fs::read(self.path(digest)).map_err(|_| unknown())?;
        serde_json::from_slice(&bytes)
            .map_err(|_| workspace::refused("this node's record of the move does not read"))
    }

    fn save(&self, saved: &Saved) -> Result<(), CallError> {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let path = self.path(&saved.digest);
        let staging = path.with_extension("tmp");
        let dir = path.parent().expect("the batch folder");
        let write = || -> io::Result<()> {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            let _ = std::fs::remove_file(&staging);
            let file = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&staging)?;
            serde_json::to_writer(&file, saved)?;
            file.sync_all()?;
            std::fs::rename(&staging, &path)?;
            File::open(dir)?.sync_all()?;
            File::open(&self.cfg.state_dir)?.sync_all()
        };
        write().map_err(|error| workspace::refused(format!("the move could not be saved: {error}")))
    }

    /// Change what is known of one machine. It is on the disk when this returns.
    fn change(
        &self,
        digest: &str,
        id: &str,
        change: impl FnOnce(&mut Machine),
    ) -> Result<(), CallError> {
        let _files = self.files.lock().map_err(|_| internal())?;
        let mut saved = self.load(digest)?;
        change(saved.machines.get_mut(id).ok_or_else(internal)?);
        self.save(&saved)
    }

    /// The batch and machine of a request, if they belong to this peer.
    fn named(&self, peer: &str, request: &Value) -> Result<(String, String), CallError> {
        let (digest, id) = (word(request, "digest")?, word(request, "id")?);
        let saved = self.load(digest)?;
        if saved.peer != peer || !saved.machines.contains_key(id) {
            return Err(workspace::refused("this node knows no such move"));
        }
        Ok((digest.into(), id.into()))
    }

    fn fit(&self, batch: &Batch, own: Option<&str>) -> Result<Fit, CallError> {
        let mut ids = BTreeSet::new();
        for one in &batch.machines {
            let id = one.record.id.as_deref().unwrap_or_default();
            validate_id(id).map_err(workspace::refused)?;
            if !ids.insert(id) {
                return Err(workspace::refused("a machine is named twice"));
            }
        }
        if ids.is_empty() || ids.len() > MAX_MACHINES {
            return Err(workspace::refused("a move takes 1 to 50 machines"));
        }
        let (mut gone, mut busy) = (BTreeSet::new(), Vec::new());
        let mut free_disk = u64::MAX;
        for id in ids {
            let disk = self.host.disk(id).map_err(workspace::refused)?;
            free_disk = free_disk.min(disk.free_bytes);
            match (disk.arrival, disk.mark.as_deref(), disk.bytes) {
                (Some(_), ..) => busy.push((id, "an earlier move of it to the target is not over")),
                (None, Some("Retired"), _) => {
                    gone.insert(id.to_string());
                }
                (None, None, None) => {}
                _ => busy.push((id, "the target already has a disk of this machine")),
            }
        }
        // What other batches may still take.
        let mut free_memory = self.host.free_memory().map_err(workspace::refused)?;
        for other in self
            .batches()
            .iter()
            .filter(|other| Some(&*other.digest) != own)
        {
            for one in other.moved()? {
                let id = one.record.id.as_deref().unwrap_or_default();
                let open = other.machines.get(id);
                if open.is_some_and(|machine| machine.end.is_none() && !machine.dropped) {
                    let (disk, memory) = fit::room(&one);
                    free_disk = free_disk.saturating_sub(disk);
                    free_memory = free_memory.saturating_sub(memory);
                }
            }
        }
        let entries = lock(&self.kernel)?.entries().to_vec();
        let host = fit::Host {
            cfg: &self.cfg,
            entries: &entries,
            free_disk,
            free_memory,
            gone: &gone,
        };
        let mut fit = fit::fit(&host, batch);
        for (id, why) in busy {
            let whys = fit.refusals.entry(id.to_string()).or_default();
            whys.push(why.into());
        }
        Ok(fit)
    }

    /// Take a batch that the owner approved on the source, or finish what an earlier call began.
    fn open(&self, peer: &str, request: &Value) -> Result<Value, CallError> {
        let plan = &request["plan"];
        let digest = word(plan, "digest")?;
        let changed = || workspace::refused("the plan is not the one that was approved");
        if !is_ours(plan) || crate::instance_move::plan_digest(plan) != digest {
            return Err(changed());
        }
        let own = arca_link::State::open(&self.cfg.state_dir)
            .and_then(|state| state.existing_id())
            .ok()
            .flatten()
            .map(|id| id.to_string());
        if plan["source"]["linkKey"] != peer || plan["target"]["linkKey"] != json!(own) {
            return Err(workspace::refused("the plan is for two other nodes"));
        }
        let writes = lock(&self.kernel)?.write_gate();
        let _write = writes.lock().map_err(|_| internal())?;
        let saved = match self.load(digest) {
            Ok(saved) if saved.peer == peer => saved,
            Ok(_) => return Err(changed()),
            Err(_) => self.admit(peer, digest, request)?,
        };
        self.make(&saved)?;
        Ok(json!({}))
    }

    fn admit(&self, peer: &str, digest: &str, request: &Value) -> Result<Saved, CallError> {
        let (plan, args) = (&request["plan"], &request["args"]);
        if args["plan"] != digest || args["target"] != plan["target"]["name"] {
            return Err(workspace::refused("the approval is for another plan"));
        }
        let mut saved = Saved {
            digest: digest.into(),
            peer: peer.into(),
            opened_at: self.host.now(),
            plan: plan.clone(),
            machines: BTreeMap::new(),
        };
        let batch = Batch {
            machines: saved.moved()?,
            lower_limits: plan["lowerLimits"] == true,
        };
        let fit = self.fit(&batch, Some(digest))?;
        if !fit.refusals.is_empty() || fit != saved.fit()? {
            let why: Vec<String> = fit.refusals.into_values().flatten().collect();
            return Err(workspace::refused(format!(
                "the target changed since the plan was made; plan the move again. {}",
                why.join("; ")
            )));
        }
        let mut kernel = lock(&self.kernel)?;
        for one in &batch.machines {
            let entry = one.record.entry_id();
            let here = kernel.entries().iter().find(|held| held.id.0 == entry);
            let machine = Machine {
                running: one.running,
                replaced: here.map(|held| held.config.clone()),
                ..Machine::default()
            };
            let id = one.record.id.clone().unwrap_or_default();
            saved.machines.insert(id, machine);
        }
        kernel
            .check_approval_of(
                word(&plan["source"], "node")?,
                ActionKind::InstanceMove,
                word(request, "proposal")?,
                args,
                word(request, "approval")?,
                self.host.now(),
            )
            .map_err(|why| {
                workspace::refused(format!("the target did not take the approval: {why}"))
            })?;
        drop(kernel);
        let _files = self.files.lock().map_err(|_| internal())?;
        self.save(&saved)?;
        Ok(saved)
    }

    /// Make the tenants and the stopped records in one step, then let the helper take each disk.
    fn make(&self, saved: &Saved) -> Result<(), CallError> {
        let fit = saved.fit()?;
        let entries = lock(&self.kernel)?.entries().to_vec();
        let (cidr, gateway) = tenants::network(&self.cfg)?;
        let mut changes = Vec::new();
        for step in &fit.tenants {
            let id = arca_kernel::ownership::tenant_entry(&step.id);
            let here = entries.iter().find(|entry| entry.id.0 == id);
            let config = match (here, step.step) {
                (Some(_), Step::Keep | Step::Create) => continue,
                (Some(entry), Step::Raise) => {
                    let mut config = entry.config.clone();
                    if config["caps"] == json!(step.caps) {
                        continue;
                    }
                    if config["caps"] != json!(step.before) {
                        return Err(workspace::refused(format!(
                            "the limits of tenant {} changed on the target since the plan was made",
                            step.id
                        )));
                    }
                    config["caps"] = json!(step.caps);
                    config
                }
                (None, Step::Create) => json!(arca_netproject::tenant::TenantConfig {
                    id: step.id.clone(),
                    label: step.label.clone(),
                    project: arca_kernel::ownership::tenant_project(&step.id, false),
                    bridge: String::new(),
                    cidr: cidr.clone(),
                    block: step.block.clone(),
                    pool: String::new(),
                    caps: step.caps.clone(),
                    created: saved.opened_at,
                    snapshots: false,
                }),
                (None, _) => {
                    return Err(workspace::refused(format!(
                        "tenant {} is gone from the target",
                        step.id
                    )));
                }
            };
            changes.push(EntryChange::Put(service_entry(&id, "arca.tenant", config)));
        }
        let blocks: BTreeMap<&str, &str> = (fit.tenants.iter())
            .map(|step| (step.id.as_str(), step.block.as_str()))
            .collect();
        let mut arriving = Vec::new();
        for one in saved.moved()? {
            let mut record = one.record.clone();
            let id = record.id.clone().unwrap_or_default();
            if saved
                .machines
                .get(&id)
                .is_none_or(|m| m.dropped || m.tried || m.end.is_some())
            {
                continue;
            }
            record.ipv4 = fit.addresses.get(&id).cloned().ok_or_else(internal)?;
            record.gateway = gateway.clone();
            record.project = arca_kernel::ownership::tenant_project(&one.tenant.id, false);
            // The rows of an earlier life of this machine here are older, so they do not start it.
            record.created = saved.opened_at;
            record.tenant = Some(crate::service::TenantRef {
                id: one.tenant.id.clone(),
                block: (*blocks.get(&*one.tenant.id).ok_or_else(internal)?).into(),
                front: None,
                deploy: None,
            });
            if !entries
                .iter()
                .any(|held| ours(held, &record.entry_id(), saved))
            {
                changes.push(service_wiring::change(&record)?);
            }
            arriving.push((one, record));
        }
        self.propose(changes)?;
        for (one, record) in arriving {
            let id = record.id.clone().unwrap_or_default();
            let lock = lock_patiently(&*self.host, &record).map_err(workspace::refused)?;
            if self
                .host
                .disk(&id)
                .map_err(workspace::refused)?
                .arrival
                .is_some()
            {
                continue;
            }
            // Only a trial starts it, also after a restart of this node.
            self.host
                .intend(&record, &lock, false)
                .map_err(workspace::refused)?;
            let command = self.prepare(saved, &one)?;
            self.host.run(command).map_err(workspace::refused)?;
        }
        Ok(())
    }

    fn prepare(&self, saved: &Saved, one: &Moved) -> Result<WorkspaceCommand, CallError> {
        let Some(crate::service::ServiceBackend::Imported { bytes, .. }) = one.record.backend
        else {
            return Err(internal());
        };
        Ok(WorkspaceCommand::ColdPrepare {
            id: one.record.id.clone().unwrap_or_default(),
            peer: saved.peer.clone(),
            plan: saved.digest.clone(),
            bytes,
        })
    }

    fn propose(&self, changes: Vec<EntryChange>) -> Result<(), CallError> {
        if changes.is_empty() {
            return Ok(());
        }
        let ids: Vec<String> = changes
            .iter()
            .map(|change| match change {
                EntryChange::Put(entry) => entry.id.0.clone(),
                EntryChange::Remove(id) => id.0.clone(),
            })
            .collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let outcomes = lock(&self.kernel)?
            .propose(changes, self.host.now())
            .map_err(|_| workspace::refused("the target could not save its records"))?;
        match service_wiring::failure_reason(&outcomes, &ids) {
            Some(why) => Err(workspace::refused(why)),
            None if service_wiring::failed_for(&outcomes, &ids) => {
                Err(workspace::refused("the target could not make its records"))
            }
            None => Ok(()),
        }
    }

    fn record(&self, id: &str) -> Result<ServiceConfig, String> {
        let kernel = lock(&self.kernel).map_err(said)?;
        service_entries(kernel.entries())
            .into_iter()
            .map(|(_, record)| record)
            .find(|record| record.id.as_deref() == Some(id))
            .ok_or_else(|| "the target has no record of this machine".into())
    }

    /// How the machine stands, and go on with its trial if nothing does.
    fn trial(self: &Arc<Self>, digest: &str, id: &str) -> Result<Value, CallError> {
        let machine = self
            .load(digest)?
            .machines
            .remove(id)
            .ok_or_else(internal)?;
        let state = if let Some(end) = machine.end {
            json!(end)
        } else {
            let disk = self.host.disk(id).map_err(workspace::refused)?;
            if disk
                .arrival
                .is_some_and(|word| word != "Admitted" && word != "admitted")
                || machine.tried
            {
                self.spawn(digest, id);
                json!("trying")
            } else {
                json!("waiting")
            }
        };
        Ok(json!({"state": state, "checks": machine.checks, "reason": machine.reason}))
    }

    fn spawn(self: &Arc<Self>, digest: &str, id: &str) {
        let mut trials = self.trials.lock().unwrap_or_else(PoisonError::into_inner);
        if !trials.insert(id.into()) {
            return;
        }
        drop(trials);
        let running = Running(self.clone(), id.into());
        let (digest, id) = (digest.to_string(), id.to_string());
        let spawned = thread::Builder::new()
            .name("arca-vm-trial".into())
            .spawn(move || {
                let target = running.0.clone();
                if let Err(why) = target.try_guest(&digest, &id) {
                    // The next question of the source starts it again.
                    let _ = target.change(&digest, &id, |machine| machine.reason = Some(why));
                }
                drop(running);
            });
        if let Err(error) = spawned {
            eprintln!("arca: the trial of a moved machine could not start: {error}");
        }
    }

    fn try_guest(&self, digest: &str, id: &str) -> Result<(), String> {
        let host = &*self.host;
        let saved = self.load(digest).map_err(said)?;
        let machine = saved.machines.get(id).ok_or("no such machine")?;
        let change = |change: &dyn Fn(&mut Machine)| self.change(digest, id, change).map_err(said);
        let end = |end: End, reason: &str| {
            change(&|machine| {
                machine.end = Some(end);
                machine.reason = Some(reason.into());
            })
        };
        let decide = |word: &str| {
            host.run(WorkspaceCommand::ColdDecide {
                id: id.into(),
                peer: saved.peer.clone(),
                word: word.into(),
            })
        };
        let kept = machine.choice.as_ref().map(|choice| choice.keep);
        let disk = host.disk(id)?;
        match (disk.arrival.as_deref(), kept) {
            (Some("Trying"), _) => {}
            (Some("Held"), None) => return end(End::Held, HELD),
            (Some("Held"), Some(Keep::Target)) => decide("keep-target")?,
            (Some("Held"), Some(Keep::Source)) => {
                decide("keep-source")?;
                return end(End::GivenBack, "you chose the copy on the source");
            }
            (Some("Resumed"), _) => return self.settled(digest, id, machine),
            (None, _) if machine.tried && disk.bytes.is_some() => {
                return self.settled(digest, id, machine);
            }
            (Some("Aborted" | "RollbackAcknowledged") | None, _) => {
                return end(End::GivenBack, "the machine was given back to the source");
            }
            (Some(other), _) => return Err(format!("the target's record says {other}")),
        }

        let record = self.record(id)?;
        let lock = lock_patiently(host, &record)?;
        let first = !machine.tried;
        change(&|machine| machine.tried = true)?;
        host.run(WorkspaceCommand::ColdBegin(id.into()))?;
        let started = if host.disk(id)?.guest == "running" {
            drop(lock);
            Ok(())
        } else {
            host.start(&record, lock)
        };
        // After the owner chose this copy, the guest only has to stay up.
        let saw = match kept {
            Some(Keep::Target) => Answers::default(),
            _ => machine.saw.unwrap_or(Answers {
                arp: true,
                ssh: false,
            }),
        };
        let began = host.now();
        let (mut up, mut answered, mut now) = (None, machine.answered, Answers::default());
        // A question that failed is not a silent guest.
        let mut unsure = false;
        let (runs, gone) = loop {
            let guest = host.disk(id).map(|disk| disk.guest).unwrap_or_default();
            if guest == "running" {
                let since = *up.get_or_insert(host.now());
                now = host.answers(id, &record.ipv4).unwrap_or_else(|_| {
                    unsure = true;
                    Answers::default()
                });
                if (now.arp || now.ssh) && !answered {
                    change(&|machine| machine.answered = true)?;
                    answered = true;
                }
                let good = now.arp >= saw.arp && now.ssh >= saw.ssh;
                if good && host.now() - since >= STEADY_MS {
                    break (true, false);
                }
            } else if guest == "stopped" {
                break (false, true);
            }
            if host.now() - began >= TRIAL_MS {
                break (false, false);
            }
            host.sleep(LOOK);
        };
        let checks = json!([
            {"check": "machineRuns", "ok": runs || !gone},
            {"check": "answersOnItsAddress", "ok": now.arp, "needed": saw.arp},
            {"check": "sshAnswers", "ok": now.ssh, "needed": saw.ssh},
        ]);
        change(&|machine| machine.checks = checks.clone())?;
        if runs {
            decide("runs")?;
            return self.settled(digest, id, machine);
        }
        let lock = lock_patiently(host, &record)?;
        host.stop(&record, &lock)?;
        host.intend(&record, &lock, false)?;
        // Only a guest that nobody can have reached goes back without the owner.
        if first && gone && !answered && !unsure {
            decide("never-served")?;
            let why = started
                .err()
                .unwrap_or_else(|| "it stopped by itself".into());
            let why = format!("the machine did not come up on the target: {why}");
            return end(End::GivenBack, &why);
        }
        decide("undecided")?;
        end(End::Held, HELD)
    }

    /// The machine is this node's own. One that was stopped on its source is stopped again.
    fn settled(&self, digest: &str, id: &str, machine: &Machine) -> Result<(), String> {
        if !machine.running {
            let record = self.record(id)?;
            let lock = lock_patiently(&*self.host, &record)?;
            self.host.stop(&record, &lock)?;
            self.host.intend(&record, &lock, false)?;
        }
        self.change(digest, id, |machine| {
            machine.end = Some(End::Runs);
            let silent = machine.saw.is_none_or(|saw| !saw.arp && !saw.ssh);
            machine.reason = match (&machine.choice, silent) {
                (Some(_), _) => Some("it runs, as you chose; not verified inside".into()),
                (None, true) => Some(
                    "it runs, not verified inside: it did not answer on the source either".into(),
                ),
                (None, false) => None,
            };
        })
        .map_err(said)
    }

    /// Take the owner's choice for held machines, checked here as well.
    fn keep(self: &Arc<Self>, peer: &str, request: &Value) -> Result<Value, CallError> {
        let args = &request["args"];
        let choice = Choice {
            keep: parse(&args["keep"], "the choice does not read")?,
            proposal: word(request, "proposal")?.into(),
        };
        let digest = word(request, "digest")?;
        let mut saved = self.load(digest)?;
        if saved.peer != peer || args["move"] != crate::instance_move::Moves::move_id(digest) {
            return Err(workspace::refused("this node knows no such move"));
        }
        let mut chosen = Vec::new();
        for one in saved.moved()? {
            let id = one.record.id.unwrap_or_default();
            let named = args["instances"].as_array().map(|list| {
                list.iter().any(|named| {
                    named["project"] == one.record.project && named["name"] == one.record.name
                })
            });
            let Some(machine) = saved.machines.get(&id) else {
                continue;
            };
            let (held, done) = (
                machine.end == Some(End::Held),
                machine.choice.as_ref() == Some(&choice),
            );
            match named {
                _ if done => {}
                Some(true) if !held => {
                    return Err(workspace::refused(format!(
                        "{} is not held",
                        one.record.name
                    )));
                }
                Some(true) => chosen.push(id),
                None if held => chosen.push(id),
                _ => {}
            }
        }
        if !chosen.is_empty() {
            lock(&self.kernel)?
                .check_approval_of(
                    word(&saved.plan["source"], "node")?,
                    ActionKind::InstanceMoveFinish,
                    &choice.proposal,
                    args,
                    word(request, "approval")?,
                    self.host.now(),
                )
                .map_err(|why| {
                    workspace::refused(format!("the target did not take the approval: {why}"))
                })?;
            let _files = self.files.lock().map_err(|_| internal())?;
            saved = self.load(digest)?;
            for id in &chosen {
                let machine = saved.machines.get_mut(id).ok_or_else(internal)?;
                machine.choice = Some(choice.clone());
                machine.end = None;
            }
            self.save(&saved)?;
        }
        for id in &chosen {
            self.spawn(digest, id);
        }
        Ok(json!({}))
    }

    /// Forget a machine that never came here, or that was given back.
    fn discard(&self, peer: &str, request: &Value) -> Result<Value, CallError> {
        let (digest, id) = match self.load(word(request, "digest")?) {
            // An `open` that never arrived left nothing.
            Err(_) => return Ok(json!({})),
            Ok(_) => self.named(peer, request)?,
        };
        let writes = lock(&self.kernel)?.write_gate();
        let _write = writes.lock().map_err(|_| internal())?;
        let saved = self.load(&digest)?;
        let machine = saved.machines.get(&id).ok_or_else(internal)?;
        if machine.dropped {
            return Ok(json!({}));
        }
        let moved = saved.moved()?;
        let one = moved
            .iter()
            .find(|one| one.record.id.as_ref() == Some(&id))
            .ok_or_else(internal)?;
        let mut arrival = self.host.disk(&id).map_err(workspace::refused)?.arrival;
        if arrival
            .as_deref()
            .is_some_and(|word| word.eq_ignore_ascii_case("admitted"))
        {
            // A last round that was cut before the source gave the machine away. Preparing again clears it.
            let _ = self.host.run(self.prepare(&saved, one)?);
            arrival = self.host.disk(&id).map_err(workspace::refused)?.arrival;
        }
        let back = machine.end == Some(End::GivenBack);
        let fenced = arrival.is_some();
        if !back && (fenced || machine.tried || machine.end.is_some()) {
            return Err(workspace::refused(
                "the machine was already handed over to the target, so its copy there stays",
            ));
        }
        if !fenced {
            let command = WorkspaceCommand::ColdDiscard(id.clone());
            self.host.run(command).map_err(workspace::refused)?;
        }
        let entries = lock(&self.kernel)?.entries().to_vec();
        let entry = one.record.entry_id();
        let mut changes = Vec::new();
        if entries.iter().any(|held| ours(held, &entry, &saved)) {
            changes.push(match &machine.replaced {
                Some(old) => EntryChange::Put(service_entry(&entry, "arca.service", old.clone())),
                None => EntryChange::Remove(EntryId(entry.clone())),
            });
        }
        let tenant = arca_kernel::ownership::tenant_entry(&one.tenant.id);
        let made = saved.fit()?.tenants.iter().any(|step| {
            step.id == one.tenant.id && step.step == Step::Create && machine.replaced.is_none()
        });
        let empty = !entries.iter().any(|held| {
            held.id.0 != entry
                && held.id.0 != tenant
                && held.config["project"] == one.record.project
        });
        if made && empty && entries.iter().any(|held| held.id.0 == tenant) {
            changes.push(EntryChange::Remove(EntryId(tenant)));
        }
        self.propose(changes)?;
        self.change(&digest, &id, |machine| machine.dropped = true)?;
        Ok(json!({}))
    }
}

const HELD: &str = "the machine did not pass its check on the target, where it may already have done work. It is stopped on both nodes and both disks are kept until you choose one";

/// Whether this batch made the record.
fn ours(held: &Entry, id: &str, saved: &Saved) -> bool {
    held.id.0 == id && held.config["created"] == saved.opened_at
}
