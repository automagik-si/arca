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
/// In less than this a guest cannot boot, answer and go down again. After a longer gap nobody can say what it did.
const UNSEEN_MS: u64 = 5_000;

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
pub(super) struct Saved {
    digest: String,
    /// The Link identity of the source.
    peer: String,
    /// The `created` of the records that this batch made.
    opened_at: u64,
    plan: Value,
    /// Its tenants and records were made. From then on they are the owner's to change.
    made: bool,
    machines: BTreeMap<String, Machine>,
}

impl Saved {
    pub(super) fn move_id(&self) -> String {
        crate::instance_move::Moves::move_id(&self.digest)
    }

    /// The node that sends the machines, by its own name.
    fn source(&self) -> &str {
        self.plan["source"]["node"].as_str().unwrap_or("its source")
    }

    /// How the move of this machine ends for this node.
    pub(super) fn way(&self, id: &str) -> String {
        let from = self.source();
        if self.awaits(id) {
            format!(
                "it was to come from {from}, whose instance_move_status shows the move. When the move ends without the machine, {from} clears what is here as soon as the two nodes reach each other. If {from} is gone for good, end the move here: propose instance_move_finish with this move and keep source"
            )
        } else {
            format!("see instance_move_status on {from}, which sent it")
        }
    }

    fn moved(&self) -> Result<Vec<Moved>, CallError> {
        parse(&self.plan["vms"], "the plan's machines do not read")
    }

    fn fit(&self) -> Result<Fit, CallError> {
        parse(&self.plan["fit"], "the plan's target does not read")
    }

    /// Whether this machine may still come here and nothing was tried yet.
    fn awaits(&self, id: &str) -> bool {
        (self.machines.get(id)).is_some_and(|one| !one.dropped && !one.tried && one.end.is_none())
    }

    /// Whether the move of this machine is open on this side.
    fn waits_for(&self, id: &str) -> bool {
        (self.machines.get(id))
            .is_some_and(|one| !one.dropped && matches!(one.end, None | Some(End::Held)))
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

fn path(state: &Path, digest: &str) -> PathBuf {
    state.join(BATCHES).join(format!("{digest}.json"))
}

fn unread_dir(dir: &Path, why: &io::Error) -> CallError {
    eprintln!(
        "arca: cold-move: cannot read move folder {}: {why}",
        dir.display()
    );
    workspace::refused(
        "the move folder of this node does not read here, so what open moves still need is not known",
    )
}

fn read(state: &Path) -> Result<Vec<Result<Saved, CallError>>, CallError> {
    let dir = state.join(BATCHES);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(unread_dir(&dir, &error)),
    };
    let mut out = Vec::new();
    for entry in entries {
        let file = entry.map_err(|error| unread_dir(&dir, &error))?;
        let Ok(name) = file.file_name().into_string() else {
            continue;
        };
        let Some(digest) = name.strip_suffix(".json") else {
            continue;
        };
        if let Some(saved) = find(state, digest).transpose() {
            out.push(saved);
        }
    }
    Ok(out)
}

/// Every batch that this node took. One that does not read, as after a step back from a later release, may hold any
/// machine, so without it nothing is known of any.
pub(super) fn batches(state: &Path) -> Result<Vec<Saved>, CallError> {
    read(state)?.into_iter().collect()
}

fn find(state: &Path, digest: &str) -> Result<Option<Saved>, CallError> {
    if !crate::instance_move::digest_ok(digest) {
        return Ok(None);
    }
    let path = path(state, digest);
    let unread = |why: String| {
        eprintln!(
            "arca: cold-move: cannot read move batch {}: {why}",
            path.display()
        );
        workspace::refused(
            "a move to this node does not read here, so what it still needs is not known. If a later release of Arca wrote it, update this node again",
        )
    };
    match std::fs::read(&path) {
        Ok(bytes) => {
            (serde_json::from_slice(&bytes).map(Some)).map_err(|why| unread(why.to_string()))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(unread(error.to_string())),
    }
}

fn unknown() -> CallError {
    workspace::refused("this node knows no such move")
}

fn load(state: &Path, digest: &str) -> Result<Saved, CallError> {
    find(state, digest)?.ok_or_else(unknown)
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
                let saved = self.load(&digest)?;
                // The source stops the guest on this answer, so all that the machine needs here must still be here.
                if saved.awaits(&id)
                    && (self.made_record(&saved, &id)?.is_none()
                        || !(disk_patiently(&*self.host, &id).map_err(workspace::refused)?)
                            .admitted)
                {
                    return Err(workspace::refused(LOST));
                }
                let mut late = false;
                self.change(&digest, &id, |machine| {
                    late = machine.tried || machine.dropped || machine.end.is_some();
                    if !late {
                        machine.saw = Some(saw);
                        machine.running = request["running"] == true;
                    }
                })?;
                if late {
                    return Err(workspace::refused("the machine is past its stop already"));
                }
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
        let batches = match read(&self.cfg.state_dir) {
            Ok(batches) => batches,
            Err(error) => {
                eprintln!("arca: could not read incoming moves: {}", said(error));
                return;
            }
        };
        for batch in batches {
            let saved = match batch {
                Ok(saved) => saved,
                Err(error) => {
                    eprintln!("arca: could not read an incoming move: {}", said(error));
                    continue;
                }
            };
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

    fn load(&self, digest: &str) -> Result<Saved, CallError> {
        load(&self.cfg.state_dir, digest)
    }

    fn save(&self, saved: &Saved) -> Result<(), CallError> {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let path = path(&self.cfg.state_dir, &saved.digest);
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
            return Err(unknown());
        }
        Ok((digest.into(), id.into()))
    }

    fn fit(&self, batch: &Batch, own: Option<&str>) -> Result<Fit, CallError> {
        let mut ids = BTreeSet::new();
        for one in &batch.machines {
            let id = one.id();
            validate_id(id).map_err(workspace::refused)?;
            let label = one.into.as_ref().and_then(|into| into.label.as_deref());
            if !arca_kernel::ownership::tenant_id_ok(one.goal())
                || label.is_some_and(|label| !arca_api::limits::tenant_label_ok(label))
            {
                return Err(workspace::refused("a machine's tenant does not read"));
            }
            if !ids.insert(id) {
                return Err(workspace::refused("a machine is named twice"));
            }
        }
        if ids.is_empty() || ids.len() > MAX_MACHINES {
            return Err(workspace::refused("a move takes 1 to 50 machines"));
        }
        let others: Vec<Saved> = batches(&self.cfg.state_dir)?
            .into_iter()
            .filter(|other| Some(&*other.digest) != own)
            .collect();
        let (mut gone, mut busy) = (BTreeSet::new(), Vec::new());
        let mut free_disk = u64::MAX;
        for id in ids {
            let disk = self.host.disk(id).map_err(workspace::refused)?;
            free_disk = free_disk.min(disk.free_bytes);
            let open = arriving(&others, id)
                .map(|other| format!(" ({}, from {})", other.move_id(), other.source()));
            match (disk.mark, disk.bytes) {
                _ if open.is_some() || disk.arrival.is_some() => busy.push((
                    id,
                    format!(
                        "an earlier move of it to the target is not over{}",
                        open.unwrap_or_default()
                    ),
                )),
                // It moved away. Its old disk may be gone, when a finish or a way home ended early.
                (Some(Mark::Retired), _) | (None, None) => {
                    gone.insert(id.to_string());
                }
                _ => busy.push((id, "the target already has a disk of this machine".into())),
            }
        }
        // What other batches may still take.
        let mut free_memory = self.host.free_memory().map_err(workspace::refused)?;
        for other in &others {
            for one in other.moved()? {
                let open = other.machines.get(one.id());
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
            whys.push(why);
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
        let saved = match find(&self.cfg.state_dir, digest)? {
            Some(saved) if saved.peer == peer => saved,
            Some(_) => return Err(changed()),
            None => self.admit(peer, digest, request)?,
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
            made: false,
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
            // A machine that comes home may have been in another tenant here.
            let here = service_entries(kernel.entries())
                .into_iter()
                .find(|(_, record)| record.id == one.record.id)
                .map(|(entry, _)| entry.config);
            let machine = Machine {
                running: one.running,
                replaced: here,
                ..Machine::default()
            };
            saved.machines.insert(one.id().into(), machine);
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
        if !saved.made {
            self.propose(self.wanted(saved)?)?;
            let _files = self.files.lock().map_err(|_| internal())?;
            let mut saved = self.load(&saved.digest)?;
            saved.made = true;
            self.save(&saved)?;
        }
        for one in saved.moved()? {
            let id = one.id();
            // One whose record is gone since then does not come. The source hears it before it stops the guest.
            let Some(record) = self.made_record(saved, id)?.filter(|_| saved.awaits(id)) else {
                continue;
            };
            let lock = lock_patiently(&*self.host, &record).map_err(workspace::refused)?;
            let disk = self.host.disk(id).map_err(workspace::refused)?;
            if disk.arrival.is_some() {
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

    /// The tenants and records that the batch needs and that are not here yet.
    fn wanted(&self, saved: &Saved) -> Result<Vec<EntryChange>, CallError> {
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
        for one in saved.moved()? {
            let mut record = one.record.clone();
            let id = record.id.clone().unwrap_or_default();
            if !saved.awaits(&id) {
                continue;
            }
            record.ipv4 = fit.addresses.get(&id).cloned().ok_or_else(internal)?;
            record.gateway = gateway.clone();
            record.project = arca_kernel::ownership::tenant_project(one.goal(), false);
            record.instance = crate::service::instance_name(Some(one.goal()), &record.name);
            // The rows of an earlier life of this machine here are older, so they do not start it.
            record.created = saved.opened_at;
            record.tenant = Some(crate::service::TenantRef {
                id: one.goal().into(),
                block: (*blocks.get(one.goal()).ok_or_else(internal)?).into(),
                front: None,
                deploy: None,
            });
            if !entries
                .iter()
                .any(|held| ours(held, &record.entry_id(), saved))
            {
                changes.push(service_wiring::change(&record)?);
                let old = saved.machines[&id].replaced.as_ref();
                if let Some(old) = old.map(old_entry).transpose()?
                    && old != record.entry_id()
                {
                    changes.push(EntryChange::Remove(EntryId(old)));
                }
            }
        }
        Ok(changes)
    }

    fn prepare(&self, saved: &Saved, one: &Moved) -> Result<WorkspaceCommand, CallError> {
        let Some(crate::service::ServiceBackend::Imported { bytes, .. }) = one.record.backend
        else {
            return Err(internal());
        };
        Ok(WorkspaceCommand::ColdPrepare {
            id: one.id().into(),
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

    /// The record that this batch made for the machine, while it is there.
    fn made_record(&self, saved: &Saved, id: &str) -> Result<Option<ServiceConfig>, CallError> {
        let moved = saved.moved()?;
        let one = (moved.iter())
            .find(|one| one.id() == id)
            .ok_or_else(internal)?;
        let entry = crate::service::entry_id(Some(one.goal()), &one.record.name);
        let kernel = lock(&self.kernel)?;
        Ok(service_entries(kernel.entries())
            .into_iter()
            .find(|(held, _)| ours(held, &entry, saved))
            .map(|(_, record)| record))
    }

    /// How the machine stands, and go on with its trial if nothing does.
    fn trial(self: &Arc<Self>, digest: &str, id: &str) -> Result<Value, CallError> {
        let machine = self
            .load(digest)?
            .machines
            .remove(id)
            .ok_or_else(internal)?;
        let state = if machine.end == Some(End::Runs) {
            // The source deletes its copy on this answer, so the one here must still be there.
            let disk = self.host.disk(id).map_err(workspace::refused)?;
            if disk.bytes.is_some() && disk.mark.is_none() {
                json!(End::Runs)
            } else {
                json!("gone")
            }
        } else if let Some(end) = machine.end {
            json!(end)
        } else {
            let disk = self.host.disk(id).map_err(workspace::refused)?;
            if disk.arrival.is_some_and(|word| word != Arrival::Admitted) || machine.tried {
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
        match (disk.arrival, kept) {
            (Some(Arrival::Trying), _) => {
                let lost = self.made_record(&saved, id).map_err(said)?.is_none();
                if lost && !machine.tried {
                    // Nothing here ever started it, and without its record nothing can.
                    change(&|machine| machine.reason = Some(LOST.into()))?;
                    decide("never-served")?;
                    return end(End::GivenBack, LOST);
                }
            }
            (Some(Arrival::Held), None) => return end(End::Held, HELD),
            (Some(Arrival::Held), Some(Keep::Target)) => decide("keep-target")?,
            (Some(Arrival::Held), Some(Keep::Source)) => {
                decide("keep-source")?;
                return end(End::GivenBack, "you chose the copy on the source");
            }
            (Some(Arrival::Resumed), _) => return self.settled(digest, id, machine),
            (None, _) if machine.tried && disk.bytes.is_some() => {
                return self.settled(digest, id, machine);
            }
            (Some(Arrival::Aborted | Arrival::RollbackAcknowledged) | None, _) => {
                return end(End::GivenBack, "the machine was given back to the source");
            }
            (Some(other @ (Arrival::Admitted | Arrival::Committed | Arrival::Uncertain)), _) => {
                return Err(format!("the target's record says {other:?}"));
            }
        }

        let record = self.record(id)?;
        let lock = lock_patiently(host, &record)?;
        if self.host_stopping() {
            return Err("the host is shutting down".into());
        }
        let first = !machine.tried;
        host.run(WorkspaceCommand::ColdBegin(id.into()))?;
        let running = host.disk(id)?.guest == GuestState::Running;
        // From here on the guest may have run. A step that failed before this is not a trial.
        change(&|machine| machine.tried = true)?;
        let mut looked = host.now();
        let started = if running {
            drop(lock);
            Ok(())
        } else {
            host.start(&record, lock)
        };
        if let Err(why) = &started {
            if self.host_stopping() {
                return Err("the host is shutting down".into());
            }
            if arca_mvm_engine::helper::ended_with_the_service(why) {
                return Err("the target service is stopping".into());
            }
        }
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
        // A question that failed, came late or took long does not show a silent guest.
        let mut unsure = false;
        let (runs, gone) = loop {
            // Taken before the questions, so that the last look also counts when this host was slow.
            let asked = host.now();
            let guest = host.disk(id).map(|disk| disk.guest);
            let seen = host.now();
            unsure |= seen.saturating_sub(looked) > UNSEEN_MS;
            if guest == Ok(GuestState::Running) {
                let since = *up.get_or_insert(asked);
                now = host.answers(id, &record.ipv4).unwrap_or_else(|_| {
                    unsure = true;
                    Answers::default()
                });
                looked = host.now();
                unsure |= looked.saturating_sub(seen) > UNSEEN_MS;
                if (now.arp || now.ssh) && !answered {
                    change(&|machine| machine.answered = true)?;
                    answered = true;
                }
                let good = now.arp >= saw.arp && now.ssh >= saw.ssh;
                if good && asked.saturating_sub(since) >= STEADY_MS {
                    break (true, false);
                }
            } else if guest == Ok(GuestState::Stopped) {
                break (false, true);
            }
            if asked.saturating_sub(began) >= TRIAL_MS {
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
        if self.host_stopping() {
            return Err("the host is shutting down".into());
        }
        let lock = lock_patiently(host, &record)?;
        let late = || !gone && host.now().saturating_sub(looked) > UNSEEN_MS;
        unsure |= late();
        // The guest's network takes and gives nothing on another address than its own here. So a guest that answered on
        // its source and never here cannot have reached anyone. One that was silent there as well proves nothing.
        let silent = first && machine.saw.is_some_and(|saw| saw.arp) && !answered;
        if silent && !gone && !unsure {
            // This copy goes. An orderly stop would only give the guest time to come up unseen.
            unsure = host.run(WorkspaceCommand::Kill(id.into())).is_err() || late();
        }
        host.stop(&record, &lock)?;
        host.intend(&record, &lock, false)?;
        let never_ran = first && started.is_err() && up.is_none();
        if (never_ran || silent) && !unsure {
            decide("never-served")?;
            let why = match started {
                Err(why) if never_ran => {
                    format!("the machine did not come up on the target: {why}")
                }
                _ if gone => {
                    "the machine stopped by itself on the target and never answered there".into()
                }
                _ => format!(
                    "the machine ran on the target but never answered on its new address {}; it may have its old address fixed inside",
                    record.ipv4
                ),
            };
            return end(End::GivenBack, &why);
        }
        decide("undecided")?;
        end(End::Held, HELD)
    }

    fn host_stopping(&self) -> bool {
        self.kernel
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .host_stops
            .load(std::sync::atomic::Ordering::SeqCst)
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
        if saved.peer != peer || args["move"] != saved.move_id() {
            return Err(unknown());
        }
        let mut chosen = Vec::new();
        for one in saved.moved()? {
            let id = one.id().to_string();
            let named = args["instances"].as_array().map(|list| {
                list.iter()
                    .any(|named| one.is_called(&named["project"], &named["name"]))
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

    fn discard(&self, peer: &str, request: &Value) -> Result<Value, CallError> {
        // An `open` that never arrived left nothing.
        if find(&self.cfg.state_dir, word(request, "digest")?)?.is_some() {
            let (digest, id) = self.named(peer, request)?;
            self.forget(&digest, &id)?;
        }
        Ok(json!({}))
    }

    /// Forget a machine that never came here, or that was given back.
    fn forget(&self, digest: &str, id: &str) -> Result<(), CallError> {
        let writes = lock(&self.kernel)?.write_gate();
        let _write = writes.lock().map_err(|_| internal())?;
        let saved = self.load(digest)?;
        let machine = saved.machines.get(id).ok_or_else(internal)?;
        if machine.dropped {
            return Ok(());
        }
        let moved = saved.moved()?;
        let one = (moved.iter())
            .find(|one| one.id() == id)
            .ok_or_else(internal)?;
        // This may come late. Then what the helper has here is what a later move of the machine brought.
        let later = batches(&self.cfg.state_dir)?.iter().any(|other| {
            other.opened_at > saved.opened_at
                && (other.machines.get(id)).is_some_and(|one| !one.dropped)
        });
        if !later {
            let mut arrival = self.host.disk(id).map_err(workspace::refused)?.arrival;
            if arrival == Some(Arrival::Admitted) {
                // A last round that was cut before the source gave the machine away. Preparing again clears it.
                let _ = self.host.run(self.prepare(&saved, one)?);
                arrival = self.host.disk(id).map_err(workspace::refused)?.arrival;
            }
            let back = machine.end == Some(End::GivenBack);
            let fenced = arrival.is_some();
            if !back && (fenced || machine.tried || machine.end.is_some()) {
                return Err(workspace::refused(HANDED));
            }
            if !fenced {
                let command = WorkspaceCommand::ColdDiscard(id.into());
                self.host.run(command).map_err(workspace::refused)?;
            }
        }
        let old_disk = self.host.disk(id).map_err(workspace::refused)?.bytes;
        let entries = lock(&self.kernel)?.entries().to_vec();
        let entry = crate::service::entry_id(Some(one.goal()), &one.record.name);
        let mut changes = Vec::new();
        if entries.iter().any(|held| ours(held, &entry, &saved)) {
            // Once a trial began here, the old copy that the old record was for is gone.
            let old = match &machine.replaced {
                Some(old) if old_disk.is_some() => Some((old_entry(old)?, old)),
                _ => None,
            };
            if old.as_ref().is_none_or(|(old, _)| *old != entry) {
                changes.push(EntryChange::Remove(EntryId(entry.clone())));
            }
            if let Some((id, old)) = old {
                changes.push(EntryChange::Put(service_entry(
                    &id,
                    "arca.service",
                    old.clone(),
                )));
            }
        }
        let tenant = arca_kernel::ownership::tenant_entry(one.goal());
        let project = arca_kernel::ownership::tenant_project(one.goal(), false);
        let made = (saved.fit()?.tenants.iter())
            .any(|step| step.id == one.goal() && step.step == Step::Create);
        let empty = !entries.iter().any(|held| {
            held.config["project"] == project && held.id.0 != tenant && !ours(held, &entry, &saved)
        });
        if made && empty && entries.iter().any(|held| held.id.0 == tenant) {
            changes.push(EntryChange::Remove(EntryId(tenant)));
        }
        self.propose(changes)?;
        self.change(digest, id, |machine| machine.dropped = true)
    }

    /// The owner ends a move whose source is gone for good, for machines that were not handed over. A source that is
    /// there after all hears it before it stops a guest, or gets no last round through and starts its guest again.
    pub(crate) fn end(&self, id: &str, args: Value, grant: &str) -> Result<Value, CallError> {
        let saved = with_id(&self.cfg.state_dir, id)?;
        let ending = ending(&saved, &args)?;
        for one in &ending {
            // While a round comes in this fails, so what still comes is not thrown away under it.
            let disk = self.host.disk(one.id()).map_err(workspace::refused)?;
            if disk.arrival.is_some_and(|word| word != Arrival::Admitted) {
                return Err(handed(&saved, one));
            }
        }
        let action = ActionKind::InstanceMoveFinish.as_str();
        if !lock(&self.kernel)?.consume_action_grant(action, &args, grant) {
            return Err(source::not_approved());
        }
        let (mut deleted, mut kept) = (Vec::new(), Vec::new());
        for one in &ending {
            let label = format!("{}/{}", one.record.project, one.record.name);
            match self.forget(&saved.digest, one.id()) {
                Ok(()) => deleted.push(label),
                Err(why) => kept.push(format!("{label}: {}, so it was kept", said(why))),
            }
        }
        Ok(json!({
            "move": id, "deleted": deleted, "kept": kept, "snapshotsDeleted": [], "at": self.host.now(),
            "phase": crate::instance_move::finish_phase(!kept.is_empty()),
            "message": format!(
                "move {id} from {}: this node forgot {} machine(s) that had not come, {} kept",
                saved.source(), deleted.len(), kept.len()
            ),
        }))
    }
}

/// The batch of a move to this node.
fn with_id(state: &Path, id: &str) -> Result<Saved, CallError> {
    (batches(state)?.into_iter())
        .find(|saved| saved.move_id() == id)
        .ok_or_else(|| {
            crate::instance_move::refused("NoSuchMove", format!("no move {id} on this node"))
        })
}

/// Why this node has no status of a move: it has none, or the move is one that another node sends here.
pub(crate) fn no_such_move(state: &Path, id: &str) -> CallError {
    match with_id(state, id) {
        Ok(saved) => crate::instance_move::refused(
            "NoSuchMove",
            format!(
                "move {id} comes to this node from {}, which has its status; ask there",
                saved.source()
            ),
        ),
        Err(why) => why,
    }
}

fn handed(saved: &Saved, one: &Moved) -> CallError {
    workspace::refused(format!(
        "{} was handed over to this node, so only {} can settle its move; finish the move there",
        one.record.name,
        saved.source()
    ))
}

/// The machines whose move the owner may end on this node: all that were not handed over, or those that `args` names.
fn ending(saved: &Saved, args: &Value) -> Result<Vec<Moved>, CallError> {
    if args["keep"] != "source" {
        return Err(workspace::refused(format!(
            "move {} comes to this node from {}, so it is finished there. If that node is gone for good, end the move here with keep source",
            saved.move_id(),
            saved.source()
        )));
    }
    let named = args["instances"].as_array();
    let (mut ending, mut over) = (Vec::new(), None);
    for one in saved.moved()? {
        let chosen = named.is_none_or(|list| {
            (list.iter()).any(|item| one.is_called(&item["project"], &item["name"]))
        });
        if chosen && saved.awaits(one.id()) {
            ending.push(one);
        } else if chosen && saved.waits_for(one.id()) {
            over = Some(one);
        }
    }
    if let Some(one) = over.filter(|_| named.is_some() || ending.is_empty()) {
        return Err(handed(saved, &one));
    }
    if ending.is_empty() || named.is_some_and(|list| list.len() != ending.len()) {
        return Err(workspace::refused(format!(
            "move {} brings no such machine to this node any more",
            saved.move_id()
        )));
    }
    Ok(ending)
}

/// The rows of the card that ends a move on the node that the machines were to go to.
pub(super) fn proposal(
    state: &Path,
    id: &str,
    args: &Value,
) -> Result<Vec<(String, String)>, CallError> {
    let saved = with_id(state, id)?;
    let from = saved.source();
    let mut rows: Vec<_> = ending(&saved, args)?
        .into_iter()
        .map(|one| {
            (
                format!("Forget {}/{}", one.record.project, one.record.name),
                "its record on this node and the part of its disk that came are removed, and its tenant if the move made it and nothing else is in it. It was not handed over, so it cannot start here anyway".to_string(),
            )
        })
        .collect();
    rows.push((
        "Only if the source is gone".into(),
        format!("{from} clears this by itself once the two nodes reach each other, so approve it only if {from} is gone for good or no longer paired. Nothing changes on {from}: if it is there after all, the move ends and the machine stays there"),
    ));
    Ok(rows)
}

const HANDED: &str = "the machine was already handed over to the target, so its copy there stays";
const LOST: &str = "the target no longer has the record that it made for this machine, or no longer expects its disk, so the machine cannot start there";
const HELD: &str = "the machine did not pass its check on the target, where it may already have done work. It is stopped on both nodes and both disks are kept until you choose one";

fn old_entry(record: &Value) -> Result<String, CallError> {
    let record: ServiceConfig = parse(record, "the machine's old record does not read")?;
    Ok(record.entry_id())
}

/// The open move that brings a machine here, or whose copy here waits for the owner's choice.
pub(super) fn arriving<'a>(batches: &'a [Saved], id: &str) -> Option<&'a Saved> {
    batches.iter().find(|saved| saved.waits_for(id))
}

/// Whether a machine came to this node and stayed after `since`.
pub(super) fn came(batches: &[Saved], id: &str, since: u64) -> bool {
    batches.iter().any(|saved| {
        saved.opened_at > since
            && (saved.machines.get(id)).is_some_and(|one| one.end == Some(End::Runs))
    })
}

/// The tenant that a machine left on the node `peer` when it came here, if it is in another one here.
pub(super) fn origin(state: &Path, id: &str, peer: &str) -> Result<Option<String>, CallError> {
    let Some(saved) = batches(state)?
        .into_iter()
        .filter(|saved| saved.peer == peer)
        .filter(|saved| (saved.machines.get(id)).is_some_and(|one| one.end == Some(End::Runs)))
        .max_by_key(|saved| saved.opened_at)
    else {
        return Ok(None);
    };
    let moved = saved.moved()?;
    Ok(moved
        .into_iter()
        .find(|one| one.id() == id && one.into.is_some())
        .map(|one| one.tenant.id))
}

/// Whether this batch made the record.
fn ours(held: &Entry, id: &str, saved: &Saved) -> bool {
    held.id.0 == id && held.config["created"] == saved.opened_at
}
