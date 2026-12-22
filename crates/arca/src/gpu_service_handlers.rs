//! The service verbs for a GPU service ([`crate::gpu_services`]). A create, a stop, a restart and a removal run only from
//! an owner-approved proposal, the rule `gpu_attach` has: a card is never handed to a service without the owner.

use super::workload_handlers::{INCUS_CREATE_ONLY, base, caller_allowed, gate, put};
use super::*;
use crate::gpu_services::{GpuServices, Ready, Started, Turn, Why};
use crate::service::{self, Runtime, ServiceConfig, TemplateContent};

/// What every owner's card and every status of a GPU service says.
pub(crate) const COLD_START_ONLY: &str = "cold start only: a stop or restart loads everything again; no snapshot, no move, no update in place";

fn records(entries: &[arca_kernel::desired::Entry]) -> Vec<ServiceConfig> {
    service_entries(entries)
        .into_iter()
        .map(|(_, record)| record)
        .filter(|record| record.runtime == Runtime::OciGpu)
        .collect()
}

fn target(entries: &[arca_kernel::desired::Entry], args: &Value) -> Option<ServiceConfig> {
    let name = args
        .get("name")
        .or_else(|| args.get("instance"))?
        .as_str()?;
    // A GPU service is never a tenant's, so a call inside a tenant names something else.
    if args.get("tenant").is_some() {
        return None;
    }
    records(entries)
        .into_iter()
        .find(|record| record.name == name)
}

/// The template of a create that is for a GPU service, whatever the node is set up for: on a node that cannot run one it
/// is refused here, never created as something else.
fn selected(cfg: &NodeConfig, args: &Value) -> Result<Option<TemplateContent>, CallError> {
    let asked = args["runtime"] == json!(Runtime::OciGpu);
    let Some(name) = args["template"].as_str() else {
        return Ok(None);
    };
    match service::load_template_content(&cfg.state_dir.join("templates"), name) {
        Ok(content) if content.template.runtime == Runtime::OciGpu => {
            if args.get("runtime").is_some() && !asked {
                return Err(service_refused("the template requires the runtime oci-gpu"));
            }
            Ok(Some(content))
        }
        Ok(_) if asked => Err(service_refused("the template asks for no NVIDIA card")),
        Err(error) if asked => Err(service_template_error(error)),
        _ => Ok(None),
    }
}

/// The create as the owner's card binds it: the image, the template and the cards it asks for.
fn bind(cfg: &NodeConfig, args: &Value, content: &TemplateContent) -> Result<Value, CallError> {
    if args.get("tenant").is_some() {
        return Err(service_refused(
            "a GPU service shares the host's kernel and NVIDIA driver, so it is for the owner's own services and never for a tenant",
        ));
    }
    if cfg.gpu_services.is_none() {
        return Err(service_refused(
            "this node runs no GPU services: gpuServices in its config names their pool, on a node without Incus",
        ));
    }
    if let Some(key) = INCUS_CREATE_ONLY
        .iter()
        .find(|key| args.get(**key).is_some())
    {
        return Err(CallError::Invalid(format!(
            "{key} is unavailable for a GPU service"
        )));
    }
    let template = service_update::template_at(&content.template, args.get("digest"))?;
    let app = content.gpu_app(&template).map_err(service_template_error)?;
    let mut bound = args.clone();
    for (field, value) in [
        ("runtime", json!(Runtime::OciGpu)),
        ("image", json!(app.image)),
        (
            "templateDigest",
            json!(content.bound().map_err(service_template_error)?),
        ),
        ("gpus", json!(app.gpu.ok_or_else(internal)?.nvidia)),
    ] {
        if args.get(field).is_some_and(|given| *given != value) {
            return Err(template_not_the_one_stated(&template.name));
        }
        bound[field] = value;
    }
    Ok(bound)
}

fn record(
    node: Option<&GpuServices>,
    args: &Value,
    content: &TemplateContent,
    entries: &[arca_kernel::desired::Entry],
    now: u64,
) -> Result<ServiceConfig, CallError> {
    let name = service_name(args)?;
    if entries
        .iter()
        .any(|entry| entry.id.0 == service::entry_id(None, &name))
    {
        return Err(service_exists(&name));
    }
    if instance_name_taken(entries, None, &name) {
        return Err(name_taken("service", &name));
    }
    let template = service_update::template_at(&content.template, args.get("digest"))?;
    let mut record = base(&name, &template.name, now)?;
    record.runtime = Runtime::OciGpu;
    record.workload_app = Some(content.gpu_app(&template).map_err(service_template_error)?);
    record.ports.clone_from(&template.ports);
    record.health.clone_from(&template.health);
    record.data.clone_from(&template.data);
    record.limits.clone_from(&template.limits);
    record.source = service::source(&template).map_err(service_template_error)?;
    crate::workloads::volume(&record).map_err(service_refused)?;
    if let Some(node) = node {
        record.ipv4 = node
            .free_address(&records(entries))
            .map_err(service_refused)?
            .to_string();
    }
    Ok(record)
}

/// The checks of a proposed create, and what the owner's card says beside its rows.
pub(super) fn bind_create(
    cfg: &NodeConfig,
    entries: &[arca_kernel::desired::Entry],
    args: &Value,
    card_uses: &mut Option<String>,
    now: u64,
) -> Result<Option<Value>, CallError> {
    let Some(content) = selected(cfg, args)? else {
        return Ok(None);
    };
    let bound = bind(cfg, args, &content)?;
    record(None, &bound, &content, entries, now)?;
    *card_uses = Some(crate::action_proposal::uses_words(&content.template, false));
    Ok(Some(bound))
}

/// Refuses a create that no approval could make: root has not turned GPU services on. The owner is not asked for it.
/// A part or a card that is missing now may be there when the approval is used.
pub(super) fn allowed(kernel: &Mutex<Kernel>, bound: &Value) -> Result<(), CallError> {
    if bound["runtime"] != json!(Runtime::OciGpu) {
        return Ok(());
    }
    let node = lock(kernel)?.gpu_services.clone();
    node.map_or(Ok(()), |node| node.allowed())
        .map_err(service_refused)
}

fn missing_secrets(cfg: &NodeConfig, record: &ServiceConfig) -> Vec<String> {
    let secrets = cfg.state_dir.join("secrets");
    record
        .workload_app
        .iter()
        .flat_map(|app| {
            app.secrets
                .iter()
                .filter(|key| !app.optional_secrets.contains(key))
        })
        .filter(|key| {
            !service::secret_file(&secrets, &record.entry_id(), key)
                .is_some_and(|path| path.exists())
        })
        .cloned()
        .collect()
}

/// Whether the caller may read the service's log, and so the lines of it that a reason holds.
fn reads_logs(record: &ServiceConfig, caller: &Caller) -> bool {
    caller_allowed("service_logs", &json!({"name": record.name}), caller).is_ok()
}

/// How a service is. `logs` is whether the reader may read its log.
fn view(node: &GpuServices, record: &ServiceConfig, logs: bool) -> Value {
    let seen = node.seen(record);
    let mut view = service::view(record, None);
    view["state"] = json!(seen.state);
    view["runtime"] = json!(Runtime::OciGpu);
    let note = seen.note.unwrap_or_else(|| COLD_START_ONLY.into());
    view["note"] = json!(note.chars().take(200).collect::<String>());
    let cards: Vec<_> = seen
        .cards
        .iter()
        .map(|card| json!({"pci": card.pci, "model": card.model}))
        .collect();
    view["gpu"] = json!({
        "nvidia": record.workload_app.as_ref().and_then(|app| app.gpu.as_ref()).map(|gpu| gpu.nvidia),
        "cards": cards,
        "coldStartOnly": true,
    });
    if let Some(why) = seen.why {
        view["stoppedBecause"] = json!(why.told(logs));
    }
    view
}

fn observed(node: &GpuServices, record: &ServiceConfig, caller: &Caller) -> Value {
    let mut view = view(node, record, reads_logs(record, caller));
    view["id"] = json!(record.id);
    view["uuid"] = Value::Null;
    view["createdAt"] = json!(iso_utc(record.created));
    view["startedAt"] = Value::Null;
    view["labels"] = service_labels::view(None);
    view["limits"] = json!(record.limits);
    view["data"] = json!({"volume": record.data.as_ref().and(record.id.as_ref()).map(|id| format!("{id}.ext4"))});
    view
}

/// Writes the record under the node's write gate, which is never held while a service starts or stops.
fn save(kernel: &Mutex<Kernel>, record: &ServiceConfig, now: u64) -> Result<(), CallError> {
    let writes = write_gate(kernel);
    let _write = writes.lock().map_err(|_| internal())?;
    put(&mut *lock(kernel)?, record, now)
}

/// The record as it is now, once the caller has the service's turn.
fn current(kernel: &Mutex<Kernel>, seen: &ServiceConfig) -> Result<ServiceConfig, CallError> {
    records(lock(kernel)?.entries())
        .into_iter()
        .find(|record| record.id == seen.id)
        .ok_or_else(|| {
            service_refused("the service changed during the request. Nothing was changed")
        })
}

pub(crate) fn power_target(
    kernel: &Kernel,
    args: &Value,
) -> Option<(Arc<GpuServices>, ServiceConfig)> {
    let instance = crate::lifecycle::instance_of(args).ok()?;
    let project = crate::lifecycle::project_of(kernel, args).ok()?;
    let node = kernel.gpu_services.clone()?;
    let record = target(kernel.entries(), args)
        .filter(|record| record.instance == instance && record.project == project)?;
    Some((node, record))
}

/// Refuses a call the owner did not approve, and leaves the approval of one he did to be spent later.
fn approved(kernel: &Mutex<Kernel>, verb: &str, args: &Value) -> Result<(), CallError> {
    let held = args["approval"]
        .as_str()
        .map(|grant| Ok::<_, CallError>(lock(kernel)?.holds_action_grant(verb, args, grant)));
    match held.transpose()? {
        Some(true) => Ok(()),
        _ => Err(import_not_approved()),
    }
}

/// The turn of an approved stop or removal, which ends the fetch or the start that has it.
fn last_word(
    kernel: &Mutex<Kernel>,
    node: &Arc<GpuServices>,
    seen: &ServiceConfig,
    verb: &str,
    args: &Value,
) -> Result<Turn, CallError> {
    approved(kernel, verb, args)?;
    node.take_turn(seen).map_err(service_refused)
}

/// `instance_start`, `instance_stop` and `instance_restart` of a GPU service.
pub(crate) fn power(
    kernel: &Mutex<Kernel>,
    action: ActionKind,
    args: &Value,
    caller: &Caller,
    now: u64,
) -> Result<Option<Value>, CallError> {
    let Some((node, seen)) = power_target(&*lock(kernel)?, args) else {
        return Ok(None);
    };
    let verb = action.as_str();
    caller_allowed(verb, args, caller)?;
    let mut turn = if action == ActionKind::InstanceStop {
        last_word(kernel, &node, &seen, verb, args)?
    } else {
        node.turn(&seen).map_err(service_refused)?
    };
    let mut record = current(kernel, &seen)?;
    let kind = verb.strip_prefix("instance_").expect("instance action");
    let answer = |record: &ServiceConfig, changed: bool, message: &str| {
        json!({
            "project": record.project, "instance": record.instance, "action": kind,
            "status": if record.start { "running" } else { "stopped" },
            "changed": changed, "message": format!("GPU service {message}"),
        })
    };
    if action == ActionKind::InstanceStop {
        gate(&mut *lock(kernel)?, verb, args)?;
        record.start = false;
        save(kernel, &record, now)?;
        node.stop(&record).map_err(|why| {
            turn.unsettled = true;
            service_refused(why)
        })?;
        node.forget_why(&record);
        return Ok(Some(answer(&record, true, "stopped; its cards are free")));
    }
    record.ensure_not_removing().map_err(service_refused)?;
    if action == ActionKind::InstanceStart {
        if node.runs(&record).map_err(service_refused)? {
            if !record.start {
                record.start = true;
                save(kernel, &record, now)?;
            }
            return Ok(Some(answer(&record, false, "already runs")));
        }
        GpuServices::asked(&record)
            .and_then(|gpu| node.could_start(gpu.nvidia))
            .map_err(service_refused)?;
    } else {
        approved(kernel, verb, args)?;
    }
    // Before anything stops or an approval is spent: a node that lost its driver, its CDI spec or its registry keeps
    // what still runs.
    let ready = node.prepare(&record).map_err(|why| {
        // A restart of one that runs changed nothing.
        if action == ActionKind::InstanceStart || node.runs(&record) == Ok(false) {
            node.start_failed(&record, why.clone().into());
        }
        service_refused(why)
    })?;
    if action == ActionKind::InstanceRestart {
        gate(&mut *lock(kernel)?, verb, args)?;
        node.stop(&record).map_err(|why| {
            turn.unsettled = record.start;
            service_refused(why)
        })?;
    }
    let started = launch(kernel, &node, &mut turn, &mut record, &ready, now)?;
    // Whoever reads the answer of an approved restart, and the journal that keeps it, may not be one who reads logs.
    let logs = action == ActionKind::InstanceStart && reads_logs(&record, caller);
    let started = started.map_err(|why| service_refused(why.told(logs)))?;
    Ok(Some(answer(&record, true, started_words(&started))))
}

/// Runs a service that is ready. It is recorded as one that should run before its program starts, so an Arca that ends
/// while a model loads leaves it to the next one. A first start that fails leaves it recorded stopped. One that was
/// meant to run stays so, and the node tries again by itself.
fn launch(
    kernel: &Mutex<Kernel>,
    node: &GpuServices,
    turn: &mut Turn,
    record: &mut ServiceConfig,
    ready: &Ready,
    now: u64,
) -> Result<Result<Started, Why>, CallError> {
    let meant_to_run = std::mem::replace(&mut record.start, true);
    // Until this is over, whatever ends it early leaves something to look at.
    turn.unsettled = true;
    save(kernel, record, now)?;
    let started = node.launch(record, ready);
    match &started {
        Ok(_) => node.forget_why(record),
        Err(why) => node.start_failed(record, why.clone()),
    }
    match started {
        Err(why) if meant_to_run => Ok(Err(
            why.and("It is still meant to run: Arca tries again by itself until instance_stop")
        )),
        Err(why) => {
            record.start = false;
            save(kernel, record, now)?;
            // Still unsettled: what it began may not have ended, and then it holds its cards.
            Ok(Err(why))
        }
        Ok(started) => {
            turn.unsettled = false;
            Ok(Ok(started))
        }
    }
}

fn started_words(started: &Started) -> &'static str {
    match started {
        Started::Healthy => "started and its health check answers",
        Started::Loading => {
            "started; its health check does not answer yet, so it may still be loading: service_status shows when it does"
        }
    }
}

impl ServiceHandler {
    /// The answer when the call is about a GPU service, or `None` for every other handler to look at it.
    pub(super) fn gpu_call(
        &self,
        args: &Value,
        caller: &Caller,
    ) -> Result<Option<Value>, CallError> {
        // A listing on any other node can begin while a removal holds the kernel lock.
        if self.verb == "service_list" && self.cfg.gpu_services.is_none() {
            return Ok(None);
        }
        let (node, entries) = {
            let kernel = lock(&self.kernel)?;
            (kernel.gpu_services.clone(), kernel.entries().to_vec())
        };
        let now = (self.clock)();
        if self.verb == "service_create" {
            let Some(content) = selected(&self.cfg, args)? else {
                return Ok(None);
            };
            caller_allowed(self.verb, args, caller)?;
            let bound = bind(&self.cfg, args, &content)?;
            let mut given = args.clone();
            given.as_object_mut().map(|args| args.remove("approval"));
            let mut stated = bound.clone();
            stated.as_object_mut().map(|args| args.remove("approval"));
            if args.get("approval").is_some() && given != stated {
                return Err(template_not_bound(&content.template.name));
            }
            let node =
                node.ok_or_else(|| service_refused("the node's GPU services did not start"))?;
            return self
                .create_gpu_service(&node, args, &content, now)
                .map(Some);
        }
        if self.verb == "service_list" {
            let Some(node) = node.filter(|_| args.get("tenant").is_none()) else {
                return Ok(None);
            };
            caller_allowed(self.verb, args, caller)?;
            let others = match self.workspace_call(args, caller)? {
                None => self.workload_call(args, caller)?,
                answer => answer,
            };
            let mut answer = others.unwrap_or_else(|| json!({"services": []}));
            let rows = answer["services"].as_array_mut().ok_or_else(internal)?;
            rows.extend(
                records(&entries)
                    .iter()
                    .map(|record| observed(&node, record, caller)),
            );
            rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            return Ok(Some(answer));
        }
        let Some(seen) = target(&entries, args) else {
            return Ok(None);
        };
        caller_allowed(self.verb, args, caller)?;
        let node = node.ok_or_else(|| {
            service_refused("this service needs the node's GPU services, which gpuServices in its config sets up")
        })?;
        let answer = match self.verb {
            "service_status" => observed(&node, &seen, caller),
            "service_logs" => {
                let lines = args["lines"].as_u64().unwrap_or(50).min(1000) as u32;
                let text = node.logs(&seen, lines).map_err(service_refused)?;
                let lines: Vec<_> = node
                    .redacted(&seen, &text)
                    .lines()
                    .map(|line| line.chars().take(2000).collect::<String>())
                    .collect();
                json!({"source": "journal", "lines": lines})
            }
            "service_secret_set" => {
                let _turn = node.turn(&seen).map_err(service_refused)?;
                let mut record = current(&self.kernel, &seen)?;
                record.ensure_not_removing().map_err(service_refused)?;
                let key = args["key"].as_str().ok_or_else(internal)?;
                let app = record.workload_app.as_ref().ok_or_else(internal)?;
                if !app.secrets.iter().any(|name| name == key) {
                    return Err(service_refused(
                        "the approved service does not declare this secret",
                    ));
                }
                let id = record.entry_id();
                secret_dir(&self.cfg, &id)?;
                let path = service::secret_file(&self.cfg.state_dir.join("secrets"), &id, key)
                    .ok_or_else(internal)?;
                let given = args["value"].as_str().ok_or_else(internal)?;
                let value = service::secret_value(given, service::SecretOf::Machine)
                    .map_err(CallError::Invalid)?;
                service::write_secret(&path, &value).map_err(service_template_error)?;
                record
                    .secret_refs
                    .insert(key.into(), service::secret_reference(&id, key));
                save(&self.kernel, &record, now)?;
                json!({"ok": true})
            }
            "service_remove" => {
                let mut turn = last_word(&self.kernel, &node, &seen, self.verb, args)?;
                let mut record = current(&self.kernel, &seen)?;
                gate(&mut *lock(&self.kernel)?, self.verb, args)?;
                record.start = false;
                record.removing = true;
                save(&self.kernel, &record, now)?;
                let failed = |why: String| {
                    node.removal_failed(&record, &why);
                    service_refused(why)
                };
                node.stop(&record).map_err(|why| {
                    turn.unsettled = true;
                    failed(why)
                })?;
                node.delete_data(&record).map_err(failed)?;
                let id = record.entry_id();
                match std::fs::remove_dir_all(node.state_dir().join("secrets").join(&id)) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                        return Err(failed("the service's secrets could not be removed".into()));
                    }
                    _ => {}
                }
                let writes = write_gate(&self.kernel);
                let _write = writes.lock().map_err(|_| internal())?;
                lock(&self.kernel)?
                    .propose(
                        vec![crate::desired_store::EntryChange::Remove(EntryId(id))],
                        now,
                    )
                    .map_err(|_| {
                        failed("the service's record could not be removed".into());
                        internal()
                    })?;
                node.forget_why(&record);
                json!({"removed": true})
            }
            verb => {
                return Err(service_refused(format!(
                    "{verb} is not available for a GPU service ({COLD_START_ONLY})"
                )));
            }
        };
        Ok(Some(answer))
    }

    fn create_gpu_service(
        &self,
        node: &Arc<GpuServices>,
        args: &Value,
        content: &TemplateContent,
        now: u64,
    ) -> Result<Value, CallError> {
        let start = args["start"] != false;
        let count = content
            .template
            .oci_gpu
            .as_ref()
            .ok_or_else(internal)?
            .nvidia;
        if start {
            // Before the owner's grant is spent: a node that cannot run the service leaves the approval usable.
            node.could_start(count).map_err(service_refused)?;
        }
        let (mut record, mut turn) = {
            let _write = self.writes.lock().map_err(|_| internal())?;
            let mut kernel = lock(&self.kernel)?;
            let record = record(Some(node), args, content, kernel.entries(), now)?;
            gate(&mut kernel, self.verb, args)?;
            let id = record.entry_id();
            for (key, prefix) in &content.template.generate {
                secret_dir(&self.cfg, &id)?;
                service::generate_secret(&self.cfg.state_dir.join("secrets"), &id, key, prefix)
                    .map_err(service_template_error)?;
            }
            // Recorded stopped until it runs: a node that stops here never starts what the owner was not told about.
            let mut stopped = record;
            stopped.start = false;
            let turn = node.turn(&stopped).map_err(service_refused)?;
            put(&mut kernel, &stopped, now)?;
            (stopped, turn)
        };
        let missing = missing_secrets(&self.cfg, &record);
        let stopped_because = if !start {
            Some("the call said start: false".to_string())
        } else if !missing.is_empty() {
            Some(format!("it needs the secret {}", missing.join(", ")))
        } else {
            let started = match node.prepare(&record) {
                Ok(ready) => launch(&self.kernel, node, &mut turn, &mut record, &ready, now)?,
                Err(why) => {
                    node.start_failed(&record, why.clone().into());
                    Err(why.into())
                }
            };
            // The answer goes to whoever used the approval, who may not be one who reads logs.
            started.err().map(|why| why.not_started().told(false))
        };
        drop(turn);
        let mut view = view(node, &record, false);
        if let Some(why) = stopped_because {
            view["stoppedBecause"] = json!(why.chars().take(4096).collect::<String>());
        }
        Ok(view)
    }
}

#[cfg(test)]
#[path = "gpu_service_tests.rs"]
mod tests;
