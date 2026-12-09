use super::service_routes::{self, WorkloadRouteChange};
use super::*;
use crate::route::{Reach, Route, WorkloadRoute};
use crate::service::{self, Runtime, ServiceConfig, TemplateContent};
use crate::workloads::Workloads;

fn names(args: &Value) -> Option<&str> {
    args.get("name")
        .or_else(|| args.get("instance"))
        .and_then(Value::as_str)
}

fn selected(cfg: &NodeConfig, args: &Value) -> Result<Option<TemplateContent>, CallError> {
    let requested = args["runtime"].as_str();
    if args.get("runtime").is_some() && !matches!(requested, Some("incus" | "firecracker")) {
        return Err(CallError::Invalid(
            "runtime must be incus or firecracker".into(),
        ));
    }
    let Some(name) = args["template"].as_str() else {
        return Ok(None);
    };
    if requested == Some("incus") {
        let template = service::load_template(&cfg.state_dir.join("templates"), name);
        if template.is_ok_and(|template| template.runtime == Runtime::Firecracker) {
            return Err(service_refused("the template requires Firecracker"));
        }
        return Ok(None);
    }
    let content = service::load_template_content(&cfg.state_dir.join("templates"), name);
    match content {
        Ok(content)
            if requested == Some("firecracker")
                || content.template.runtime == Runtime::Firecracker =>
        {
            Ok(Some(content))
        }
        Err(err) if requested == Some("firecracker") => Err(service_template_error(err)),
        _ => Ok(None),
    }
}

pub(super) fn bind_app_create(
    cfg: &NodeConfig,
    entries: &[arca_kernel::desired::Entry],
    args: &Value,
) -> Result<Option<Value>, CallError> {
    let Some(content) = selected(cfg, args)? else {
        return Ok(None);
    };
    if cfg
        .workloads
        .as_ref()
        .and_then(|settings| settings.app.as_ref())
        .is_none()
    {
        return Err(service_refused("the node has no Firecracker app pool"));
    }
    let name = service_name(args)?;
    if instance_name_taken(entries, None, &name) {
        return Err(name_taken("service", &name));
    }
    let args = bind_app(args, &content)?;
    Ok(Some(args))
}

fn bind_app(args: &Value, content: &TemplateContent) -> Result<Value, CallError> {
    for key in [
        "tenant",
        "registry",
        "deploy",
        "bridge",
        "mac",
        "kernelAccess",
        "privatePort",
        "destinations",
        "settings",
        "rawLxc",
    ] {
        if args.get(key).is_some() {
            return Err(CallError::Invalid(format!(
                "{key} is unavailable for a Firecracker app"
            )));
        }
    }
    let template = service_update::template_at(&content.template, args.get("digest"))?;
    content
        .workload_app(&template)
        .map_err(service_template_error)?;
    let digest = content.bound().map_err(service_template_error)?;
    let image = service::template_image(&template);
    for (field, value) in [("image", image.as_str()), ("templateDigest", digest)] {
        if args
            .get(field)
            .is_some_and(|given| given.as_str() != Some(value))
        {
            return Err(template_not_the_one_stated(&template.name));
        }
    }
    let mut bound = args.clone();
    bound["runtime"] = json!(Runtime::Firecracker);
    bound["image"] = json!(image);
    bound["templateDigest"] = json!(digest);
    Ok(bound)
}

pub(super) fn function_allowed(cfg: &NodeConfig, args: &Value) -> Result<(), CallError> {
    if cfg
        .workloads
        .as_ref()
        .and_then(|settings| settings.function.as_ref())
        .is_none()
    {
        return Err(service_refused("the node has no Firecracker function pool"));
    }
    if args["internet"] == true
        || args["links"]
            .as_array()
            .is_some_and(|links| !links.is_empty())
        || args.get("destinations").is_some()
        || args.get("registry").is_some()
    {
        return Err(service_refused(
            "Firecracker functions use the configured DNS-only pool",
        ));
    }
    Ok(())
}

fn put(kernel: &mut Kernel, config: &ServiceConfig, now: u64) -> Result<(), CallError> {
    let id = config.entry_id();
    let entry = service_entry(
        &id,
        "arca.service",
        serde_json::to_value(config).map_err(|_| internal())?,
    );
    let outcomes = kernel
        .propose(vec![crate::desired_store::EntryChange::Put(entry)], now)
        .map_err(|_| internal())?;
    if service_wiring::failed_for(&outcomes, &[id.as_str()]) {
        return Err(service_refused("the workload record did not reconcile"));
    }
    Ok(())
}

fn base(name: &str, template: &str, now: u64) -> Result<ServiceConfig, CallError> {
    serde_json::from_value(json!({
        "id": service::fresh_id().map_err(|_| internal())?,
        "runtime": "firecracker",
        "name": name, "instance": name, "template": template,
        "ipv4": "", "ports": [], "created": now, "source": null,
        "pool": "", "project": arca_netproject::PROJECT, "bridge": "", "gateway": ""
    }))
    .map_err(|_| internal())
}

fn gate(kernel: &mut Kernel, verb: &str, args: &Value) -> Result<(), CallError> {
    let approved = args["approval"]
        .as_str()
        .is_some_and(|grant| kernel.consume_action_grant(verb, args, grant));
    if approved {
        Ok(())
    } else {
        Err(import_not_approved())
    }
}

fn caller_allowed(verb: &str, args: &Value, caller: &Caller) -> Result<(), CallError> {
    if args.get("tenant").is_some()
        || caller.limits.tenant.is_some()
        || caller.limits.services.is_some()
        || !arca_api::verb(verb).is_some_and(|verb| caller.admits(verb))
    {
        return Err(CallError::Forbidden { verb: verb.into() });
    }
    let schema = (arca_api::verb(verb).expect("registered verb").params)();
    if verb == "service_create"
        && let Some(approval) = args.get("approval")
    {
        if !approval
            .as_str()
            .is_some_and(|grant| !grant.is_empty() && grant.chars().take(16_385).count() <= 16_384)
        {
            return Err(CallError::Invalid(
                "approval must be a string of 1 to 16384 characters".into(),
            ));
        }
        // The executor adds this grant after proposal validation. Keep it for the gate.
        let mut bare = args.clone();
        bare.as_object_mut()
            .expect("args has approval")
            .remove("approval");
        return arca_api::conforms(&schema, &bare).map_err(CallError::Invalid);
    }
    arca_api::conforms(&schema, args).map_err(CallError::Invalid)
}

fn runtime_result(cfg: &ServiceConfig, runtime: Runtime, changed: bool) -> Value {
    json!({
        "service": cfg.name, "reconfigured": changed, "restarted": false, "running": false,
        "changes":{"runtime":{"from":cfg.runtime,"to":runtime}}, "message": "Workload runtime recorded"
    })
}

pub(super) fn bind_switch(
    cfg: &NodeConfig,
    entries: &[arca_kernel::desired::Entry],
    args: &Value,
) -> Result<Value, CallError> {
    let mut bound = args.clone();
    if args["runtime"] == "firecracker" {
        let name = service_name(args)?;
        let (_, record) = service_entries(entries)
            .into_iter()
            .find(|(_, cfg)| cfg.name == name && cfg.tenant.is_none())
            .ok_or_else(|| service_not_found("unknown service"))?;
        let content =
            service::load_template_content(&cfg.state_dir.join("templates"), &record.template)
                .map_err(service_template_error)?;
        content
            .workload_app(&content.template)
            .map_err(service_template_error)?;
        bound["runtimeTemplateDigest"] = json!(content.bound().map_err(service_template_error)?);
    }
    Ok(bound)
}

pub(crate) fn power_target(
    kernel: &Kernel,
    args: &Value,
) -> Option<(Arc<Workloads>, ServiceConfig)> {
    let instance = crate::lifecycle::instance_of(args).ok()?;
    let project = crate::lifecycle::project_of(kernel, args).ok()?;
    let node = kernel.workloads.clone()?;
    service_entries(kernel.entries())
        .into_iter()
        .find_map(|(_, cfg)| {
            (!cfg.runtime.is_incus()
                && cfg.function.is_none()
                && cfg.instance == instance
                && cfg.project == project)
                .then(|| (node.clone(), cfg))
        })
}

pub(crate) fn power(
    kernel: &Mutex<Kernel>,
    action: ActionKind,
    args: &Value,
    caller: &Caller,
    now: u64,
) -> Result<Option<Value>, CallError> {
    if power_target(&*lock(kernel)?, args).is_none() {
        return Ok(None);
    }
    let verb = action.as_str();
    caller_allowed(verb, args, caller)?;
    let writes = write_gate(kernel);
    let _write = writes.lock().map_err(|_| internal())?;
    let (node, mut cfg) = power_target(&*lock(kernel)?, args)
        .ok_or_else(|| service_refused("the app runtime changed during the request"))?;
    let kind = verb.strip_prefix("instance_").expect("instance action");
    if action != ActionKind::InstanceStart {
        gate(&mut *lock(kernel)?, verb, args)?;
        cfg.start = false;
        put(&mut *lock(kernel)?, &cfg, now)?;
        node.sync();
        node.stop_app(&cfg.entry_id()).map_err(service_refused)?;
    }
    if action != ActionKind::InstanceStop {
        node.start_app(cfg.clone()).map_err(service_refused)?;
        cfg.start = true;
        put(&mut *lock(kernel)?, &cfg, now)?;
        node.sync();
    }
    Ok(Some(json!({
        "project": cfg.project, "instance": cfg.instance, "action": kind,
        "status": if cfg.start { "running" } else { "stopped" },
        "changed": true, "message": format!("Firecracker app {kind} completed"),
    })))
}

fn route_row(
    node: &Workloads,
    host: &str,
    cfg: &ServiceConfig,
    route: &crate::route::WorkloadRoute,
) -> Value {
    let url = if route.reach != Reach::Private {
        format!("https://{host}{}", route.path_prefix)
    } else if node.listen().port() == 80 {
        format!("http://{host}{}", route.path_prefix)
    } else {
        format!(
            "http://{host}:{}{}",
            node.listen().port(),
            route.path_prefix
        )
    };
    json!({
        "hostname": host, "url": url, "instance": cfg.instance, "project": cfg.project,
        "address": node.listen().ip().to_string(), "port": route.port, "reach": route.reach.as_str(),
        "runtime": "firecracker", "pathPrefix": route.path_prefix,
    })
}

fn edge_row(node: &Workloads) -> Value {
    json!({ "name": "arca-router", "address": node.listen().to_string(), "ipv4": node.listen().ip().to_string() })
}

pub(super) fn app_view(node: &Workloads, cfg: &ServiceConfig) -> Value {
    let mut view = service::view(cfg, None);
    view["id"] = json!(cfg.id);
    view["uuid"] = Value::Null;
    view["createdAt"] = json!(iso_utc(cfg.created));
    view["startedAt"] = Value::Null;
    view["labels"] = service_labels::view(None);
    view["limits"] = json!(cfg.limits);
    view["data"] =
        json!({"volume": cfg.data.as_ref().and(cfg.id.as_ref()).map(|id| format!("{id}.ext4"))});
    view["runtime"] = json!(Runtime::Firecracker);
    view["state"] = json!(if cfg.start { "idle" } else { "stopped" });
    if let Some(address) = node.app_address(&cfg.entry_id()) {
        view["state"] = json!("running");
        view["ipv4"] = json!(address.to_string());
    }
    view
}

impl ServiceHandler {
    pub(super) fn workload_call(
        &self,
        args: &Value,
        caller: &Caller,
    ) -> Result<Option<Value>, CallError> {
        // The Incus listing can begin while a removal holds the kernel lock.
        if self.verb == "service_list" && self.cfg.incus.is_some() {
            return Ok(None);
        }
        let (node, entries) = {
            let kernel = lock(&self.kernel)?;
            (kernel.workloads.clone(), kernel.entries().to_vec())
        };
        let records = service_entries(&entries);
        let target = names(args).and_then(|name| {
            records
                .iter()
                .find(|(_, cfg)| cfg.name == name && cfg.tenant.is_none())
        });
        let runtime = target.is_some_and(|(_, cfg)| !cfg.runtime.is_incus());
        let host = args["hostname"].as_str().map(str::to_ascii_lowercase);
        let has_route = host.as_ref().is_some_and(|host| {
            records
                .iter()
                .any(|(_, cfg)| cfg.workload_routes.contains_key(host))
        });
        let app = if self.verb == "service_create" {
            selected(&self.cfg, args)?
        } else {
            None
        };
        let no_incus = self.cfg.incus.is_none() && node.is_some();
        let chosen = match self.verb {
            "service_create" => app.is_some(),
            "service_app_control" => true,
            "function_create" => args["runtime"] == "firecracker",
            "service_reconfigure" => runtime || args["runtime"] == "firecracker",
            "route_add" => {
                (runtime
                    && target.is_some_and(|(_, cfg)| {
                        args["project"]
                            .as_str()
                            .is_none_or(|project| project == cfg.project)
                    }))
                    || has_route
            }
            "route_remove" => has_route || no_incus,
            "route_list" | "service_list" | "function_list" => no_incus,
            "function_run" | "function_runs" => runtime || no_incus,
            _ => runtime,
        };
        if !chosen {
            return Ok(None);
        }
        caller_allowed(self.verb, args, caller)?;
        let node = node
            .ok_or_else(|| service_refused("the node has no Firecracker workload configuration"))?;
        let now = (self.clock)();
        // Serialize record mutations, including route ownership, against the Incus handlers.
        let _write = if arca_api::verb(self.verb).is_some_and(|verb| verb.writes) {
            Some(self.writes.lock().map_err(|_| internal())?)
        } else {
            None
        };
        let latest = lock(&self.kernel)?.entries().to_vec();
        let records = service_entries(&latest);
        let target = names(args).and_then(|name| {
            records
                .iter()
                .find(|(_, cfg)| cfg.name == name && cfg.tenant.is_none())
        });
        if runtime
            && target.is_some_and(|(_, cfg)| cfg.runtime.is_incus())
            && !matches!(
                self.verb,
                "route_add" | "route_remove" | "service_reconfigure"
            )
        {
            return Err(service_refused(
                "the workload runtime changed during the request",
            ));
        }
        let answer = match self.verb {
            "service_create" => {
                if !node.supports(false) {
                    return Err(service_refused("the node has no Firecracker app pool"));
                }
                let content = app.expect("selected Firecracker template");
                let bound = bind_app(args, &content)?;
                if args.get("approval").is_none() {
                    return Err(import_not_approved());
                }
                if bound != *args {
                    return Err(template_not_bound(&content.template.name));
                }
                let cfg = self.create_workload_app(args, &content, &latest, now)?;
                let mut view = app_view(&node, &cfg);
                for key in [
                    "id",
                    "uuid",
                    "createdAt",
                    "startedAt",
                    "labels",
                    "limits",
                    "data",
                ] {
                    view.as_object_mut().expect("app view").remove(key);
                }
                view
            }
            "function_create" => {
                function_allowed(&self.cfg, args)?;
                let definition = crate::function::definition(args).map_err(CallError::Invalid)?;
                if instance_name_taken(&latest, None, &definition.name) {
                    return Err(name_taken("function", &definition.name));
                }
                let mut cfg = base(&definition.name, crate::function::TEMPLATE, now)?;
                cfg.limits = Some(definition.limits);
                cfg.environment = definition.function.env.clone();
                cfg.function = Some(definition.function);
                cfg.source = crate::function::pinned_source(&cfg).ok_or_else(internal)?;
                let mut kernel = lock(&self.kernel)?;
                gate(&mut kernel, self.verb, args)?;
                put(&mut kernel, &cfg, now)?;
                function_handlers::function_view(&cfg, self.runner()?)
            }
            "function_list" | "function_run" | "function_runs" => {
                let dummy = UnixIncus::new(self.cfg.state_dir.join(".unused-incus"));
                self.call_function(args, caller, &dummy, &latest, &[], "", "", now, false)?
            }
            "service_list" => json!({
                "services": records.iter().filter(|(_, cfg)| !cfg.runtime.is_incus() && cfg.function.is_none())
                    .map(|(_, cfg)| app_view(&node, cfg)).collect::<Vec<_>>()
            }),
            "service_status" => {
                let (_, cfg) = target.ok_or_else(|| service_not_found("unknown workload"))?;
                let mut view = app_view(&node, cfg);
                if view["state"] == "running"
                    && !node
                        .app_call(&cfg.entry_id(), arca_fc_agent::Request::Health {})
                        .is_ok_and(|(reply, _)| reply.ready == Some(true))
                {
                    view["state"] = json!("failed");
                }
                view
            }
            "service_app_control" => {
                let (_, cfg) =
                    target.ok_or_else(|| service_not_found("unknown Firecracker app"))?;
                let app = cfg
                    .workload_app
                    .as_ref()
                    .ok_or_else(|| service_refused("the workload is not an app"))?;
                let request = match (args.get("signal"), args["exec"].as_str()) {
                    (Some(signal), None) => arca_fc_agent::Request::Signal {
                        signal: serde_json::from_value(signal.clone())
                            .map_err(|_| CallError::Invalid("invalid app signal".into()))?,
                    },
                    (None, Some(id)) if app.engine.exec.contains_key(id) => {
                        arca_fc_agent::Request::Exec { id: id.into() }
                    }
                    _ => {
                        return Err(CallError::Invalid(
                            "use one fixed signal or an approved template command ID".into(),
                        ));
                    }
                };
                node.app_call(&cfg.entry_id(), request)
                    .map_err(service_refused)?;
                json!({"ok":true})
            }
            "service_logs" => {
                let (_, cfg) = target.ok_or_else(|| service_not_found("unknown workload"))?;
                let (_, body) = match node.app_call(&cfg.entry_id(), arca_fc_agent::Request::Logs) {
                    Ok(logs) => logs,
                    Err(err) if err == "the Firecracker app has no active instance" => {
                        return Ok(Some(json!({"source":"journal","lines":[]})));
                    }
                    Err(err) => return Err(service_refused(err)),
                };
                let spec = cfg.workload_app.as_ref().ok_or_else(internal)?;
                let secrets = crate::workloads::read_secrets(
                    &self.cfg.state_dir,
                    &cfg.entry_id(),
                    &spec.secrets,
                    &spec.secrets,
                )
                .map_err(service_refused)?
                .into_values()
                .collect::<Vec<_>>();
                let clean =
                    crate::function_run::workload_output(&body.unwrap_or_default(), &secrets);
                let lines = args["lines"].as_u64().unwrap_or(50) as usize;
                let tail: Vec<_> = clean
                    .lines()
                    .rev()
                    .take(lines)
                    .map(|line| line.chars().take(2000).collect::<String>())
                    .collect();
                json!({"source":"journal","lines":tail.iter().rev().collect::<Vec<_>>()})
            }
            "service_secret_set" | "function_secret_set" => {
                let (_, cfg) = target.ok_or_else(|| service_not_found("unknown workload"))?;
                let mut cfg = cfg.clone();
                let key = args["key"].as_str().ok_or_else(internal)?;
                let keys = match (&cfg.workload_app, &cfg.function, self.verb) {
                    (Some(app), _, "service_secret_set") => &app.secrets,
                    (_, Some(function), "function_secret_set") => &function.secrets,
                    _ => return Err(service_refused("the workload has a different role")),
                };
                if !keys.iter().any(|name| name == key) {
                    return Err(service_refused(
                        "the approved workload does not declare this secret",
                    ));
                }
                let id = cfg.entry_id();
                secret_dir(&self.cfg, &id)?;
                let path = service::secret_file(&self.cfg.state_dir.join("secrets"), &id, key)
                    .ok_or_else(internal)?;
                let value = service::secret_value(
                    args["value"].as_str().ok_or_else(internal)?,
                    service::SecretOf::Machine,
                )
                .map_err(CallError::Invalid)?;
                service::write_secret(&path, &value).map_err(service_template_error)?;
                let reference = service::secret_reference(&id, key);
                cfg.secret_refs.insert(key.into(), reference.clone());
                if cfg.function.is_some() {
                    cfg.environment.insert(key.into(), reference);
                }
                put(&mut *lock(&self.kernel)?, &cfg, now)?;
                json!({"ok":true})
            }
            "route_add" | "route_remove" | "route_list" => {
                self.workload_routes(&node, &records, target, args, caller, now)?
            }
            "service_remove" | "function_remove" => {
                let (entry, cfg) = target.ok_or_else(|| service_not_found("unknown workload"))?;
                let mut cfg = cfg.clone();
                if (self.verb == "function_remove") != cfg.function.is_some() {
                    return Err(service_refused("the workload has a different role"));
                }
                if lock(&self.kernel)?
                    .service_uuid(&entry.id, &cfg.instance)
                    .is_some()
                {
                    return Err(service_refused(
                        "switch the retained Incus instance back before removing the service",
                    ));
                }
                if cfg.function.is_some() && !cfg.workload_routes.is_empty() {
                    return Err(service_refused(
                        "remove the workload routes before removing the function",
                    ));
                }
                gate(&mut *lock(&self.kernel)?, self.verb, args)?;
                if cfg.function.is_some() {
                    let runner = self.runner()?;
                    if !runner.retire(&cfg.name, Duration::from_secs(150)) {
                        runner.restore(&cfg.name);
                        return Err(service_refused("the function run is still stopping"));
                    }
                } else {
                    cfg.start = false;
                    put(&mut *lock(&self.kernel)?, &cfg, now)?;
                    node.sync();
                    node.stop_app(&entry.id.0).map_err(service_refused)?;
                    for host in cfg.workload_routes.keys().cloned().collect::<Vec<_>>() {
                        self.remove_workload_route(&node, &mut cfg, &host, caller, now)?;
                    }
                }
                lock(&self.kernel)?
                    .propose(
                        vec![crate::desired_store::EntryChange::Remove(entry.id.clone())],
                        now,
                    )
                    .map_err(|_| internal())?;
                if let Some(runner) = &self.functions {
                    runner.forget(&cfg.name);
                }
                json!({"removed":true})
            }
            "service_reconfigure" => self.switch_runtime(&node, target, args, now)?,
            _ => {
                return Err(service_refused(
                    "this verb is unavailable for Firecracker workloads",
                ));
            }
        };
        Ok(Some(answer))
    }

    fn create_workload_app(
        &self,
        args: &Value,
        content: &TemplateContent,
        entries: &[arca_kernel::desired::Entry],
        now: u64,
    ) -> Result<ServiceConfig, CallError> {
        let name = service_name(args)?;
        if instance_name_taken(entries, None, &name) {
            return Err(name_taken("service", &name));
        }
        let template = service_update::template_at(&content.template, args.get("digest"))?;
        let app = content
            .workload_app(&template)
            .map_err(service_template_error)?;
        let mut cfg = base(&name, &template.name, now)?;
        cfg.ports.clone_from(&template.ports);
        cfg.health.clone_from(&template.health);
        cfg.data.clone_from(&template.data);
        cfg.limits.clone_from(&template.limits);
        cfg.connector.clone_from(&template.connector);
        cfg.source = service::source(&template).map_err(service_template_error)?;
        let mut kernel = lock(&self.kernel)?;
        gate(&mut kernel, self.verb, args)?;
        let id = cfg.entry_id();
        let dir = self.cfg.state_dir.join("secrets");
        for (key, prefix) in &template.generate {
            secret_dir(&self.cfg, &id)?;
            service::generate_secret(&dir, &id, key, prefix).map_err(service_template_error)?;
        }
        // A registered app wakes on its first request. Explicit start also
        // supports apps without an HTTP route, such as connector workloads.
        cfg.start = args["start"] != false;
        cfg.workload_app = Some(app);
        put(&mut kernel, &cfg, now)?;
        Ok(cfg)
    }

    fn switch_runtime(
        &self,
        node: &Workloads,
        target: Option<&(arca_kernel::desired::Entry, ServiceConfig)>,
        args: &Value,
        now: u64,
    ) -> Result<Value, CallError> {
        let (entry, cfg) = target.ok_or_else(|| service_not_found("unknown workload"))?;
        let runtime: Runtime = serde_json::from_value(args["runtime"].clone())
            .map_err(|_| CallError::Invalid("runtime is required".into()))?;
        if cfg.runtime == runtime {
            return Ok(runtime_result(cfg, runtime, false));
        }
        let mut updated = cfg.clone();
        if !cfg.workload_routes.is_empty()
            || !cfg.links.is_empty()
            || !cfg.incoming.is_empty()
            || cfg.published.is_some()
            || cfg.adopted
            || cfg.vm.is_some()
            || cfg.backend.is_some()
            || cfg.function.is_some()
            || cfg
                .edge
                .as_ref()
                .is_some_and(|edge| !edge.routes.is_empty())
        {
            return Err(service_refused(
                "runtime change needs an unlinked app with no active routes or publication",
            ));
        }
        // Retain the owned Incus instance and its original volume. Switching
        // back uses the same UUID and source rather than creating a replacement.
        let socket = incus_socket(&self.cfg, self.verb)?;
        self.live_owned(entry, cfg)?;
        let state = UnixIncus::new(socket)
            .get(&format!(
                "/1.0/instances/{}/state?project={}",
                cfg.instance, cfg.project
            ))
            .map_err(|_| service_refused("the retained Incus instance could not be read"))?;
        if state["status"] != "Stopped" {
            return Err(service_refused(
                "stop the retained Incus instance before switching runtimes",
            ));
        }
        gate(&mut *lock(&self.kernel)?, self.verb, args)?;
        if runtime == Runtime::Firecracker {
            let content = service::load_template_content(
                &self.cfg.state_dir.join("templates"),
                &cfg.template,
            )
            .map_err(service_template_error)?;
            if args["runtimeTemplateDigest"].as_str() != content.digest.as_deref() {
                return Err(template_not_the_one_stated(&cfg.template));
            }
            let mut app = content
                .workload_app(&content.template)
                .map_err(service_template_error)?;
            let server = cfg.source["server"]
                .as_str()
                .and_then(|server| server.strip_prefix("https://"))
                .ok_or_else(internal)?;
            let alias = cfg.source["alias"].as_str().ok_or_else(internal)?;
            app.image = format!("{server}/{alias}");
            if !service::image_by_digest(&app.image) {
                return Err(service_refused(
                    "the existing image is not pinned by digest",
                ));
            }
            updated.workload_app = Some(app);
        } else {
            updated.start = false;
            put(&mut *lock(&self.kernel)?, &updated, now)?;
            node.sync();
            node.stop_app(&entry.id.0).map_err(service_refused)?;
            updated.workload_app = None;
        }
        updated.start = false;
        updated.runtime = runtime;
        put(&mut *lock(&self.kernel)?, &updated, now)?;
        node.sync();
        Ok(runtime_result(cfg, runtime, true))
    }

    fn workload_routes(
        &self,
        node: &Workloads,
        records: &[(arca_kernel::desired::Entry, ServiceConfig)],
        target: Option<&(arca_kernel::desired::Entry, ServiceConfig)>,
        args: &Value,
        caller: &Caller,
        now: u64,
    ) -> Result<Value, CallError> {
        if self.verb == "route_list" {
            return Ok(
                json!({"edge":edge_row(node), "routes": workload_route_rows(node, records)}),
            );
        }
        let host = args["hostname"]
            .as_str()
            .map(str::to_ascii_lowercase)
            .filter(|host| crate::route::hostname_ok(host))
            .ok_or_else(|| CallError::Invalid("invalid route hostname".into()))?;
        let previous = records
            .iter()
            .find(|(_, cfg)| cfg.workload_routes.contains_key(&host));
        if self.verb == "route_remove" {
            return match previous {
                Some((_, cfg)) => {
                    self.remove_workload_route(node, &mut cfg.clone(), &host, caller, now)
                }
                None => Ok(
                    json!({"hostname":host, "url":format!("http://{host}/"), "removed":false,
                    "edge":edge_row(node), "applied":true, "reloaded":true}),
                ),
            };
        }
        let (_, cfg) = target
            .filter(|(_, cfg)| !cfg.runtime.is_incus())
            .ok_or_else(|| {
                service_refused(
                    "remove the Firecracker route before routing this hostname to Incus",
                )
            })?;
        if args["project"]
            .as_str()
            .is_some_and(|project| project != cfg.project)
        {
            return Err(service_refused("the project does not own this workload"));
        }
        if previous.is_some_and(|(_, previous)| previous.entry_id() != cfg.entry_id())
            || records
                .iter()
                .filter_map(|(_, record)| record.edge.as_ref())
                .filter_map(|edge| edge.find(&host))
                .any(|route| route.workload_id.is_none() || route.workload_id != cfg.id)
        {
            return Err(service_refused(
                "the hostname is already routed by another workload or edge",
            ));
        }
        let port = args["port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
            .ok_or_else(|| CallError::Invalid("invalid route port".into()))?;
        if cfg.function.is_none() && !cfg.ports.contains(&port) {
            return Err(service_refused("the app does not declare the route port"));
        }
        if !node.supports(cfg.function.is_some()) {
            return Err(service_refused("the node has no pool for this workload"));
        }
        let path = args["pathPrefix"].as_str().unwrap_or("/");
        if !path.starts_with('/') || path.contains(['?', '#']) {
            return Err(CallError::Invalid("invalid path prefix".into()));
        }
        let reach = match args.get("reach") {
            None => Reach::Private,
            Some(value) => match value.as_str().and_then(Reach::parse) {
                Some(reach @ (Reach::Private | Reach::Public | Reach::Tailnet)) => reach,
                _ => {
                    return Err(CallError::Invalid(
                        "Firecracker reach must be private, public or tailnet".into(),
                    ));
                }
            },
        };
        let route = WorkloadRoute {
            port,
            path_prefix: path.into(),
            reach,
        };
        let mut cfg = cfg.clone();
        let prior = cfg.workload_routes.insert(host.clone(), route.clone());
        let mut reply = route_row(node, &host, &cfg, &route);
        let paired =
            reach != Reach::Private || prior.is_some_and(|prior| prior.reach != Reach::Private);
        if paired {
            let entries = lock(&self.kernel)?.entries().to_vec();
            let (_, edge) =
                service_routes::edge_of(&entries).ok_or_else(service_routes::no_edge)?;
            if reach == Reach::Tailnet
                && edge
                    .edge
                    .as_ref()
                    .and_then(crate::route::EdgeRecord::tailnet)
                    .is_none()
            {
                return Err(service_refused(
                    "configure the edge's embedded tailnet before adding a tailnet route",
                ));
            }
            let upstream = if reach == Reach::Private {
                None
            } else {
                let address = node.edge_upstream(&edge).map_err(service_refused)?;
                Some(Route {
                    hostname: host.clone(),
                    instance: cfg.instance.clone(),
                    project: cfg.project.clone(),
                    workspace_id: None,
                    workload_id: Some(cfg.id.clone().ok_or_else(internal)?),
                    address: *address.ip(),
                    port: address.port(),
                    reach,
                    group: None,
                    peer_upstreams: Vec::new(),
                })
            };
            let change = WorkloadRouteChange {
                config: &cfg,
                upstream,
            };
            let applied = self.call_routes(args, caller, &entries, now, Some(change));
            node.sync();
            copy_edge_result(&mut reply, applied?);
        } else {
            if crate::route::adopt_unmanaged_dns(args).map_err(CallError::Invalid)? {
                return Err(CallError::Invalid(
                    "DNS adoption requires a public edge route".into(),
                ));
            }
            self.save_private_workload_route(node, &cfg, &mut reply, now)?;
        }
        Ok(reply)
    }

    fn remove_workload_route(
        &self,
        node: &Workloads,
        cfg: &mut ServiceConfig,
        host: &str,
        caller: &Caller,
        now: u64,
    ) -> Result<Value, CallError> {
        let route = cfg
            .workload_routes
            .remove(host)
            .expect("existing workload route");
        let mut reply = route_row(node, host, cfg, &route);
        reply["removed"] = json!(true);
        let entries = lock(&self.kernel)?.entries().to_vec();
        let paired = service_routes::edge_of(&entries).is_some_and(|(_, edge)| {
            edge.edge
                .as_ref()
                .and_then(|edge| edge.find(host))
                .is_some_and(|route| route.workload_id.is_some() && route.workload_id == cfg.id)
        });
        if paired {
            let change = WorkloadRouteChange {
                config: cfg,
                upstream: None,
            };
            let applied = self.call_routes(
                &json!({"hostname":host}),
                caller,
                &entries,
                now,
                Some(change),
            );
            node.sync();
            copy_edge_result(&mut reply, applied?);
        } else {
            self.save_private_workload_route(node, cfg, &mut reply, now)?;
        }
        Ok(reply)
    }

    fn save_private_workload_route(
        &self,
        node: &Workloads,
        cfg: &ServiceConfig,
        reply: &mut Value,
        now: u64,
    ) -> Result<(), CallError> {
        put(&mut *lock(&self.kernel)?, cfg, now)?;
        node.sync();
        reply["edge"] = edge_row(node);
        reply["applied"] = json!(true);
        reply["reloaded"] = json!(true);
        Ok(())
    }
}

fn copy_edge_result(reply: &mut Value, applied: Value) {
    for field in [
        "edge",
        "applied",
        "reloaded",
        "note",
        "cloudflareSynced",
        "cloudflareNote",
    ] {
        if let Some(value) = applied.get(field) {
            reply[field] = value.clone();
        }
    }
}

pub(super) fn workload_route_rows(
    node: &Workloads,
    records: &[(arca_kernel::desired::Entry, ServiceConfig)],
) -> Vec<Value> {
    let mut rows: Vec<_> = records
        .iter()
        .filter(|(_, cfg)| !cfg.runtime.is_incus())
        .flat_map(|(_, cfg)| {
            cfg.workload_routes
                .iter()
                .map(move |(host, route)| route_row(node, host, cfg, route))
        })
        .collect();
    rows.sort_by(|a, b| a["hostname"].as_str().cmp(&b["hostname"].as_str()));
    rows
}

#[cfg(test)]
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod test_passkey;

#[cfg(test)]
mod tests {
    use super::*;
    use arca_approval::{
        ARCA_NAMESPACE, ApprovalVerifier, FileNonces, FileSignCounts, OwnerKeys, PasskeyVerifier,
        SshSigVerifier, parse_passkeys,
    };
    use arca_kernel::identity::NodeKey;
    use arca_reconcile::PluginSet;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn firecracker_service_create_requires_and_spends_a_passkey_approved_grant() {
        const NOW: u64 = 1_793_361_600_000;
        let scratch = Scratch(
            std::env::temp_dir().join(format!("arca-app-approval-{}", fresh_nonce().unwrap())),
        );
        let dir = &scratch.0;
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        let templates = dir.join("templates");
        fs::create_dir(&templates).unwrap();
        fs::write(
            templates.join("workit.json"),
            include_str!("../../../templates/workit.json"),
        )
        .unwrap();
        fs::set_permissions(&templates, fs::Permissions::from_mode(0o700)).unwrap();
        let cfg = Arc::new(serde_json::from_value::<NodeConfig>(json!({
            "stateDir": dir, "kernel": {"projects": [], "droiddProjects": []},
            "listen": {"unix": dir.join("arca.sock")}, "tokens": {"hashDir": dir.join("tokens")},
            "workloads": {"listen": "127.0.0.1:8088", "app": {"name": "apps", "settings": {
                "subnet": "10.218.0.0/28", "uidRange": 21, "dns": ["1.1.1.1"], "egress": ["1.1.1.1"],
                "kernel": "vmlinux", "supervisor": "workload.ext4", "scratch": "empty.ext4",
                "helper": ["sh", "-c", "case $1 in cx-net-up) ;; list) echo '[]';; *) exit 1;; esac", "helper"],
                "maxInstances": 2
            }}}
        })).unwrap());
        let key = test_passkey::SoftPasskey::from_seed(1);
        let lines = parse_passkeys(key.line(ARCA_NAMESPACE).as_bytes()).unwrap();
        let counts = FileSignCounts::open(&dir.join("passkey-counts")).unwrap();
        let verifier = ApprovalVerifier::new(
            "node".into(),
            OwnerKeys::new(
                SshSigVerifier::new(vec![]),
                PasskeyVerifier::new(lines, counts),
            ),
            FileNonces::open(&dir.join("nonces")).unwrap(),
        );
        let mut plugins = PluginSet::new();
        plugins.add::<service::Service>().unwrap();
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                dir,
                NodeKey::load_or_create(&dir.join("node.key")).unwrap(),
                plugins,
                verifier,
                "node".into(),
                None,
                |_| Ok(Box::new(NoIncusProvider)),
                NOW,
            )
            .unwrap(),
        ));
        let workloads = Workloads::open(&cfg, &kernel, tokio::runtime::Handle::current()).unwrap();
        kernel.lock().unwrap().workloads = workloads;
        let handlers = service_handlers(kernel.clone(), Arc::new(|| NOW), cfg.clone());
        let (_, create) = handlers
            .iter()
            .find(|(verb, _)| *verb == "service_create")
            .unwrap();
        let caller = Caller {
            token_id: "operator".into(),
            scope: Scope::Operator,
            tools: None,
            limits: Default::default(),
        };
        let args =
            json!({"name":"workit", "template":"workit", "runtime":"firecracker", "start":false});
        assert!(matches!(
            create.call(args.clone(), &caller).unwrap_err(),
            CallError::Refused { code, .. } if code == "NotApproved"
        ));
        let mut unknown = args.clone();
        unknown["bogus"] = json!(true);
        unknown["approval"] = json!("grant");
        assert!(
            matches!(create.call(unknown, &caller), Err(CallError::Invalid(message)) if message.contains("bogus"))
        );
        for approval in [
            json!(null),
            json!(true),
            json!(""),
            json!("é".repeat(16_385)),
        ] {
            let mut invalid = args.clone();
            invalid["approval"] = approval;
            assert!(
                matches!(create.call(invalid, &caller), Err(CallError::Invalid(message)) if message.contains("approval"))
            );
        }
        let approved = {
            let mut kernel = kernel.lock().unwrap();
            assert!(service_entries(kernel.entries()).is_empty());
            let bound = bind_app_create(&cfg, kernel.entries(), &args)
                .unwrap()
                .unwrap();
            let proposal = kernel
                .propose_action(ActionKind::ServiceCreate, bound, NOW, None)
                .unwrap();
            let statement = action_statement(
                "node",
                &proposal.id,
                "service_create",
                &proposal.args_digest,
                NOW,
                &fresh_nonce().unwrap(),
            )
            .unwrap();
            let assertion = key.assert(&test_passkey::Assert::over(
                ARCA_NAMESPACE,
                statement.as_bytes(),
            ));
            let approval = test_passkey::passkey_approval(&statement, &assertion);
            approve_action(
                &mut kernel,
                &json!({"plan": proposal.id, "approval": approval}),
                NOW,
            )
            .unwrap()
        };
        let executor = ActionExecutor::new(handlers);
        let service = executor
            .run_as(
                &approved.action,
                &approved.args,
                &approved.grant,
                APPROVED_CALLER,
            )
            .unwrap();
        assert_eq!(service["runtime"], "firecracker");
        assert_eq!(service["state"], "stopped");
        let kernel = kernel.lock().unwrap();
        assert!(kernel.action_grant_id(&approved.grant).is_none());
        let entries = service_entries(kernel.entries());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1.name, "workit");
        assert!(!entries[0].1.start);
    }
}
