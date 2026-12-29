//! Service verbs for the Firecracker workspace backend on a node without Incus.
use super::*;
use crate::service::{self, ServiceConfig};
use crate::workspace;
use arca_kernel::desired::Entry;

pub(super) fn is_create(node: &NodeConfig, args: &Value) -> bool {
    node.incus.is_none()
        && node.kernel.workspace_microvm.is_some()
        && matches!(
            args["template"].as_str(),
            Some(workspace::TEMPLATE | workspace::IMPORTED)
        )
}

pub(super) fn prepare_create(
    node: &NodeConfig,
    entries: &[Entry],
    args: &Value,
    now: u64,
) -> Result<(Value, ServiceConfig, tenants::TenantScope), CallError> {
    let scope = tenants::tenant_arg(node, args, entries)?.ok_or_else(|| {
        CallError::Invalid("tenant: a Firecracker workspace needs a tenant".into())
    })?;
    for key in [
        "registry",
        "bridge",
        "mac",
        "kernelAccess",
        "privatePort",
        "destinations",
        "rawLxc",
        "digest",
    ] {
        if args.get(key).is_some() {
            return Err(CallError::Invalid(format!(
                "{key} is unavailable for a Firecracker workspace"
            )));
        }
    }
    if args
        .get("runtime")
        .is_some_and(|runtime| runtime != "firecracker")
    {
        return Err(workspace::refused("the workspace needs Firecracker"));
    }
    workspace::runner(node)?;
    let name = service_name(args)?;
    let id = service::entry_id(Some(&scope.id), &name);
    if entries.iter().any(|entry| entry.id.0 == id) {
        return Err(service_exists(&name));
    }
    if instance_name_taken(entries, Some(&scope.id), &name) {
        return Err(name_taken("service", &name));
    }
    let imported = args["template"] == workspace::IMPORTED;
    let content = if imported {
        if args.get("start").is_some_and(|v| !v.is_boolean()) {
            return Err(CallError::Invalid("start must be a boolean".into()));
        }
        if node
            .kernel
            .workspace_microvm
            .as_ref()
            .and_then(|w| w.tenant.as_ref())
            .is_some_and(|tenant| tenant != &scope.id)
        {
            return Err(workspace::refused(
                "Firecracker is unavailable for this tenant",
            ));
        }
        service::TemplateContent::imported()
    } else {
        service::load_template_content(&node.state_dir.join("templates"), workspace::TEMPLATE)
            .map_err(service_template_error)?
    };
    let template = &content.template;
    if !template.is_vm()
        || template.lan.is_some()
        || template.publishable
        || template.kernel_access.is_some()
    {
        return Err(workspace::refused(
            "the workspace requires a tenant VM template",
        ));
    }
    let digest = content.bound().map_err(service_template_error)?;
    let image = service::template_image(template);
    for (field, value) in [("image", image.as_str()), ("templateDigest", digest)] {
        if args
            .get(field)
            .is_some_and(|given| given.as_str() != Some(value))
        {
            return Err(template_not_the_one_stated(&template.name));
        }
    }
    let (_, gateway) = tenants::network(node)?;
    let ipv4 = tenants::free_address(&scope, &service_used(&[], &[], entries))?;
    let place = VmPlace::Managed { ipv4, gateway };
    let mut config = vm_service_config(
        &name,
        &content,
        args.get("settings"),
        place,
        String::new(),
        now,
    )?;
    if imported {
        workspace::configure_imported(node, &mut config)?;
    } else {
        config.backend = Some(
            workspace::select(node, Some(&scope.id), &config).ok_or_else(|| {
                workspace::refused(
                    "the Firecracker workspace is not enabled for this tenant and reach",
                )
            })?,
        );
    }
    config.bridge.clear();
    config.start &= args["start"] != false;
    config.autostart &= args["start"] != false;
    if let Some(refusal) = tenants::workspace_caps_refusal(&scope, entries, &config) {
        return Err(refusal);
    }
    let mut bound = args.clone();
    bound["runtime"] = json!("firecracker");
    bound["image"] = json!(image);
    bound["templateDigest"] = json!(digest);
    Ok((bound, config, scope))
}

pub(super) fn matches(config: &ServiceConfig, scope: Option<&tenants::TenantScope>) -> bool {
    config.backend.is_some()
        && config.tenant.as_ref().map(|tenant| tenant.id.as_str())
            == scope.map(|scope| scope.id.as_str())
        && scope.is_none_or(|scope| scope.project == config.project)
}

pub(super) fn remove_storage_and_secrets(
    node: &NodeConfig,
    kernel: &Mutex<Kernel>,
    config: &ServiceConfig,
    now: u64,
) -> Result<(), CallError> {
    let id = config.entry_id();
    let mut removing = config.clone();
    removing.start = false;
    removing.removing = true;
    {
        let mut kernel = lock(kernel)?;
        let outcomes = kernel
            .propose(vec![service_wiring::change(&removing)?], now)
            .map_err(|_| internal())?;
        if service_wiring::failed_for(&outcomes, &[&id]) || kernel.desired_disk_differs() {
            return Err(service_refused(
                "the workspace removal could not be recorded",
            ));
        }
    }
    workspace::remove(node, config)?;
    match std::fs::remove_dir_all(node.state_dir.join("secrets").join(&id)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(service_refused(
                "the workspace secrets could not be removed",
            ));
        }
    }
    Ok(())
}

pub(super) fn remove(
    node: &NodeConfig,
    kernel: &Mutex<Kernel>,
    config: &ServiceConfig,
    now: u64,
) -> Result<(), CallError> {
    remove_storage_and_secrets(node, kernel, config, now)?;
    let id = config.entry_id();
    let outcomes = lock(kernel)?
        .propose(
            vec![crate::desired_store::EntryChange::Remove(EntryId(
                id.clone(),
            ))],
            now,
        )
        .map_err(|_| internal())?;
    if service_wiring::failed_for(&outcomes, &[&id]) {
        return Err(service_refused("the workspace record could not be removed"));
    }
    Ok(())
}

impl ServiceHandler {
    pub(super) fn workspace_call(
        &self,
        args: &Value,
        caller: &Caller,
    ) -> Result<Option<Value>, CallError> {
        if self.verb == "service_create"
            && args["template"] == workspace::IMPORTED
            && !is_create(&self.cfg, args)
        {
            return Err(workspace::refused(
                "imported VMs need a standalone Firecracker node",
            ));
        }
        if self.cfg.incus.is_some() {
            return Ok(None);
        }
        if self.verb == "service_list"
            && self.cfg.kernel.workspace_microvm.is_some()
            && lock(&self.kernel)?.workloads.is_none()
        {
            workload_handlers::caller_allowed(self.verb, args, caller)?;
            let entries = lock(&self.kernel)?.entries().to_vec();
            let scope = tenants::tenant_arg(&self.cfg, args, &entries)?;
            let mut services = Vec::new();
            for (entry, cfg) in service_entries(&entries) {
                if matches(&cfg, scope.as_ref()) {
                    let live = workspace::live(&self.cfg, &cfg)?;
                    services.push(lock(&self.kernel)?.service_view(&entry.id, &cfg, Some(&live)));
                }
            }
            services.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            return Ok(Some(json!({"services":services})));
        }
        let now = (self.clock)();
        if self.verb == "service_create" && is_create(&self.cfg, args) {
            workload_handlers::caller_allowed(self.verb, args, caller)?;
            let write = self.writes.lock().map_err(|_| internal())?;
            let entries = lock(&self.kernel)?.entries().to_vec();
            let (bound, mut config, scope) = prepare_create(&self.cfg, &entries, args, now)?;
            if args.get("approval").is_some() {
                if bound != *args {
                    return Err(template_not_bound(&config.template));
                }
                workload_handlers::gate(&mut *lock(&self.kernel)?, self.verb, args)?;
            } else {
                crate::lifecycle::require_tenant_tool(caller, self.verb)?;
            }
            let id = service::entry_id(Some(&scope.id), &config.name);
            let deploy = tenants::open_deploy(&self.cfg, Some(&scope), args, caller, &id, now)?;
            self.place_in_tenant(&mut config, Some(&scope), &entries, deploy);
            workspace::bind_storage(&self.cfg, &mut config)?;
            let entry = service_entry(
                &id,
                "arca.service",
                serde_json::to_value(&config).map_err(|_| internal())?,
            );
            let made = self.settle_workspace_create(
                vec![crate::desired_store::EntryChange::Put(entry)],
                &config,
                now,
                write,
            )?;
            return Ok(Some(made));
        }
        if !matches!(
            self.verb,
            "service_status"
                | "service_logs"
                | "service_secret_set"
                | "service_remove"
                | "service_update"
        ) {
            return Ok(None);
        }
        let target = || -> Result<Option<(Entry, ServiceConfig)>, CallError> {
            let kernel = lock(&self.kernel)?;
            let scope = tenants::tenant_arg(&self.cfg, args, kernel.entries())?;
            Ok(service_entries(kernel.entries())
                .into_iter()
                .find(|(_, config)| {
                    args["name"].as_str() == Some(&config.name) && matches(config, scope.as_ref())
                }))
        };
        let Some((mut entry, mut cfg)) = target()? else {
            return Ok(None);
        };
        workload_handlers::caller_allowed(self.verb, args, caller)?;
        if matches!(self.verb, "service_update" | "service_secret_set") {
            if matches!(cfg.backend, Some(service::ServiceBackend::Imported { .. })) {
                return Err(workspace::refused(
                    "imported VMs are managed inside the guest",
                ));
            }
            cfg.ensure_not_removing().map_err(service_refused)?;
        }
        if self.verb == "service_update" {
            if args.get("updateNow").is_none() {
                return Err(workspace::refused(
                    "Firecracker workspaces take updates from the Automagik server lane; use updateNow",
                ));
            }
            return self.call_update(args, &[entry], false).map(Some);
        }
        let _write = if matches!(self.verb, "service_secret_set" | "service_remove") {
            let write = self.writes.lock().map_err(|_| internal())?;
            (entry, cfg) = target()?
                .filter(|(_, current)| current.id == cfg.id)
                .ok_or_else(|| service_not_found("the workspace record changed"))?;
            Some(write)
        } else {
            None
        };
        let answer = match self.verb {
            "service_status" => {
                let live = workspace::status(&self.cfg, &cfg)?;
                let mut view = lock(&self.kernel)?.service_view(&entry.id, &cfg, Some(&live));
                if let Some(settings) = cfg.display_settings() {
                    view["settings"] = settings;
                }
                if let Some(release) = live.get("runningRelease") {
                    view["runningRelease"] = release.clone();
                }
                if let Some(update) = service_update(&self.cfg, &mut BTreeMap::new(), &cfg) {
                    view["update"] = update;
                }
                view
            }
            "service_logs" => {
                let text = workspace::log_text(&self.cfg, &cfg)?;
                let secrets = service_secret_values(&self.cfg.state_dir.join("secrets"));
                let lines = service::log_tail(
                    &text,
                    &secrets,
                    false,
                    args["lines"].as_u64().unwrap_or(50) as usize,
                );
                json!({ "lines": lines, "source": "console" })
            }
            "service_secret_set" => self.call_wiring(args, caller, &[entry], now, false)?,
            "service_remove" => {
                cold_move::refuse_moving(&self.cfg.state_dir, &cfg)?;
                workload_handlers::gate(&mut *lock(&self.kernel)?, self.verb, args)?;
                remove(&self.cfg, &self.kernel, &cfg, now)?;
                json!({ "removed": true })
            }
            _ => unreachable!(),
        };
        Ok(Some(answer))
    }
}
