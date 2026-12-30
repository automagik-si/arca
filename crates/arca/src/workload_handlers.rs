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

pub(super) fn in_scope(config: &ServiceConfig, tenant: Option<&str>) -> bool {
    config.runtime == Runtime::Firecracker
        && config.tenant.as_ref().map(|scope| scope.id.as_str()) == tenant
}

pub(super) fn workload_target<'a>(
    records: &'a [(arca_kernel::desired::Entry, ServiceConfig)],
    args: &Value,
) -> Option<&'a (arca_kernel::desired::Entry, ServiceConfig)> {
    let tenant = match args.get("tenant") {
        Some(value) => Some(value.as_str()?),
        None => None,
    };
    let name = names(args)?;
    records
        .iter()
        .find(|(_, cfg)| cfg.name == name && in_scope(cfg, tenant))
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
    let needs_app = requested == Some("firecracker")
        || (cfg.incus.is_none()
            && cfg
                .workloads
                .as_ref()
                .is_some_and(|settings| settings.app.is_some()));
    match content {
        Ok(content) if needs_app || content.template.runtime == Runtime::Firecracker => {
            Ok(Some(content))
        }
        Err(err) if needs_app => Err(service_template_error(err)),
        _ => Ok(None),
    }
}

pub(super) fn bind_app_create(
    cfg: &NodeConfig,
    entries: &[arca_kernel::desired::Entry],
    args: &Value,
    now: u64,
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
    let scope = tenants::tenant_arg(cfg, args, entries)?;
    if scope.is_some() && node_only_looks(cfg) {
        return Err(only_looks());
    }
    let args = bind_app(args, &content)?;
    app_record(&args, &content, entries, scope.as_ref(), now)?;
    tenants::joinable_deploy(cfg, scope.as_ref(), &args, APPROVED_CALLER, now)?;
    Ok(Some(args))
}

/// The `service_create` options that only Incus gives a meaning.
pub(super) const INCUS_CREATE_ONLY: [&str; 8] = [
    "registry",
    "bridge",
    "mac",
    "kernelAccess",
    "privatePort",
    "destinations",
    "settings",
    "rawLxc",
];

fn bind_app(args: &Value, content: &TemplateContent) -> Result<Value, CallError> {
    for key in INCUS_CREATE_ONLY {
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

/// The `service_update` options that only an Incus container takes.
const INCUS_UPDATE_ONLY: [&str; 6] = [
    "eraseData",
    "noNewPrivileges",
    "follow",
    "updateNow",
    "settings",
    "fingerprint",
];

/// Resolve the approved settings and the diff from one read of the template. A normal
/// update keeps the old mounts and secrets. Reconfiguration keeps the old image and source.
pub(super) struct AppUpdate {
    updated: ServiceConfig,
    image: String,
    changes: Option<Value>,
    generate: Vec<(String, String)>,
}

impl AppUpdate {
    pub(super) fn bind(&self, cfg: &ServiceConfig, args: &Value) -> Result<Value, CallError> {
        let id = cfg.id.as_ref().ok_or_else(internal)?;
        let mut bound = args.clone();
        bound["workload"] = json!({"id":id,"image":self.image});
        if !cfg.ephemeral_mounts.is_empty() {
            bound["workload"]["ephemeralMounts"] = json!(cfg.ephemeral_mounts);
        }
        if let Some(changes) = &self.changes {
            bound["changes"] = changes.clone();
        }
        Ok(bound)
    }

    pub(super) fn check_binding(&self, cfg: &ServiceConfig, args: &Value) -> Result<(), String> {
        bound_to(args, cfg, &self.image)?;
        if args.get("workload").is_some() && self.bind(cfg, args).ok().as_ref() != Some(args) {
            return Err(
                "the app's ephemeral mounts or template settings changed. Propose the action again"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Refresh only environment variables that name a mount, keeping unrelated settings
/// and secret references out of the diff.
fn apply_mounts(
    updated: &mut ServiceConfig,
    template: &service::Template,
) -> Result<Value, CallError> {
    let mut changes = json!({});
    let app = updated.workload_app.as_mut().ok_or_else(internal)?;
    let mut environment = Vec::new();
    for key in app
        .env
        .keys()
        .chain(template.env.keys())
        .cloned()
        .collect::<BTreeSet<_>>()
    {
        let old = app.env.get(&key);
        let new = template.env.get(&key);
        if old == new {
            continue;
        }
        let was_mount = updated
            .ephemeral_mounts
            .iter()
            .any(|m| Some(&m.path) == old);
        let is_mount = template
            .ephemeral_mounts
            .iter()
            .any(|m| Some(&m.path) == new);
        if !was_mount && !is_mount {
            continue;
        }
        if let Some(path) = new {
            if !is_mount {
                return Err(service_refused(format!(
                    "the new value of {key} must name an ephemeral mount or be removed"
                )));
            }
            environment.push(json!({"key":key, "change":if old.is_some() {"changed"} else {"added"}, "value":path}));
            app.env.insert(key, path.clone());
        } else {
            environment.push(json!({"key":key, "change":"removed"}));
            app.env.remove(&key);
        }
    }
    if !environment.is_empty() {
        changes["environment"] = json!(environment);
    }
    if updated.ephemeral_mounts != template.ephemeral_mounts {
        changes["ephemeralMounts"] =
            json!({"from":updated.ephemeral_mounts,"to":template.ephemeral_mounts});
        updated
            .ephemeral_mounts
            .clone_from(&template.ephemeral_mounts);
    }
    updated
        .validate_ephemeral_mounts()
        .map_err(service_refused)?;
    Ok(changes)
}

fn secret_available(state_dir: &std::path::Path, entry_id: &str, key: &str) -> bool {
    service::secret_file(&state_dir.join("secrets"), entry_id, key)
        .is_some_and(|path| crate::cx::read_secret(&path).is_ok())
}

struct SecretSync {
    rows: Vec<Value>,
    generate: Vec<(String, String)>,
}

/// Sync template-declared secrets and optional secrets into a Firecracker app record, preserving
/// existing secret references and files, reporting only secret names (never values) in the diff,
/// and failing closed when a required non-optional secret is missing.
fn apply_secrets(
    state_dir: &std::path::Path,
    updated: &mut ServiceConfig,
    template: &service::Template,
) -> Result<SecretSync, CallError> {
    let entry_id = updated.entry_id();
    let app = updated.workload_app.as_mut().ok_or_else(internal)?;
    let old_secrets = app.secrets.clone();
    let old_optional = app.optional_secrets.clone();
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    let mut generate = Vec::new();

    for key in &template.secrets {
        if !seen.insert(key.as_str()) {
            continue;
        }
        let was_declared = old_secrets.iter().any(|name| name == key);
        let was_optional = old_optional.iter().any(|name| name == key);
        let is_optional = template.optional_secrets.iter().any(|name| name == key);
        let held = secret_available(state_dir, &entry_id, key);

        if !held {
            if let Some(prefix) = template.generate.get(key) {
                generate.push((key.clone(), prefix.clone()));
                rows.push(json!({"name": key, "change": "generated"}));
                continue;
            }
            if !is_optional && (!was_declared || was_optional || updated.start) {
                return Err(service_refused(format!(
                    "update service {}: required secret {key} is missing",
                    updated.name
                )));
            }
        }

        if !was_declared {
            rows.push(json!({"name": key, "change": "declared"}));
        } else if was_optional != is_optional {
            rows.push(json!({
                "name": key,
                "change": if is_optional { "optional" } else { "required" },
            }));
        }
    }

    let mut removed = BTreeSet::new();
    for key in &old_secrets {
        if !template.secrets.iter().any(|name| name == key) {
            removed.insert(key.clone());
        }
    }
    for key in updated.secret_refs.keys() {
        if !template.secrets.iter().any(|name| name == key) {
            removed.insert(key.clone());
        }
    }
    for key in removed {
        updated.secret_refs.remove(&key);
        rows.push(json!({"name": key, "change": "removed"}));
    }

    app.secrets.clone_from(&template.secrets);
    app.optional_secrets.clone_from(&template.optional_secrets);
    Ok(SecretSync { rows, generate })
}

fn apply_template(
    state_dir: &std::path::Path,
    updated: &mut ServiceConfig,
    template: &service::Template,
) -> Result<(Value, Vec<(String, String)>), CallError> {
    let mut changes = apply_mounts(updated, template)?;
    let secret_sync = apply_secrets(state_dir, updated, template)?;
    if !secret_sync.rows.is_empty() {
        changes["secrets"] = json!(secret_sync.rows);
    }
    Ok((changes, secret_sync.generate))
}

pub(super) fn app_update_target(
    state_dir: &std::path::Path,
    cfg: &ServiceConfig,
    args: &Value,
    reconfigure: bool,
) -> Result<AppUpdate, CallError> {
    for key in ["runtime", "runtimeTemplateDigest"] {
        if args.get(key).is_some() {
            return Err(CallError::Invalid(format!(
                "{key}: a runtime switch cannot be combined with an app update"
            )));
        }
    }
    cfg.ensure_not_removing().map_err(service_refused)?;
    let name = &cfg.name;
    if cfg.function.is_some() {
        return Err(service_refused(format!(
            "update service {name}: a Firecracker function is not updated in place; remove it and create it again with function_create and the new digest. Nothing was changed"
        )));
    }
    if cfg.workload_app.is_none() {
        return Err(service_refused(format!(
            "update service {name}: the Firecracker workload is not an app. Nothing was changed"
        )));
    }
    if let Some(key) = INCUS_UPDATE_ONLY
        .iter()
        .find(|key| args.get(**key).is_some())
    {
        return Err(CallError::Invalid(format!(
            "{key}: only an Incus container update takes it; a Firecracker app update takes name, digest, timeoutSeconds and withTemplate"
        )));
    }
    cfg.validate_ephemeral_mounts().map_err(service_refused)?;
    service_update::health_seconds(args)?;
    let with_template = reconfigure || args["withTemplate"] == true;
    if !with_template && args.get("changes").is_some() {
        return Err(CallError::Invalid(
            "changes: give withTemplate to apply template changes".into(),
        ));
    }
    let digest = if reconfigure {
        None
    } else {
        Some(args.get("digest").ok_or_else(|| {
            CallError::Invalid(
                "digest: a Firecracker app update needs its template image digest".into(),
            )
        })?)
    };
    let content = service::load_template_content(&state_dir.join("templates"), &cfg.template)
        .map_err(service_template_error)?;
    let at = service_update::template_at(&content.template, digest)?;
    content.workload_app(&at).map_err(service_template_error)?;
    let mut updated = cfg.clone();
    let app = updated.workload_app.as_mut().ok_or_else(internal)?;
    if !reconfigure {
        app.image = service::template_image(&at);
        updated.source = service::source(&at).map_err(service_template_error)?;
    }
    let image = app.image.clone();
    if !service::image_by_digest(&image) {
        return Err(service_refused(format!(
            "update service {}: the template's image is not pinned by digest. Nothing was changed",
            cfg.name
        )));
    }
    if !reconfigure
        && with_template
        && cfg
            .workload_app
            .as_ref()
            .is_some_and(|app| app.image == image)
    {
        return Err(service_refused(
            "withTemplate needs a new digest. Use service_reconfigure to apply template changes alone",
        ));
    }
    let (changes, generate) = if with_template {
        let (changes, generate) = apply_template(state_dir, &mut updated, &at)?;
        (Some(changes), generate)
    } else {
        (None, Vec::new())
    };
    Ok(AppUpdate {
        updated,
        image,
        changes,
        generate,
    })
}

#[cfg(test)]
thread_local! {
    /// A test's faults for this thread's [`put`]s, taken in order. `(after, kept)`: `after` more puts succeed, then the
    /// next one fails. A `kept` fault lets the kernel keep the record and then fails, as a reconcile or save failure
    /// after the signed document is kept does; the other fails before the kernel is asked.
    static PUT_FAULTS: std::cell::RefCell<std::collections::VecDeque<(u32, bool)>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

/// Arms `faults` for this thread's next [`put`]s, after any armed already.
#[cfg(test)]
fn put_faults(faults: &[(u32, bool)]) {
    PUT_FAULTS.with(|armed| armed.borrow_mut().extend(faults));
}

pub(super) fn put(kernel: &mut Kernel, config: &ServiceConfig, now: u64) -> Result<(), CallError> {
    #[cfg(test)]
    let fault = PUT_FAULTS.with(|armed| {
        let mut armed = armed.borrow_mut();
        let (after, kept) = armed.front_mut()?;
        if *after > 0 {
            *after -= 1;
            return None;
        }
        let kept = *kept;
        armed.pop_front();
        Some(kept)
    });
    #[cfg(test)]
    if fault == Some(false) {
        return Err(internal());
    }
    let id = config.entry_id();
    let entry = service_entry(
        &id,
        "arca.service",
        serde_json::to_value(config).map_err(|_| internal())?,
    );
    let outcomes = kernel
        .propose(vec![crate::desired_store::EntryChange::Put(entry)], now)
        .map_err(|_| internal())?;
    #[cfg(test)]
    if fault == Some(true) {
        return Err(service_refused("the workload record did not reconcile"));
    }
    if service_wiring::failed_for(&outcomes, &[id.as_str()]) {
        return Err(service_refused("the workload record did not reconcile"));
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// While set, every check on this thread of whether the desired state on disk is the kernel's says it is not, as a
    /// failed read of the document does.
    static DISK_DIFFERS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// When set, this thread's next update says so on the first sender once it holds the write gate, has its routes
    /// kept off and its old version stopped, then waits for the second to send or hang up before it starts the new one.
    static SWAP_PAUSE: std::cell::RefCell<Option<SwapPause>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// When set, this thread's next start, stop or removal of an app says so on the first sender once it holds the
    /// app's claim, before the write gate, then waits for the second to send or hang up.
    static CLAIMED_PAUSE: std::cell::RefCell<Option<SwapPause>> = const { std::cell::RefCell::new(None) };
}

/// Waits at a [`CLAIMED_PAUSE`] armed on this thread, if any.
#[cfg(test)]
fn claimed_pause() {
    if let Some((reached, go)) = CLAIMED_PAUSE.with(|pause| pause.borrow_mut().take()) {
        let _ = reached.send(());
        let _ = go.recv();
    }
}

/// The two ends of a [`SWAP_PAUSE`]: the update says it is reached on the first, and goes on once the second hears.
#[cfg(test)]
type SwapPause = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

/// Whether the desired state on disk may not be the kernel's, a read error included.
fn disk_differs(kernel: &Kernel) -> bool {
    #[cfg(test)]
    if DISK_DIFFERS.with(std::cell::Cell::get) {
        return true;
    }
    kernel.desired_disk_differs()
}

/// [`put`], then [`confirm_settled`].
fn put_settled(
    kernel: &mut Kernel,
    node: &Workloads,
    config: &ServiceConfig,
    now: u64,
    settle: impl FnOnce() -> std::io::Result<()>,
) -> Result<(), CallError> {
    put(kernel, config, now)?;
    confirm_settled(kernel, node, config, settle)
}

/// [`confirm_record`], then the app's route suppression marker is removed so its routes follow its record again: an
/// update keeps them off from before it changes anything until a write of the record is confirmed. A marker that cannot
/// be removed is an error too, and leaves the routes off.
fn confirm_settled(
    kernel: &Kernel,
    node: &Workloads,
    config: &ServiceConfig,
    settle: impl FnOnce() -> std::io::Result<()>,
) -> Result<(), CallError> {
    confirm_record(kernel, settle)?;
    node.unsuppress_routes(&config.entry_id())
        .map_err(service_refused)
}

/// Once the kernel holds a record and its document is on disk, `settle` journals it. A record not confirmed on disk, or
/// a `settle` that fails, is an error; neither touches the app's route suppression marker.
fn confirm_record(
    kernel: &Kernel,
    settle: impl FnOnce() -> std::io::Result<()>,
) -> Result<(), CallError> {
    if disk_differs(kernel) {
        return Err(service_refused(
            "the workload record could not be confirmed on disk",
        ));
    }
    settle().map_err(|_| service_refused("the update journal could not be written"))
}

/// [`put_settled`] for a start, stop or removal `verb`, run under the app's update claim ([`claim_app`]): once its
/// record is confirmed, an app whose routes are kept off, or whose update journal is not settled, gets an `end` line
/// saying so. That line is for readers of the journal and is written if it can be: the routes follow the marker, so a
/// journal that cannot be written, or holds a line that cannot be read, never holds up the app's recovery.
fn put_recovered(
    kernel: &mut Kernel,
    node: &Workloads,
    config: &ServiceConfig,
    verb: &str,
    now: u64,
) -> Result<(), CallError> {
    let id = config.entry_id();
    let state = node.state_dir();
    let settle = node.is_suppressed(&id)
        || service_update::journal_read(state)
            .is_none_or(|text| service_update::journal_text_unsettled(&text, &id, &config.name));
    put_settled(kernel, node, config, now, || {
        if settle {
            let written = service_update::Journal {
                path: state.join(service_update::SERVICE_UPDATES_FILE),
                id: format!("{id}-{now}-{verb}"),
                service: config.name.clone(),
                entry: Some(id.clone()),
                clock: Arc::new(move || now),
            }
            .line("end", true, json!({ "settledBy": verb }));
            if let Err(error) = written {
                eprintln!("arca: the service update journal could not be written: {error}");
            }
        }
        Ok(())
    })
}

/// An update whose `step` failed for `why` before it changed the app (`done` says so), and whose removal of the route
/// suppression marker it had written failed for `cleanup`: the old record and version are as they were, but the routes
/// stay off, whoever syncs and across a restart, until a confirmed start removes the marker. Journalled as a change.
fn routes_left_off(
    journal: &service_update::Journal,
    step: &str,
    why: &str,
    done: &str,
    cleanup: &str,
) -> CallError {
    journal.step(step, false, json!({ "why": why }));
    journal.step(
        "end",
        false,
        json!({ "rolledBack": false, "recordRestored": true, "routesRestored": false, "changedAnything": true }),
    );
    CallError::Refused {
        code: "rollback_failed".into(),
        message: format!(
            "{done}, but its routes could not be turned on again ({cleanup}); instance_start turns them on. service_status shows what is there"
        ),
    }
}

/// An update whose route suppression marker could not be written (`why`) before its rename, so the app was never
/// suppressed in memory, and whose cleanup of the marker could not be confirmed (`cleanup`): the old record and version
/// are as they were. `routes_live` is whether the router holds any of the app's routes after the sync that followed, and
/// `stopped` whether the app's record is stopped, which the router never routes. Journalled as a change, as a marker
/// left on disk would keep the routes off after a restart.
fn routes_left_as_they_were(
    journal: &service_update::Journal,
    why: &str,
    name: &str,
    cleanup: &str,
    routes_live: bool,
    stopped: bool,
) -> CallError {
    journal.step("suppress", false, json!({ "why": why }));
    journal.step(
        "end",
        false,
        json!({ "rolledBack": false, "recordRestored": true, "routesRestored": false, "routesLive": routes_live, "changedAnything": true }),
    );
    let state = if routes_live {
        format!(
            "the app was not stopped, and its routes are still live, but the removal of its route suppression marker could not be confirmed on disk ({cleanup}), so a restart may keep them off; instance_start confirms the record and turns them on"
        )
    } else if stopped {
        format!(
            "the app remains stopped and its routes are off, but the removal of its route suppression marker could not be confirmed on disk ({cleanup}); instance_start confirms the record and turns them on"
        )
    } else {
        format!(
            "the app was not stopped and has no live routes registered, but the removal of its route suppression marker could not be confirmed on disk ({cleanup}), so a restart may keep future routes off; instance_start confirms the record"
        )
    };
    CallError::Refused {
        code: "rollback_failed".into(),
        message: format!(
            "update service {name}: {why}. The old record and version are untouched: {state}. service_status shows what is there"
        ),
    }
}

/// The app `id`'s confirmed, settled record (`done` says which) whose route suppression marker could not be removed
/// (`why`): the removal may have unlinked it already, so it is written again, and the routes stay off across a restart
/// until a confirmed start or a later update removes it. A marker that cannot be written again is said: the routes are
/// off now, but a restart may let them back for the confirmed record, unless the app is `stopped`, which a restart never
/// routes.
fn keep_routes_off(
    node: &Workloads,
    journal: &service_update::Journal,
    id: &str,
    why: &str,
    done: &str,
    stopped: bool,
) -> CallError {
    let restored = node.suppress_routes(id);
    node.sync();
    match restored {
        Ok(()) => {
            journal.step(
                "routes",
                false,
                json!({ "why": why, "suppressedOnDisk": true }),
            );
            service_refused(format!(
                "{done}, but its routes could not be turned on again ({why}). They stay off, across a restart too, until instance_start confirms the record, or a later service_update settles; service_status shows what is there"
            ))
        }
        Err(restore) => {
            journal.step(
                "routes",
                false,
                json!({ "why": why, "suppressedOnDisk": false, "restoreWhy": restore }),
            );
            if stopped {
                // A restart never routes a stopped app, marker or not.
                return service_refused(format!(
                    "{done}, but its routes could not be turned on again ({why}), and their suppression could not be written on disk again ({restore}). The record stays stopped, so a restart does not expose its routes; instance_start confirms it. service_status shows what is there"
                ));
            }
            service_refused(format!(
                "{done}, but its routes could not be turned on again ({why}), and their suppression could not be written on disk again ({restore}). They are off now, but a restart may turn them on for the confirmed record; instance_start confirms it. service_status shows what is there"
            ))
        }
    }
}

/// The update claim of the app `config` on `node`, so a start, stop or removal never changes the app, nor lets its
/// routes back, while an update of it fetches, swaps or rolls back. Refused, with nothing changed, while one runs.
fn claim_app(node: &Workloads, config: &ServiceConfig) -> Result<service_update::Claim, CallError> {
    service_update::Claim::take(&service_update::claim_key_at(
        node.state_dir(),
        &config.entry_id(),
    ))
    .ok_or_else(|| {
        service_refused(format!(
            "another update of service {} is running: try again once it ends. Nothing was changed",
            config.name
        ))
    })
}

fn json_of(config: &ServiceConfig) -> Result<Value, CallError> {
    serde_json::to_value(config).map_err(|_| internal())
}

/// The state a Firecracker app keeps through an update, read under the write gate.
enum Mode {
    /// Started explicitly, with its old image built before anything was stopped, for a rollback that asks no registry.
    Pinned(Option<crate::workloads::Prepared>),
    /// Running for a request, or not running: idle, so its next request wakes it.
    Idle,
}

/// Checks the app and image an approved card bound (`workload`, which `action_propose` fills in) against the app the
/// call reaches now, `cfg`, moving to `image`: a card for an app removed and made again under the same name, or for an
/// image the template no longer names, is refused. A call with no card binds nothing.
fn bound_to(args: &Value, cfg: &ServiceConfig, image: &str) -> Result<(), String> {
    let Some(bound) = args.get("workload") else {
        return Ok(());
    };
    if cfg.id.is_none() || bound["id"].as_str() != cfg.id.as_deref() {
        return Err(
            "the card was proposed for a Firecracker app that was removed; another app has its name now. Nothing was changed and the approval was not used".into(),
        );
    }
    if bound["image"].as_str() != Some(image) {
        return Err(
            "the template names another image than the card bound. Nothing was changed and the approval was not used; propose the update again".into(),
        );
    }
    Ok(())
}

pub(super) fn base(name: &str, template: &str, now: u64) -> Result<ServiceConfig, CallError> {
    serde_json::from_value(json!({
        "id": service::fresh_id().map_err(|_| internal())?,
        "runtime": "firecracker",
        "name": name, "instance": name, "template": template,
        "ipv4": "", "ports": [], "created": now, "source": null,
        "pool": "", "project": arca_netproject::PROJECT, "bridge": "", "gateway": ""
    }))
    .map_err(|_| internal())
}

fn app_record(
    args: &Value,
    content: &TemplateContent,
    entries: &[arca_kernel::desired::Entry],
    scope: Option<&tenants::TenantScope>,
    now: u64,
) -> Result<ServiceConfig, CallError> {
    let name = service_name(args)?;
    let tenant = scope.map(|scope| scope.id.as_str());
    let id = service::entry_id(tenant, &name);
    if entries.iter().any(|entry| entry.id.0 == id) {
        return Err(service_exists(&name));
    }
    if instance_name_taken(entries, tenant, &name) {
        return Err(name_taken("service", &name));
    }
    let template = service_update::template_at(&content.template, args.get("digest"))?;
    let mut cfg = base(&name, &template.name, now)?;
    cfg.ports.clone_from(&template.ports);
    cfg.health.clone_from(&template.health);
    cfg.data.clone_from(&template.data);
    cfg.ephemeral_mounts.clone_from(&template.ephemeral_mounts);
    cfg.limits.clone_from(&template.limits);
    cfg.connector.clone_from(&template.connector);
    cfg.source = service::source(&template).map_err(service_template_error)?;
    cfg.start = args["start"] != false;
    cfg.autostart = template.autostart;
    cfg.workload_app = Some(
        content
            .workload_app(&template)
            .map_err(service_template_error)?,
    );
    cfg.validate_ephemeral_mounts().map_err(service_refused)?;
    if let Some(scope) = scope {
        cfg.project = scope.project.clone();
        cfg.instance = service::instance_name(tenant, &name);
        cfg.tenant = Some(service::TenantRef {
            id: scope.id.clone(),
            block: scope.config.block.clone(),
            front: None,
            deploy: None,
        });
        crate::workloads::volume(&cfg).map_err(service_refused)?;
        if let Some(refusal) = tenants::app_caps_refusal(scope, entries, &cfg) {
            return Err(refusal);
        }
    }
    Ok(cfg)
}

pub(super) fn gate(kernel: &mut Kernel, verb: &str, args: &Value) -> Result<(), CallError> {
    let approved = args["approval"]
        .as_str()
        .is_some_and(|grant| kernel.consume_action_grant(verb, args, grant));
    if approved {
        Ok(())
    } else {
        Err(import_not_approved())
    }
}

pub(crate) fn caller_allowed(verb: &str, args: &Value, caller: &Caller) -> Result<(), CallError> {
    let tenant = args["tenant"].as_str();
    if caller
        .limits
        .tenant
        .as_deref()
        .is_some_and(|bound| Some(bound) != tenant)
        || (tenant.is_none() && caller.limits.services.is_some())
        || !arca_api::verb(verb).is_some_and(|verb| caller.admits(verb))
    {
        return Err(CallError::Forbidden { verb: verb.into() });
    }
    let verb_spec = arca_api::verb(verb).expect("registered verb");
    if let Some(services) = &caller.limits.services
        && arca_api::limits::check(verb_spec, services, args).is_err()
    {
        return Err(CallError::Forbidden { verb: verb.into() });
    }
    let schema = (verb_spec.params)();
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
    if args.get("tenant").is_some() {
        return Err(CallError::Invalid(
            "runtime: tenant services cannot switch runtimes".into(),
        ));
    }
    let mut bound = args.clone();
    let name = service_name(args)?;
    let (_, record) = service_entries(entries)
        .into_iter()
        .find(|(_, cfg)| cfg.name == name && cfg.tenant.is_none())
        .ok_or_else(|| service_not_found("unknown service"))?;
    let mut next = record.clone();
    bound
        .as_object_mut()
        .ok_or_else(internal)?
        .remove("changes");
    if args["runtime"] == "firecracker" {
        if record.runtime == Runtime::Firecracker {
            return Err(CallError::Invalid(
                "runtime: the service already uses Firecracker. Omit runtime to reconfigure its mounts".into(),
            ));
        }
        let content =
            service::load_template_content(&cfg.state_dir.join("templates"), &record.template)
                .map_err(service_template_error)?;
        next.runtime = Runtime::Firecracker;
        next.workload_app = Some(
            content
                .workload_app(&content.template)
                .map_err(service_template_error)?,
        );
        next.ephemeral_mounts
            .clone_from(&content.template.ephemeral_mounts);
        next.validate_ephemeral_mounts().map_err(service_refused)?;
        bound["runtimeTemplateDigest"] = json!(content.bound().map_err(service_template_error)?);
    } else {
        next.ephemeral_mounts.clear();
    }
    if next.ephemeral_mounts != record.ephemeral_mounts {
        bound["changes"] =
            json!({"ephemeralMounts":{"from":record.ephemeral_mounts,"to":next.ephemeral_mounts}});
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
    let tenant = match args.get("tenant") {
        Some(value) => Some(value.as_str()?),
        None => None,
    };
    service_entries(kernel.entries())
        .into_iter()
        .find_map(|(_, cfg)| {
            (in_scope(&cfg, tenant)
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
    let Some((node, cfg)) = power_target(&*lock(kernel)?, args) else {
        return Ok(None);
    };
    let verb = action.as_str();
    caller_allowed(verb, args, caller)?;
    if action != ActionKind::InstanceStop {
        cfg.ensure_not_removing().map_err(service_refused)?;
    }
    // The app's claim first, then the write gate, in the order an update takes them: a call that arrives while an update
    // of the app fetches, swaps or rolls back is refused at once, never run once the update lets go.
    // The entry key is reused by an app made again under the name; its stable id is not.
    let claimed = (cfg.entry_id(), cfg.id.clone());
    let _claim = claim_app(&node, &cfg)?;
    node.check_stop(&claimed.0, action != ActionKind::InstanceStart)
        .map_err(service_refused)?;
    #[cfg(test)]
    claimed_pause();
    let writes = write_gate(kernel);
    let _write = writes.lock().map_err(|_| internal())?;
    let (node, mut cfg) = power_target(&*lock(kernel)?, args)
        .filter(|(_, cfg)| cfg.entry_id() == claimed.0 && cfg.id == claimed.1)
        .ok_or_else(|| {
            service_refused("the app changed during the request. Nothing was changed")
        })?;
    let kind = verb.strip_prefix("instance_").expect("instance action");
    if action != ActionKind::InstanceStop {
        cfg.ensure_not_removing().map_err(service_refused)?;
        node.app_pool_for(&cfg).map_err(service_refused)?;
    }
    if cfg.tenant.is_some() && args.get("approval").is_none() {
        crate::lifecycle::require_tenant_tool(caller, verb)?;
    }
    let mut restart = None;
    if action != ActionKind::InstanceStart {
        if cfg.tenant.is_none() || args.get("approval").is_some() {
            gate(&mut *lock(kernel)?, verb, args)?;
        }
        if action == ActionKind::InstanceStop {
            cfg.start = false;
            put_recovered(&mut *lock(kernel)?, &node, &cfg, verb, now)?;
            node.sync();
        } else {
            restart = Some(node.restart(&cfg.entry_id()));
        }
        node.stop_app(&cfg.entry_id()).map_err(service_refused)?;
    }
    if action != ActionKind::InstanceStop {
        node.start_app(cfg.clone()).map_err(service_refused)?;
        cfg.start = true;
        put_recovered(&mut *lock(kernel)?, &node, &cfg, verb, now)?;
        drop(restart);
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

pub(super) fn edge_row(node: &Workloads) -> Value {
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
    view["state"] = json!(node.app_state(cfg));
    if let Some(why) = node.start_refusal(cfg) {
        view["note"] = json!(format!("Arca does not start it now: {why}"));
    }
    if let Some(address) = node.app_address(&cfg.entry_id()) {
        view["ipv4"] = json!(address.to_string());
    }
    view
}

/// Removes one tenant app under the tenant handler's write gate. The claim
/// never waits for an update that is itself waiting for that gate.
pub(super) fn remove_tenant_app(
    kernel: &Mutex<Kernel>,
    cfg: &ServiceConfig,
    verb: &str,
    now: u64,
) -> Result<(), CallError> {
    let node = lock(kernel)?
        .workloads
        .clone()
        .ok_or_else(|| service_refused("the node has no Firecracker app pool"))?;
    let _claim = claim_app(&node, cfg)?;
    delete_tenant_app(kernel, &node, cfg.clone(), verb, now)
}

fn delete_tenant_app(
    kernel: &Mutex<Kernel>,
    node: &Arc<Workloads>,
    mut cfg: ServiceConfig,
    verb: &str,
    now: u64,
) -> Result<(), CallError> {
    park_app_for_removal(kernel, node, &mut cfg, verb, now)?;
    finish_app_removal(kernel, node, &cfg, now)
}

fn park_app_for_removal(
    kernel: &Mutex<Kernel>,
    node: &Arc<Workloads>,
    cfg: &mut ServiceConfig,
    verb: &str,
    now: u64,
) -> Result<(), CallError> {
    node.app_pool_for(cfg).map_err(service_refused)?;
    let id = cfg.entry_id();
    cfg.start = false;
    cfg.removing = true;
    put_recovered(&mut *lock(kernel)?, node, cfg, verb, now)?;
    node.sync();
    node.stop_app(&id).map_err(service_refused)
}

fn finish_app_removal(
    kernel: &Mutex<Kernel>,
    node: &Workloads,
    cfg: &ServiceConfig,
    now: u64,
) -> Result<(), CallError> {
    let id = cfg.entry_id();
    node.delete_app_volume(cfg).map_err(service_refused)?;
    match std::fs::remove_dir_all(node.state_dir().join("secrets").join(&id)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(service_refused("the workload secrets could not be removed")),
    }
    let outcomes = lock(kernel)?
        .propose(
            vec![crate::desired_store::EntryChange::Remove(EntryId(
                id.clone(),
            ))],
            now,
        )
        .map_err(|_| internal())?;
    if service_wiring::failed_for(&outcomes, &[&id]) {
        return Err(service_refused("the workload record could not be removed"));
    }
    Ok(())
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
        let tenant_app_verb = matches!(
            self.verb,
            "service_create"
                | "service_list"
                | "service_status"
                | "service_logs"
                | "service_secret_set"
                | "service_remove"
                | "service_update"
                | "service_connect"
                | "service_disconnect"
        );
        let mount_change = self.verb == "service_reconfigure" && args.get("runtime").is_none();
        if args.get("tenant").is_some() && !tenant_app_verb && !mount_change {
            return Ok(None);
        }
        let scope = if args.get("tenant").is_some() && (self.cfg.incus.is_none() || node.is_some())
        {
            tenants::tenant_arg(&self.cfg, args, &entries)?
        } else {
            None
        };
        let records = service_entries(&entries);
        let target = workload_target(&records, args);
        let runtime = target.is_some();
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
            "service_connect" | "service_disconnect"
                if self.cfg.incus.is_none() && scope.is_some() =>
            {
                return Err(service_refused(
                    "Firecracker tenant service links are unavailable",
                ));
            }
            "service_status" | "service_logs" | "service_secret_set" | "service_remove"
            | "service_update"
                if no_incus && scope.is_some() =>
            {
                true
            }
            _ => runtime,
        };
        if !chosen {
            return Ok(None);
        }
        caller_allowed(self.verb, args, caller)?;
        if scope.is_some()
            && node_only_looks(&self.cfg)
            && arca_api::verb(self.verb).is_some_and(|verb| verb.writes)
        {
            return Err(only_looks());
        }
        let node = node
            .ok_or_else(|| service_refused("the node has no Firecracker workload configuration"))?;
        let now = (self.clock)();
        if self.verb == "service_secret_set"
            && let Some((_, cfg)) = target
        {
            cfg.ensure_not_removing().map_err(service_refused)?;
        }
        // A removal binds the workload it looked up, app or function, before the write gate, and a removal of an app
        // takes the app's claim there, in the order an update takes them: one that arrives while an update of the app
        // swaps or rolls back is refused at once, never run once the update lets go.
        let early_claim = match target {
            Some((entry, cfg)) if self.verb == "service_remove" && !cfg.runtime.is_incus() => {
                let claim = match cfg.function {
                    None => Some(claim_app(&node, cfg)?),
                    Some(_) => None,
                };
                Some((
                    entry.id.clone(),
                    cfg.id.clone(),
                    cfg.function.is_some(),
                    claim,
                ))
            }
            _ => None,
        };
        #[cfg(test)]
        if early_claim.is_some() {
            claimed_pause();
        }
        // Serialize record mutations, including route ownership, against the Incus handlers.
        // An update takes the gate itself once its image is ready: a slow fetch never holds up other writes.
        let reconfigure_app = runtime && mount_change;
        let _write = if self.verb != "service_update"
            && !reconfigure_app
            && arca_api::verb(self.verb).is_some_and(|verb| verb.writes)
        {
            Some(self.writes.lock().map_err(|_| internal())?)
        } else {
            None
        };
        let latest = lock(&self.kernel)?.entries().to_vec();
        let scope = tenants::tenant_arg(&self.cfg, args, &latest)?;
        let records = service_entries(&latest);
        let target = workload_target(&records, args);
        if reconfigure_app && target.is_none() {
            return Err(service_not_found("unknown workload"));
        }
        if runtime
            && target.is_none()
            && names(args).is_some_and(|name| {
                records.iter().any(|(_, cfg)| {
                    cfg.name == name && cfg.tenant.is_none() && cfg.runtime.is_incus()
                })
            })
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
                if args.get("approval").is_some() && bound != *args {
                    return Err(template_not_bound(&content.template.name));
                }
                let mut cfg = app_record(args, &content, &latest, scope.as_ref(), now)?;
                cfg.workload_pool = Some(
                    node.app_pool_for(&cfg)
                        .map_err(service_refused)?
                        .name()
                        .into(),
                );
                let cfg =
                    self.create_workload_app(args, &content, cfg, scope.as_ref(), caller, now)?;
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
            "service_list" => {
                let mut views = Vec::new();
                for (entry, cfg) in &records {
                    if in_scope(cfg, scope.as_ref().map(|scope| scope.id.as_str()))
                        && cfg.function.is_none()
                    {
                        views.push(app_view(&node, cfg));
                    } else if workspace_services::matches(cfg, scope.as_ref()) {
                        let live = crate::workspace::live(&self.cfg, cfg)?;
                        views.push(lock(&self.kernel)?.service_view(&entry.id, cfg, Some(&live)));
                    }
                }
                views.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                json!({"services": views})
            }
            "service_status" => {
                let (_, cfg) = target.ok_or_else(|| service_not_found("unknown workload"))?;
                let mut view = app_view(&node, cfg);
                if view["state"] == "running"
                    && !node
                        .app_call(&cfg.entry_id(), arca_fc_agent::Request::Health {})
                        .is_ok_and(|(reply, _)| reply.ready == Some(true))
                {
                    // It may have begun to stop while it was asked.
                    let state = match node.app_state(cfg) {
                        "running" => "failed",
                        state => state,
                    };
                    view["state"] = json!(state);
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
                cfg.ensure_not_removing().map_err(service_refused)?;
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
                // Checked before the grant is spent: a workload removed and made again under the name, as an app or a
                // function, keeps the entry key, never the stable id. An app's removal holds the claim it took when it
                // looked the app up.
                let _claim = match early_claim {
                    Some((claimed, claimed_id, was_function, claim))
                        if claimed == entry.id
                            && claimed_id == cfg.id
                            && was_function == cfg.function.is_some() =>
                    {
                        claim
                    }
                    None if self.verb == "function_remove" => None,
                    _ => {
                        return Err(service_refused(
                            "the workload changed during the request. Nothing was changed",
                        ));
                    }
                };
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
                if cfg.tenant.is_some() {
                    delete_tenant_app(&self.kernel, &node, cfg, self.verb, now)?;
                    return Ok(Some(json!({"removed":true})));
                } else if cfg.function.is_some() {
                    let runner = self.runner()?;
                    if !runner.retire(&cfg.name, Duration::from_secs(150)) {
                        runner.restore(&cfg.name);
                        return Err(service_refused("the function run is still stopping"));
                    }
                } else {
                    park_app_for_removal(&self.kernel, &node, &mut cfg, self.verb, now)?;
                    for host in cfg.workload_routes.keys().cloned().collect::<Vec<_>>() {
                        self.remove_workload_route(&node, &mut cfg, &host, caller, now)?;
                    }
                    finish_app_removal(&self.kernel, &node, &cfg, now)?;
                    return Ok(Some(json!({"removed":true})));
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
            "service_reconfigure" if reconfigure_app => {
                self.update_workload_app(&node, target, args, now)?
            }
            "service_reconfigure" => {
                let target = target.or_else(|| {
                    records.iter().find(|(_, cfg)| {
                        cfg.tenant.is_none() && names(args) == Some(cfg.name.as_str())
                    })
                });
                self.switch_runtime(&node, target, args, now)?
            }
            "service_update" => self.update_workload_app(&node, target, args, now)?,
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
        mut cfg: ServiceConfig,
        scope: Option<&tenants::TenantScope>,
        caller: &Caller,
        now: u64,
    ) -> Result<ServiceConfig, CallError> {
        let mut kernel = lock(&self.kernel)?;
        if scope.is_some() && args.get("approval").is_none() {
            crate::lifecycle::require_tenant_tool(caller, self.verb)?;
        } else {
            gate(&mut kernel, self.verb, args)?;
        }
        let id = cfg.entry_id();
        let deploy = tenants::open_deploy(&self.cfg, scope, args, caller, &id, now)?;
        if let Some(tenant) = &mut cfg.tenant {
            tenant.deploy = deploy;
        }
        let dir = self.cfg.state_dir.join("secrets");
        for (key, prefix) in &content.template.generate {
            secret_dir(&self.cfg, &id)?;
            service::generate_secret(&dir, &id, key, prefix).map_err(service_template_error)?;
        }
        // A registered app wakes on its first request, or at once when its template sets autostart
        // (`Workloads::keep_apps`). Explicit start also supports apps without an HTTP route.
        put(&mut kernel, &cfg, now)?;
        Ok(cfg)
    }

    /// Apply an image update or an approved mount change using the same health check and rollback.
    /// The app keeps its id, data volume, secrets, routes, limits, ports and health.
    ///
    /// One update of a service runs at a time, and everything below, the same-digest answer included, reads the record
    /// the last update settled, never one an update in flight parked. The card binds the app by stable ID and the image
    /// it starts (`workload`): an app removed and made again under the name, or a template that now names another image,
    /// is refused before the owner's grant is spent.
    ///
    /// The new image is fetched and built while the old version still runs, and so is the old image of an app that runs
    /// pinned, so neither the new start nor a rollback asks the registry again once the old version is stopped: an image
    /// that cannot be had changes nothing. The record is then parked, the old version stopped, and the new one started
    /// from its built root and health-checked within the call's timeout. The app keeps the state it had:
    ///
    /// - stopped (`start` false): the record moves and nothing boots;
    /// - pinned (started explicitly): the new version runs pinned, and a rollback starts the old one pinned;
    /// - idle or woken by a request (not pinned): the new version boots once for its health check and is stopped again,
    ///   so the app is idle and its next request wakes the new version; a rollback leaves the old version idle.
    ///
    /// If the new version does not come up, the old record is put back and the app returned to its old state, and the
    /// answer says it was rolled back. Every step is journalled in the update journal, which holds no secret.
    fn update_workload_app(
        &self,
        node: &Arc<Workloads>,
        target: Option<&(arca_kernel::desired::Entry, ServiceConfig)>,
        args: &Value,
        now: u64,
    ) -> Result<Value, CallError> {
        let (entry, seen) = target.ok_or_else(|| service_not_found("unknown workload"))?;
        let name = seen.name.clone();
        let reconfigure = self.verb == "service_reconfigure";
        app_update_target(&self.cfg.state_dir, seen, args, reconfigure)?;
        let seconds = service_update::health_seconds(args)?;
        let said = |why: &str| service_refused(format!("update service {name}: {why}"));
        let _claim = service_update::Claim::take(&service_update::claim_key(&self.cfg, &entry.id))
            .ok_or_else(|| {
                said("another update of this service is running. Nothing was changed")
            })?;
        // Kept off before this update began: only a confirmed record lets them back, never this update's rollback.
        let was_suppressed = node.is_suppressed(&entry.id.0);
        // The record as the last update left it, read under the claim.
        let settled = self
            .held(&entry.id)?
            .filter(|held| !held.runtime.is_incus())
            .ok_or_else(|| said("the Firecracker app is gone. Nothing was changed"))?;
        let cfg = &settled;
        let plan = app_update_target(&self.cfg.state_dir, cfg, args, reconfigure)?;
        plan.check_binding(cfg, args).map_err(|why| said(&why))?;
        let AppUpdate {
            updated,
            image,
            changes,
            generate,
        } = plan;
        let digest = args["digest"]
            .as_str()
            .or_else(|| image.split_once('@').map(|(_, d)| d))
            .ok_or_else(internal)?
            .to_string();
        let result = |mut answer: Value| {
            if reconfigure {
                return json!({
                    "service":name, "reconfigured":answer["updated"], "restarted":answer["restarted"] == true,
                    "changes":changes, "message":answer["message"]
                });
            }
            if let Some(changes) = &changes {
                answer["changes"] = changes.clone();
            }
            answer
        };
        if cfg
            .workload_app
            .as_ref()
            .is_some_and(|app| app.image == image)
            && changes.as_ref().is_none_or(|diff| diff == &json!({}))
        {
            if was_suppressed || service_update::journal_unsettled(&self.cfg, &entry.id, &name) {
                return Err(said(
                    "an earlier update of this service did not settle, so it is not known to run this digest. Nothing was changed; service_status shows what runs",
                ));
            }
            // Nothing moves. An approved card's grant is spent all the same, as an Incus update spends it.
            if let Some(grant) = args["approval"].as_str() {
                let _ = lock(&self.kernel)?.consume_action_grant(self.verb, args, grant);
            }
            return Ok(result(json!({
                "updated": false, "service": name, "digest": digest,
                "message": if reconfigure {
                    "the service already matches its template; nothing was changed"
                } else {
                    "the service already runs this digest; nothing was changed"
                },
            })));
        }
        // Only a card moves the app, and a card always binds it (`workload`): a call that binds nothing is not
        // approved, whatever grant it carries, and spends none.
        if args.get("workload").is_none() {
            return Err(import_not_approved());
        }
        gate(&mut *lock(&self.kernel)?, self.verb, args)?;
        let id = cfg.entry_id();
        let journal = service_update::Journal {
            path: self
                .cfg
                .state_dir
                .join(service_update::SERVICE_UPDATES_FILE),
            id: format!("{id}-{now}"),
            service: name.clone(),
            entry: Some(id.clone()),
            clock: self.clock.clone(),
        };
        let from = cfg.workload_app.as_ref().map(|app| app.image.clone());
        // Until the update has settled, the app is this call's to start.
        let _hold = node.hold(&id);
        let pinned = cfg.start && node.app_pinned(&id);
        journal
            .line(
                "begin",
                true,
                json!({"runtime": "firecracker", "from": from, "to": digest, "timeoutSeconds": seconds, "pinned": pinned}),
            )
            .map_err(|_| said("the update journal could not be written. Nothing was changed"))?;
        let unchanged = |step: &str, why: String| {
            journal.step(step, false, json!({ "why": why }));
            journal.step(
                "end",
                false,
                json!({ "rolledBack": false, "changedAnything": false }),
            );
        };
        // Both images are built while the old version still runs: a failure here stops nothing, and once the old
        // version is stopped neither start asks the registry again.
        let fresh = match node.prepare_app_image(&image, crate::workloads::IMAGE_BUILD) {
            Ok(prepared) => prepared,
            Err(why) => {
                unchanged("pull", why.clone());
                return Err(said(&format!(
                    "the new image could not be fetched and built ({why}). Nothing was changed: the app was not stopped"
                )));
            }
        };
        journal.step("pull", true, json!({ "image": image }));
        let old = match (pinned, &from) {
            (true, Some(old)) => match node.prepare_app_image(old, crate::workloads::IMAGE_BUILD) {
                Ok(prepared) => {
                    journal.step("pull", true, json!({ "image": old, "old": true }));
                    Some(prepared)
                }
                Err(why) => {
                    unchanged("pull", why.clone());
                    return Err(said(&format!(
                        "the running version's image could not be readied for a rollback ({why}). Nothing was changed: the app was not stopped"
                    )));
                }
            },
            _ => None,
        };
        let _write = self.writes.lock().map_err(|_| internal())?;
        let current = self.held(&entry.id)?;
        if current.as_ref().map(json_of).transpose()? != Some(json_of(cfg)?)
            || pinned != (cfg.start && node.app_pinned(&id))
        {
            unchanged("record", "the service changed during the update".into());
            return Err(said(
                "the service changed while its image was fetched: call service_update again. Nothing was changed",
            ));
        }
        if !generate.is_empty() {
            let dir = self.cfg.state_dir.join("secrets");
            for (key, prefix) in &generate {
                if !secret_available(&self.cfg.state_dir, &id, key)
                    && let Err(err) = secret_dir(&self.cfg, &id).and_then(|_| {
                        service::generate_secret(&dir, &id, key, prefix)
                            .map_err(service_template_error)
                            .map(|_| ())
                    })
                {
                    unchanged("secrets", format!("secret {key} could not be generated"));
                    return Err(err);
                }
            }
        }
        // Write-ahead: the app's routes are kept off, on disk, before anything changes, so a restart at any point from
        // here on keeps them off until a record of the app is confirmed. Without the marker nothing is changed.
        if let Err(why) = node.suppress_routes(&id) {
            // The marker may be on disk and the app suppressed in memory, once its rename has happened: a cleanup that
            // fails then leaves its routes off. Before the rename the app was never suppressed, and its routes stay as the sync
            // left them: live for a running app with a registered route, off for a stopped one.
            let suppressed_now = node.is_suppressed(&id);
            let cleanup = if was_suppressed {
                Ok(())
            } else {
                node.unsuppress_routes(&id)
            };
            node.sync();
            if let Err(cleanup) = cleanup {
                if !suppressed_now {
                    return Err(routes_left_as_they_were(
                        &journal,
                        &why,
                        &name,
                        &cleanup,
                        node.has_live_routes(cfg),
                        !cfg.start,
                    ));
                }
                return Err(routes_left_off(
                    &journal,
                    "suppress",
                    &why,
                    &format!(
                        "update service {name}: {why}. The old record and version are untouched: the app was not stopped"
                    ),
                    &cleanup,
                ));
            }
            unchanged("suppress", why.clone());
            return Err(said(&format!(
                "{why}. Nothing was changed: the app was not stopped"
            )));
        }
        // The record moves first, parked: no request wakes the old version once it is stopped, nor the new one before
        // its own start below. A stopped app stays parked, and that is all its update does.
        let mut parked = updated.clone();
        parked.start = false;
        // Bound first: the kernel's lock is let go before a failure is looked into.
        let parking = put(&mut *lock(&self.kernel)?, &parked, now);
        if let Err(error) = parking {
            return Err(self.parking_failed(node, cfg, &journal, error, was_suppressed, now));
        }
        node.sync();
        journal.step("record", true, json!({}));
        let mode = match (cfg.start, pinned) {
            (false, _) => {
                // The parked record is the app's record: once it is confirmed on disk and the update journalled
                // settled, the marker goes. Otherwise the app stays stopped with its routes kept off, and says so.
                let settled = confirm_record(&*lock(&self.kernel)?, || {
                    journal.line("end", true, json!({ "digest": digest, "restarted": false }))
                });
                if let Err(error) = settled {
                    let why = match &error {
                        CallError::Refused { message, .. } => message.clone(),
                        _ => "the record could not be settled".to_string(),
                    };
                    journal.step(
                        "end",
                        false,
                        json!({ "why": why, "rolledBack": false, "changedAnything": true, "unsettled": true }),
                    );
                    return Err(CallError::Refused {
                        code: "unsettled".into(),
                        message: format!(
                            "update service {name} to {digest}: {why}. The app is stopped and its routes stay off until instance_start confirms its record; service_status shows what is there"
                        ),
                    });
                }
                // Confirmed and settled: never rolled back from here, whether or not its routes can be let back.
                if let Err(why) = node.unsuppress_routes(&id) {
                    return Err(keep_routes_off(
                        node,
                        &journal,
                        &id,
                        &why,
                        &format!(
                            "update service {name} to {digest}: the stopped app's record is confirmed on disk"
                        ),
                        true,
                    ));
                }
                node.sync();
                return Ok(result(json!({
                    "updated": true, "service": name, "digest": digest, "snapshot": null, "restarted": false,
                    "message": format!("service {name} is stopped and starts {digest} when it is started"),
                })));
            }
            (true, true) => Mode::Pinned(old),
            (true, false) => Mode::Idle,
        };
        let failed = |step: &str, why: &str, mode: Mode| {
            journal.step(step, false, json!({ "why": why }));
            self.roll_back_app(
                node,
                cfg,
                &journal,
                &digest,
                (step, why),
                (mode, was_suppressed),
                now,
            )
        };
        // An idle app has nothing running; one a request woke is stopped like a pinned one.
        if let Err(why) = node.stop_app(&id) {
            return Err(failed("stop", &why, mode));
        }
        journal.step("stop", true, json!({}));
        #[cfg(test)]
        if let Some((reached, go)) = SWAP_PAUSE.with(|pause| pause.borrow_mut().take()) {
            let _ = reached.send(());
            let _ = go.recv();
        }
        if let Err(why) =
            node.start_app_prepared(updated.clone(), fresh, Duration::from_secs(seconds))
        {
            return Err(failed("start", &why, mode));
        }
        journal.step("start", true, json!({}));
        let restarted = matches!(mode, Mode::Pinned(_));
        if !restarted {
            // Health-checked: the app goes back to idle, and its next request wakes the new version.
            if let Err(why) = node.stop_app(&id) {
                return Err(failed("release", &why, mode));
            }
            journal.step("release", true, json!({}));
        }
        // Healthy: the record says it runs again, and once it is confirmed on disk and the update journalled settled,
        // its routes are served by the new version. A record not confirmed, or an end not journalled, is rolled back;
        // neither has touched the route suppression marker.
        let confirmed = {
            let mut kernel = lock(&self.kernel)?;
            put(&mut kernel, &updated, now).and_then(|()| {
                confirm_record(&kernel, || {
                    journal.line(
                        "end",
                        true,
                        json!({ "digest": digest, "restarted": restarted }),
                    )
                })
            })
        };
        if confirmed.is_err() {
            return Err(failed(
                "record",
                "the running record could not be written and confirmed",
                mode,
            ));
        }
        // The new version is confirmed and settled, so it is never rolled back from here: a marker whose removal fails,
        // before or after its unlink, keeps the routes off until a confirmed start or a later update removes it.
        if let Err(why) = node.unsuppress_routes(&id) {
            return Err(keep_routes_off(
                node,
                &journal,
                &id,
                &why,
                &format!(
                    "update service {name} to {digest}: the new version answered its health check within {seconds} seconds and its record is confirmed on disk"
                ),
                false,
            ));
        }
        node.sync();
        let message = if restarted {
            format!(
                "service {name} runs {digest} and answered its health check within {seconds} seconds"
            )
        } else {
            format!(
                "service {name} answered its health check on {digest} within {seconds} seconds and is idle again: its next request wakes {digest}"
            )
        };
        Ok(result(json!({
            "updated": true, "service": name, "digest": digest, "snapshot": null, "restarted": restarted,
            "message": message,
        })))
    }

    /// The service record the kernel holds under `id` now.
    fn held(&self, id: &EntryId) -> Result<Option<ServiceConfig>, CallError> {
        Ok(service_entries(lock(&self.kernel)?.entries())
            .into_iter()
            .find(|(held, _)| held.id == *id)
            .map(|(_, held)| held))
    }

    /// The parked record's write failed with `error`. A failure before the kernel took the record, and before its
    /// document reached disk, changed nothing. One after it left the new digest parked while the old version still runs:
    /// the record was signed and kept, then its reconcile or the save failed; or the record in memory is the old one but
    /// the save failed after its rename, so the parked document is on disk and a restart would load it. The old record
    /// is put back (written again, which replaces the file) and the routes synced, and the journal says so. A put-back
    /// that cannot be confirmed on disk leaves the update unsettled.
    fn parking_failed(
        &self,
        node: &Workloads,
        old: &ServiceConfig,
        journal: &service_update::Journal,
        error: CallError,
        was_suppressed: bool,
        now: u64,
    ) -> CallError {
        let name = &old.name;
        let id = EntryId(old.entry_id());
        let (held, on_disk) = match lock(&self.kernel) {
            Ok(kernel) => (
                service_entries(kernel.entries())
                    .into_iter()
                    .find(|(held, _)| held.id == id)
                    .map(|(_, held)| held),
                disk_differs(&kernel),
            ),
            Err(_) => (None, true),
        };
        let untouched = held
            .as_ref()
            .is_some_and(|held| json_of(held).ok() == json_of(old).ok());
        if untouched && !on_disk {
            let cleanup = if was_suppressed {
                Ok(())
            } else {
                node.unsuppress_routes(&id.0)
            };
            node.sync();
            if let Err(cleanup) = cleanup {
                return routes_left_off(
                    journal,
                    "record",
                    "the record could not be written",
                    &format!(
                        "update service {name}: the record could not be written. The old record and version are untouched: the old version was never stopped"
                    ),
                    &cleanup,
                );
            }
            journal.step(
                "record",
                false,
                json!({ "why": "the record could not be written" }),
            );
            journal.step(
                "end",
                false,
                json!({ "rolledBack": false, "changedAnything": false }),
            );
            return error;
        }
        journal.step(
            "record",
            false,
            json!({ "why": if untouched {
                "the save failed after the parked record reached disk"
            } else {
                "the record was kept, then its reconcile or save failed"
            } }),
        );
        let restored = lock(&self.kernel)
            .is_ok_and(|mut kernel| put(&mut kernel, old, now).is_ok() && !disk_differs(&kernel));
        // A record not confirmed may be the parked one in memory or on disk: its routes stay off, whoever syncs, as they
        // do for an app whose routes were kept off before this update.
        let unsuppressed = (restored && !was_suppressed).then(|| node.unsuppress_routes(&id.0));
        let routes_restored = matches!(unsuppressed, Some(Ok(())));
        node.sync();
        journal.step("put back", restored, json!({}));
        let rolled_back = restored && !matches!(unsuppressed, Some(Err(_)));
        journal.step(
            "end",
            false,
            json!({ "rolledBack": rolled_back, "recordRestored": restored, "routesRestored": routes_restored, "changedAnything": true }),
        );
        if let Some(Err(why)) = unsuppressed {
            return CallError::Refused {
                code: "rollback_failed".into(),
                message: format!(
                    "update service {name}: the parked record was kept but did not apply. The old record was put back and the old version was never stopped, but its routes could not be turned on again ({why}); instance_start turns them on"
                ),
            };
        }
        if rolled_back {
            return CallError::Refused {
                code: "rolled_back".into(),
                message: format!(
                    "update service {name}: the parked record was kept but did not apply. The old record was put back; the old version was never stopped{}",
                    if was_suppressed {
                        ", and its routes are still off from an earlier update that did not settle: instance_start, or a service_update that succeeds, turns them on again"
                    } else {
                        ""
                    }
                ),
            };
        }
        CallError::Refused {
            code: "rollback_failed".into(),
            message: format!(
                "update service {name}: the parked record was kept but did not apply, and the old record could not be written again. service_status shows what is there"
            ),
        }
    }

    /// Puts the old version of an app back after the update's `step` failed for `why`: whatever runs is stopped, the
    /// app returned to the state it had (`mode`) and the old record written again. A pinned app's old version is started
    /// pinned from its image built before the update stopped anything, so the registry is not asked, and it is started
    /// while the record is still parked: its routes come back with the old record, once the old version runs, so no
    /// request wakes the app (and fetches its image) while it comes back. A pinned app whose old version does not run
    /// again gets its old record back parked, so its routes stay off; one whose old record cannot be written again has
    /// its restarted old version stopped, so the slot never serves the old image under the new record. An idle app is
    /// left idle once the version its health check booted is confirmed stopped. Any teardown, start or write that fails
    /// is a rollback that failed, and its journal stays unsettled. The app's routes stay suppressed from the start of the
    /// rollback until its old record is confirmed back, so no sync, its own or another caller's, routes a request to a
    /// new record the failed write may have left in memory. Answers the refusal that says how it went.
    #[allow(clippy::too_many_arguments)]
    fn roll_back_app(
        &self,
        node: &Arc<Workloads>,
        old: &ServiceConfig,
        journal: &service_update::Journal,
        digest: &str,
        (step, why): (&str, &str),
        (mode, was_suppressed): (Mode, bool),
        now: u64,
    ) -> CallError {
        let name = &old.name;
        let id = old.entry_id();
        // The record in memory may be the new one, published with `start` before its write failed: the marker the
        // update wrote before changing anything keeps its routes off, whoever syncs, until the old record is confirmed
        // back. It is written again, so the rollback never relies on a marker a failed removal may have taken away.
        let remarked = node.suppress_routes(&id).err();
        let stopped = node.stop_app_for_rollback(&id);
        journal.step(
            "stop",
            stopped.is_ok(),
            json!({ "new": true, "why": stopped.as_ref().err() }),
        );
        let idle = matches!(mode, Mode::Idle);
        let started = match (stopped, mode) {
            (Err(again), _) => Err(format!(
                "the version that ran could not be stopped ({again}); service_status shows whether it still runs"
            )),
            (Ok(()), Mode::Pinned(Some(prepared))) => {
                let started = node
                    .start_app_prepared(old.clone(), prepared, crate::workloads::ACTIVATION)
                    .map(drop)
                    .map_err(|again| {
                        format!("the old version did not start again ({again}); instance_start starts it")
                    });
                journal.step("start", started.is_ok(), json!({ "old": true }));
                started
            }
            (Ok(()), Mode::Pinned(None)) => Err(
                "the old image was not readied, so the old version was not started; instance_start starts it"
                    .to_string(),
            ),
            // An idle app's old record is all there is to put back: its next request wakes the old version.
            (Ok(()), Mode::Idle) => Ok(()),
        };
        // Only now do the routes come back, with the old record. A pinned app whose old version is not running gets
        // its old record parked instead: a route would wake it with an ordinary fetch of an image that did not come up.
        let parked = !idle && started.is_err();
        let mut back = old.clone();
        back.start &= !parked;
        let restored = lock(&self.kernel)
            .is_ok_and(|mut kernel| put(&mut kernel, &back, now).is_ok() && !disk_differs(&kernel));
        // The routes come back only with the old record confirmed and the old version as it was; never for an app
        // whose routes were kept off before this update, which its rollback does not settle.
        let unsuppressed =
            (restored && started.is_ok() && !was_suppressed).then(|| node.unsuppress_routes(&id));
        let routes_restored = matches!(unsuppressed, Some(Ok(())));
        let mut lost = Vec::new();
        if !restored {
            lost.push("the old record could not be written again".to_string());
        }
        if let Some(Err(why)) = &unsuppressed {
            lost.push(format!(
                "the old record is back, but its routes could not be turned on again ({why}); instance_start turns them on"
            ));
        }
        if let Some(why) = remarked.filter(|_| !routes_restored) {
            lost.push(format!(
                "the route suppression marker could not be written again ({why}), so a restart may route the app; instance_start settles it"
            ));
        }
        let mut started = started;
        if !restored && !idle && started.is_ok() {
            // The old version runs pinned while the record may still name the new image: a later start would reuse
            // that slot under it. It is stopped, so whatever starts the app next boots what its record names.
            let down = node.stop_app(&id);
            journal.step(
                "stop",
                down.is_ok(),
                json!({ "old": true, "why": down.as_ref().err() }),
            );
            started = Err(match down {
                Ok(()) => "the old version was started, then stopped again because its record could not be written; service_status shows what is there".to_string(),
                Err(again) => format!("the old version was started but could not be stopped again ({again}); service_status shows whether it still runs"),
            });
        }
        node.sync();
        journal.step("put back", restored, json!({ "parked": parked }));
        let rolled_back = restored && started.is_ok() && lost.is_empty();
        journal.step(
            "end",
            false,
            json!({ "rolledBack": rolled_back, "recordRestored": restored, "restored": started.is_ok(), "routesRestored": routes_restored, "changedAnything": true }),
        );
        if rolled_back {
            // An app whose routes were off before this update keeps them off: its next request wakes nothing.
            let state = match (idle, was_suppressed) {
                (true, false) => {
                    "the app is idle on the old version again and its next request wakes it"
                }
                (false, false) => "the old version is running again",
                (true, true) => {
                    "the app is idle on the old version again, with its routes still off from an earlier update that did not settle: instance_start, or a service_update that succeeds, turns them on again"
                }
                (false, true) => {
                    "the old version is running again, with its routes still off from an earlier update that did not settle: instance_start, or a service_update that succeeds, turns them on again"
                }
            };
            return CallError::Refused {
                code: "rolled_back".into(),
                message: format!(
                    "update service {name} to {digest}: {step} failed: {why}. The update was rolled back: {state}"
                ),
            };
        }
        if let Err(again) = started {
            lost.push(again);
        }
        if parked && restored {
            lost.push("the old record is back, stopped, with its routes off".to_string());
        }
        CallError::Refused {
            code: "rollback_failed".into(),
            message: format!(
                "update service {name} to {digest}: {step} failed: {why}. It was NOT rolled back: {}. service_status shows what is there",
                lost.join("; ")
            ),
        }
    }

    fn switch_runtime(
        &self,
        node: &Arc<Workloads>,
        target: Option<&(arca_kernel::desired::Entry, ServiceConfig)>,
        args: &Value,
        now: u64,
    ) -> Result<Value, CallError> {
        let (entry, cfg) = target.ok_or_else(|| service_not_found("unknown workload"))?;
        cfg.ensure_not_removing().map_err(service_refused)?;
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
            updated
                .ephemeral_mounts
                .clone_from(&content.template.ephemeral_mounts);
            updated.workload_pool = Some(
                node.app_pool_for(cfg)
                    .map_err(service_refused)?
                    .name()
                    .into(),
            );
        } else {
            updated.workload_app = None;
            updated.ephemeral_mounts.clear();
        }
        updated.start = false;
        updated.runtime = runtime;
        updated
            .validate_ephemeral_mounts()
            .map_err(service_refused)?;
        let mut result = runtime_result(cfg, runtime, true);
        if cfg.ephemeral_mounts != updated.ephemeral_mounts {
            result["changes"]["ephemeralMounts"] =
                json!({"from":cfg.ephemeral_mounts,"to":updated.ephemeral_mounts});
        }
        if args["changes"]["ephemeralMounts"] != result["changes"]["ephemeralMounts"] {
            return Err(template_not_the_one_stated(&cfg.template));
        }
        gate(&mut *lock(&self.kernel)?, self.verb, args)?;
        if runtime.is_incus() {
            let mut parked = cfg.clone();
            parked.start = false;
            put(&mut *lock(&self.kernel)?, &parked, now)?;
            node.sync();
            node.stop_app(&entry.id.0).map_err(service_refused)?;
        }
        put(&mut *lock(&self.kernel)?, &updated, now)?;
        node.sync();
        Ok(result)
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
        service_routes::readable_punycode(self.verb, &host)?;
        // A private route never reaches the edge, whose handler checks the argument too.
        crate::route::certificate_arg(args).map_err(CallError::Invalid)?;
        let previous = records
            .iter()
            .find(|(_, cfg)| cfg.workload_routes.contains_key(&host));
        if records
            .iter()
            .any(|(_, cfg)| cfg.tenant.is_some() && cfg.workload_routes.contains_key(&host))
        {
            return Err(service_refused("the hostname belongs to a tenant route"));
        }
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
            .filter(|(_, cfg)| cfg.tenant.is_none() && !cfg.runtime.is_incus())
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
        if cfg.function.is_none() {
            require_app_route_port(cfg, port)?;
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
                    certificate: None,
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

pub(super) fn require_app_route_port(config: &ServiceConfig, port: u16) -> Result<(), CallError> {
    if config.ports.contains(&port) {
        Ok(())
    } else {
        Err(service_refused("the app does not declare the route port"))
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
        "certificate",
        "certificateState",
        "certificateNote",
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
    let edge = records.iter().find_map(|(_, cfg)| cfg.edge.as_ref());
    let mut rows: Vec<_> = records
        .iter()
        .filter(|(_, cfg)| cfg.tenant.is_none() && !cfg.runtime.is_incus())
        .flat_map(|(_, cfg)| {
            cfg.workload_routes.iter().map(move |(host, route)| {
                let mut row = route_row(node, host, cfg, route);
                if let Some(served) = edge.and_then(|edge| edge.find(host)) {
                    served.show_certificate(&mut row);
                }
                row
            })
        })
        .collect();
    rows.sort_by(|a, b| a["hostname"].as_str().cmp(&b["hostname"].as_str()));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_passkey;
    use arca_approval::{
        ARCA_NAMESPACE, ApprovalVerifier, FileNonces, FileSignCounts, OwnerKeys, PasskeyVerifier,
        SshSigVerifier, parse_passkeys,
    };
    use arca_kernel::identity::NodeKey;
    use arca_reconcile::PluginSet;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    use tokio::sync::oneshot;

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
            let bound = bind_app_create(&cfg, kernel.entries(), &args, NOW)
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
        assert_eq!(
            json!(entries[0].1.ephemeral_mounts),
            json!([{
                "path":"/run/workit-artifacts", "sizeMib":128, "mode":"0700"
            }])
        );
    }

    const UPDATE_NOW: u64 = 1_793_361_600_000;
    const OLD_DIGEST: &str =
        "sha256:24b00d43f589bd7f2635a55b6c2a505c98dc9b723d7e62358119b260aff943b2";
    const NEW_DIGEST: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const SECRET_VALUE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn old_image() -> String {
        format!("ghcr.io/automagik-si/workit@{OLD_DIGEST}")
    }

    fn new_image() -> String {
        format!("ghcr.io/automagik-si/workit@{NEW_DIGEST}")
    }

    type FetchGate = Arc<Mutex<Option<(std::sync::mpsc::Sender<()>, oneshot::Receiver<()>)>>>;

    /// A node with one Firecracker app pool on the fake helper, images from a fixture, a passkey owner and the workit
    /// template installed.
    struct UpdateRig {
        _scratch: Scratch,
        cfg: Arc<NodeConfig>,
        kernel: Arc<Mutex<Kernel>>,
        node: Arc<Workloads>,
        helper: arca_mvm_engine::fake::FakeHelper,
        handlers: Vec<(&'static str, Arc<dyn ToolHandler>)>,
        key: test_passkey::SoftPasskey,
        /// Every image reference the node asked the fixture for, in order.
        pulled: Arc<Mutex<Vec<String>>>,
        /// References the fixture refuses to fetch.
        unreachable: Arc<Mutex<BTreeSet<String>>>,
        /// When set, how many more fetches the fixture registry answers before it refuses every one.
        calls_left: Arc<Mutex<Option<usize>>>,
        /// When set, the next fetch says it is reached, then waits for the word to go on.
        fetch_gate: FetchGate,
        /// The fake Incus of a node that also runs Incus services and tenants ([`dual_rig`]).
        incus: Option<arca_incus::FakeIncus>,
    }

    fn update_rig() -> UpdateRig {
        rig_on(false)
    }

    /// The same node with Incus and tenants beside its Firecracker apps: its kernel reconciles through the fake Incus,
    /// and every port of an Incus service answers its update's health check.
    fn dual_rig() -> UpdateRig {
        rig_on(true)
    }

    fn rig_on(with_incus: bool) -> UpdateRig {
        rig_on_config(with_incus, |_, _| {})
    }

    fn rig_on_config(
        with_incus: bool,
        configure: impl FnOnce(&std::path::Path, &mut Value),
    ) -> UpdateRig {
        // Short: the fake helper's sockets live under it, and a long TMPDIR must still leave them within SUN_LEN.
        let scratch =
            Scratch(std::env::temp_dir().join(format!("arca-au-{}", &fresh_nonce().unwrap()[..8])));
        let dir = scratch.0.clone();
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let templates = dir.join("templates");
        fs::create_dir(&templates).unwrap();
        fs::write(
            templates.join("workit.json"),
            include_str!("../../../templates/workit.json"),
        )
        .unwrap();
        fs::set_permissions(&templates, fs::Permissions::from_mode(0o700)).unwrap();
        let incus = with_incus.then(|| {
            let fake = arca_incus::FakeIncus::start(
                &dir,
                arca_incus::FakeState {
                    server: json!({}),
                    projects: vec![],
                    instances: vec![],
                    networks: vec![],
                    pools: vec![("pool1".into(), json!({}))],
                },
            )
            .unwrap();
            fake.add_profile(
                "default",
                json!({"name": "default", "config": {}, "devices": {"root": {"type": "disk", "pool": "pool1", "path": "/"}}}),
            );
            fake
        });
        rig_at(scratch, incus, configure)
    }

    /// The node of a rig whose state directory is `scratch`'s, opened as a daemon opens it after a restart: its kernel
    /// loads the desired state on disk, and its workloads start with nothing running.
    fn rig_at(
        scratch: Scratch,
        incus: Option<arca_incus::FakeIncus>,
        configure: impl FnOnce(&std::path::Path, &mut Value),
    ) -> UpdateRig {
        use arca_mvm_engine::api::WorkloadRole;
        use arca_mvm_engine::image::{BuiltImage, ImageConfig, ImageFormat};
        use arca_mvm_engine::workload::Pool;

        let dir = scratch.0.clone();
        let with_incus = incus.is_some();
        let mut node = json!({
            "stateDir": dir, "kernel": {"projects": [], "droiddProjects": []},
            "listen": {"unix": dir.join("arca.sock")}, "tokens": {"hashDir": dir.join("tokens")},
        });
        if let Some(fake) = &incus {
            node["incus"] = json!({"socket": fake.socket()});
            node["kernel"] = json!({
                "projects": [arca_netproject::PROJECT], "droiddProjects": [], "serviceCidr": "192.0.2.0/24",
                "tenants": {
                    "capacity": {"instances": 40, "cpu": 32, "memory": "64GiB", "disk": "1TiB"},
                    "maxTenants": 28,
                    "defaultCaps": {"instances": 4, "containers": 4, "virtualMachines": 0, "cpu": 4,
                                    "memory": "8GiB", "disk": "64GiB"},
                    "createRate": {"count": 5, "perSeconds": 3600},
                },
            });
        }
        configure(&dir, &mut node);
        let cfg = Arc::new(serde_json::from_value::<NodeConfig>(node).unwrap());
        let key = test_passkey::SoftPasskey::from_seed(7);
        let lines = parse_passkeys(key.line(ARCA_NAMESPACE).as_bytes()).unwrap();
        let verifier = ApprovalVerifier::new(
            "node".into(),
            OwnerKeys::new(
                SshSigVerifier::new(vec![]),
                PasskeyVerifier::new(
                    lines,
                    reopened(|| FileSignCounts::open(&dir.join("passkey-counts"))),
                ),
            ),
            reopened(|| FileNonces::open(&dir.join("nonces"))),
        );
        let mut plugins = PluginSet::new();
        if with_incus {
            plugins.add::<arca_netproject::NetProject>().unwrap();
        }
        plugins.add::<service::Service>().unwrap();
        register_tenant_plugin(&mut plugins, with_incus).unwrap();
        let tenants = arca_providers::incus::TenantProjects::default();
        let (socket, secrets, admitted) = (
            incus.as_ref().map(|fake| fake.socket().to_path_buf()),
            dir.join("secrets"),
            tenants.clone(),
        );
        let kernel = Arc::new(Mutex::new(
            Kernel::open_with_tenants(
                &dir,
                NodeKey::load_or_create(&dir.join("node.key")).unwrap(),
                plugins,
                verifier,
                "node".into(),
                None,
                move |retained| {
                    let Some(socket) = socket else {
                        return Ok(Box::new(NoIncusProvider) as Box<_>);
                    };
                    let family = arca_providers::incus::Family {
                        projects: vec![arca_netproject::PROJECT.into()],
                        scratch: false,
                        droidd_projects: vec![],
                        reserved_cidrs: vec![],
                    };
                    Ok(Box::new(
                        arca_providers::incus::IncusProvider::new(
                            socket, family, secrets, retained,
                        )
                        .unwrap()
                        .with_tenants(admitted),
                    ) as Box<_>)
                },
                tenants,
                UPDATE_NOW,
            )
            .unwrap(),
        ));
        let helper = arca_mvm_engine::fake::FakeHelper::new(&dir.join("fc"));
        let pool = Arc::new(
            Pool::new(
                cfg.workloads
                    .as_ref()
                    .and_then(|workloads| workloads.app.as_ref())
                    .map_or_else(|| "apps".into(), |app| app.name.clone()),
                serde_json::from_value(json!({
                    "subnet": "10.218.0.0/28", "uidRange": 21, "dns": ["192.0.2.53"],
                    "egress": ["192.0.2.53"], "kernel": "vmlinux", "supervisor": "workload.ext4",
                    "scratch": "empty.ext4", "helper": ["true"], "maxInstances": 2
                }))
                .unwrap(),
                WorkloadRole::App,
                Arc::new(helper.clone()),
            )
            .unwrap(),
        );
        let pulled = Arc::new(Mutex::new(Vec::new()));
        let unreachable = Arc::new(Mutex::new(BTreeSet::new()));
        let calls_left = Arc::new(Mutex::new(None::<usize>));
        let fetch_gate: FetchGate = Arc::default();
        let images: crate::workloads::ImageSource = {
            let (pulled, unreachable, calls, gate, store) = (
                pulled.clone(),
                unreachable.clone(),
                calls_left.clone(),
                fetch_gate.clone(),
                dir.join("built"),
            );
            Arc::new(move |reference: String, _, _| {
                let (pulled, unreachable, calls, gate, store) = (
                    pulled.clone(),
                    unreachable.clone(),
                    calls.clone(),
                    gate.clone(),
                    store.clone(),
                );
                Box::pin(async move {
                    pulled.lock().unwrap().push(reference.clone());
                    let held = gate.lock().unwrap().take();
                    if let Some((reached, go)) = held {
                        reached.send(()).unwrap();
                        let _ = go.await;
                    }
                    if let Some(left) = calls.lock().unwrap().as_mut() {
                        if *left == 0 {
                            return Err("fixture registry is down".to_string());
                        }
                        *left -= 1;
                    }
                    if unreachable.lock().unwrap().contains(&reference) {
                        return Err("fixture registry refused the manifest".to_string());
                    }
                    let hex = reference.rsplit_once("@sha256:").unwrap().1.to_string();
                    fs::create_dir_all(&store).unwrap();
                    let path = store.join(format!("{hex}.v1.erofs"));
                    fs::write(&path, "").unwrap();
                    Ok((
                        BuiltImage {
                            path,
                            format: ImageFormat::Erofs,
                        },
                        ImageConfig::default(),
                    ))
                })
            })
        };
        let node = Workloads::with_test_pool(
            &kernel,
            pool,
            images,
            dir.clone(),
            "127.0.0.1:8088".parse().unwrap(),
        );
        kernel.lock().unwrap().workloads = Some(node.clone());
        let handlers = if with_incus {
            service_handlers_updating(
                kernel.clone(),
                Arc::new(|| UPDATE_NOW),
                cfg.clone(),
                None,
                service_update::UpdateOptions {
                    probe: Arc::new(|_, _, _, _, _| true),
                    pace: Duration::from_millis(10),
                },
            )
        } else {
            service_handlers(kernel.clone(), Arc::new(|| UPDATE_NOW), cfg.clone())
        }
        .into_iter()
        .chain(tenant_handlers(
            kernel.clone(),
            Arc::new(|| UPDATE_NOW),
            cfg.clone(),
        ))
        .chain(crate::lifecycle::handlers(
            kernel.clone(),
            Arc::new(|| UPDATE_NOW),
            (!node_only_looks(&cfg)).then(|| {
                Arc::new(
                    crate::lifecycle::InstanceLifecycle::without_incus(&dir)
                        .with_workspace(cfg.clone(), kernel.clone()),
                )
            }),
        ))
        .collect();
        UpdateRig {
            _scratch: scratch,
            cfg,
            kernel,
            node,
            helper,
            handlers,
            key,
            pulled,
            unreachable,
            calls_left,
            fetch_gate,
            incus,
        }
    }

    impl UpdateRig {
        /// The same node after a daemon restart: everything in memory is let go, the state directory kept.
        fn reopen(self) -> UpdateRig {
            self.reopen_with(|_, _| {})
        }

        fn reopen_with(self, configure: impl FnOnce(&std::path::Path, &mut Value)) -> UpdateRig {
            let UpdateRig {
                _scratch: scratch,
                incus,
                kernel,
                node,
                handlers,
                ..
            } = self;
            // The kernel holds the state directory's lock until the last of it is gone.
            drop(handlers);
            drop(node);
            drop(kernel);
            rig_at(scratch, incus, configure)
        }

        /// Runs the node's keeper, as its listener does.
        fn keep(&self) -> tokio::task::JoinHandle<()> {
            let node = self.node.clone();
            tokio::spawn(async move { node.keep_apps().await })
        }

        fn handler(&self, verb: &str) -> Arc<dyn ToolHandler> {
            self.handlers
                .iter()
                .find(|(name, _)| *name == verb)
                .map(|(_, handler)| handler.clone())
                .unwrap()
        }

        /// A workit app, as an approved create records it, with its master key set and one private route.
        fn add_app(&self, start: bool) -> ServiceConfig {
            self.add_named_app("workit", start)
        }

        fn add_named_app(&self, name: &str, start: bool) -> ServiceConfig {
            let content =
                service::load_template_content(&self.cfg.state_dir.join("templates"), "workit")
                    .unwrap();
            let mut cfg = base(name, "workit", UPDATE_NOW).unwrap();
            let template = &content.template;
            cfg.ports.clone_from(&template.ports);
            cfg.health.clone_from(&template.health);
            cfg.data.clone_from(&template.data);
            cfg.ephemeral_mounts.clone_from(&template.ephemeral_mounts);
            cfg.limits.clone_from(&template.limits);
            cfg.source = service::source(template).unwrap();
            cfg.workload_app = Some(content.workload_app(template).unwrap());
            cfg.start = start;
            let id = cfg.entry_id();
            secret_dir(&self.cfg, &id).unwrap();
            let path = service::secret_file(
                &self.cfg.state_dir.join("secrets"),
                &id,
                "WK_MCP_MASTER_KEY",
            )
            .unwrap();
            service::write_secret(&path, SECRET_VALUE).unwrap();
            cfg.secret_refs.insert(
                "WK_MCP_MASTER_KEY".into(),
                service::secret_reference(&id, "WK_MCP_MASTER_KEY"),
            );
            cfg.workload_routes.insert(
                format!("{name}.example.com"),
                WorkloadRoute {
                    port: template.ports[0],
                    path_prefix: "/".into(),
                    reach: Reach::Private,
                },
            );
            put(&mut self.kernel.lock().unwrap(), &cfg, UPDATE_NOW).unwrap();
            self.node.sync();
            cfg
        }

        fn record_of(&self, id: &str) -> ServiceConfig {
            service_entries(self.kernel.lock().unwrap().entries())
                .into_iter()
                .find(|(entry, _)| entry.id.0 == id)
                .map(|(_, cfg)| cfg)
                .unwrap()
        }

        fn record(&self, name: &str) -> ServiceConfig {
            service_entries(self.kernel.lock().unwrap().entries())
                .into_iter()
                .find(|(_, cfg)| cfg.name == name)
                .map(|(_, cfg)| cfg)
                .unwrap()
        }

        /// The answer of `action_propose` for a `service_update` of `args`, on this node: Firecracker workloads and no
        /// Incus, as an Arca OS 2 node runs, or both on a [`dual_rig`].
        fn propose(&self, args: &Value) -> Result<Value, CallError> {
            self.propose_action("service_update", args)
        }

        fn propose_action(&self, action: &str, args: &Value) -> Result<Value, CallError> {
            let mut node = (*self.cfg).clone();
            assert_eq!(node.incus.is_some(), self.incus.is_some());
            if node.workloads.is_none() {
                node.workloads = Some(
                serde_json::from_value(json!({"listen": "127.0.0.1:8088", "app": {"name": "apps", "settings": {
                    "subnet": "10.218.0.0/28", "uidRange": 21, "dns": ["192.0.2.53"], "egress": ["192.0.2.53"],
                    "kernel": "vmlinux", "supervisor": "workload.ext4", "scratch": "empty.ext4",
                    "helper": ["true"], "maxInstances": 2
                }}}))
                .unwrap(),
                );
            }
            let lifecycle = crate::lifecycle::InstanceLifecycle::without_incus(&node.state_dir)
                .with_workspace(Arc::new(node.clone()), self.kernel.clone());
            let propose = plan_handlers_served(
                self.kernel.clone(),
                Arc::new(|| UPDATE_NOW),
                None,
                None,
                None,
                Some(Arc::new(lifecycle)),
                ActionSlot::default(),
                Some(Arc::new(node)),
            )
            .into_iter()
            .find(|(name, _)| *name == "action_propose")
            .map(|(_, handler)| handler)
            .unwrap();
            propose.call(json!({"action": action, "args": args}), &doctor())
        }

        /// Proposes `args` through `action_propose`, has the owner approve that card with the passkey, and runs it as
        /// the executor does.
        fn approved_update(&self, args: &Value) -> Result<Value, CallError> {
            let card = self.propose(args)?;
            let approved = self.approve(&card)?;
            self.run(&approved)
        }

        /// The owner's passkey approval of the `service_update` card `card`.
        fn approve(&self, card: &Value) -> Result<crate::kernel::ApprovedAction, CallError> {
            let approval = self.approval(card);
            self.approve_with(card, &approval)
        }

        /// Submits the owner's signed `approval` of the card `card`.
        fn approve_with(
            &self,
            card: &Value,
            approval: &Value,
        ) -> Result<crate::kernel::ApprovedAction, CallError> {
            approve_action(
                &mut self.kernel.lock().unwrap(),
                &json!({"plan": card["id"], "approval": approval}),
                UPDATE_NOW,
            )
        }

        /// The owner's passkey signature over the `service_update` card `card`, with a fresh nonce.
        fn approval(&self, card: &Value) -> Value {
            let statement = action_statement(
                "node",
                card["id"].as_str().unwrap(),
                card["action"].as_str().unwrap(),
                card["argsDigest"].as_str().unwrap(),
                UPDATE_NOW,
                &fresh_nonce().unwrap(),
            )
            .unwrap();
            let assertion = self.key.assert(&test_passkey::Assert::over(
                ARCA_NAMESPACE,
                statement.as_bytes(),
            ));
            json!(test_passkey::passkey_approval(&statement, &assertion))
        }

        /// Runs an approved card as the executor does.
        fn run(&self, approved: &crate::kernel::ApprovedAction) -> Result<Value, CallError> {
            let executor = ActionExecutor::new(self.handlers.iter().cloned());
            tokio::task::block_in_place(|| {
                executor.run_as(
                    &approved.action,
                    &approved.args,
                    &approved.grant,
                    APPROVED_CALLER,
                )
            })
        }

        /// The card's arguments as `action_propose` binds them for the app `cfg`: `args` and the app's stable ID with
        /// the image it moves to.
        fn bound(&self, args: &Value, cfg: &ServiceConfig, image: &str) -> Value {
            let mut bound = args.clone();
            bound["workload"] =
                json!({"id": cfg.id, "image": image, "ephemeralMounts":cfg.ephemeral_mounts});
            bound
        }

        fn pinned(&self, cfg: &ServiceConfig) -> bool {
            tokio::task::block_in_place(|| self.node.app_pinned(&cfg.entry_id()))
        }

        fn start(&self, cfg: &ServiceConfig) {
            tokio::task::block_in_place(|| self.node.start_app(cfg.clone())).unwrap();
        }

        fn journal(&self) -> Vec<Value> {
            let path = self
                .cfg
                .state_dir
                .join(service_update::SERVICE_UPDATES_FILE);
            fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        fn journal_text(&self) -> String {
            fs::read_to_string(
                self.cfg
                    .state_dir
                    .join(service_update::SERVICE_UPDATES_FILE),
            )
            .unwrap_or_default()
        }
    }

    impl UpdateRig {
        /// Whether a request for the workit app's host is routed: a probe that takes the route away, as a sync puts it
        /// back.
        fn routed(&self) -> bool {
            self.node.router.unregister("workit.example.com")
        }

        /// Whether the app `id` has a route suppression marker on disk.
        fn marked(&self, id: &str) -> bool {
            self.cfg
                .state_dir
                .join(crate::workloads::SUPPRESSED_ROUTES_DIR)
                .join(id)
                .exists()
        }

        /// An `instance_start` of the app `cfg`, as the lifecycle handler runs it.
        fn instance_start(&self, cfg: &ServiceConfig) -> Result<Option<Value>, CallError> {
            tokio::task::block_in_place(|| {
                power(
                    &self.kernel,
                    ActionKind::InstanceStart,
                    &json!({"project": cfg.project, "instance": cfg.instance}),
                    &doctor(),
                    UPDATE_NOW,
                )
            })
        }
    }

    fn steps(journal: &[Value]) -> Vec<(String, bool)> {
        journal
            .iter()
            .map(|line| {
                (
                    line["step"].as_str().unwrap().to_string(),
                    line["ok"].as_bool().unwrap(),
                )
            })
            .collect()
    }

    fn doctor() -> Caller {
        Caller {
            token_id: "doctor".into(),
            scope: Scope::Doctor,
            tools: None,
            limits: Default::default(),
        }
    }

    /// The documented backup copies the volume once the app is `stopped`: before that, the guest may still write to it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_app_is_stopped_only_once_its_guest_has_let_go_of_the_volume() {
        let rig = update_rig();
        let app = rig.add_app(true);
        rig.start(&app);
        let status = || {
            let status = tokio::task::block_in_place(|| {
                rig.result("service_status", json!({"name": "workit"}), &doctor())
            });
            status["state"].as_str().unwrap().to_string()
        };
        assert_eq!(status(), "running");
        let (draining, drained) = rig.helper.pause_app_drain();
        let (ending, ended) = rig.helper.gate("end");
        std::thread::scope(|threads| {
            let stop = threads.spawn(|| {
                rig.execute(
                    "instance_stop",
                    json!({"project": app.project, "instance": app.instance}),
                )
            });
            draining.recv().unwrap();
            assert_eq!(status(), "stopping", "the app is still being asked to stop");
            drop(drained);
            ending.recv().unwrap();
            assert_eq!(
                status(),
                "stopping",
                "the helper has not let go of the volume"
            );
            drop(ended);
            stop.join().unwrap().unwrap();
        });
        assert_eq!(status(), "stopped");
    }

    /// Opens a store that a rig may have closed a moment ago. A child that another test is starting holds a copy of every
    /// open file until it has become its own program, and with it the store's lock.
    fn reopened<T, E: std::fmt::Debug>(open: impl Fn() -> Result<T, E>) -> T {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match open() {
                Ok(store) => return store,
                Err(error)
                    if format!("{error:?}").contains("is held by another store")
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("the store opens: {error:?}"),
            }
        }
    }

    /// By when a stop that something holds up has given up, with time to spare.
    fn stop_deadline() -> Duration {
        crate::workloads::STOP.whole() + Duration::from_secs(5)
    }

    /// Waits, for at most ten seconds, until `done` holds.
    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "not in time: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The keeper tries for minutes to start an app that does not come up. The owner's next call does not wait for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_update_and_a_removal_cancel_the_start_the_keeper_makes() {
        let rig = update_rig();
        let mut app = rig.add_app(true);
        app.autostart = true;
        put(&mut rig.kernel.lock().unwrap(), &app, UPDATE_NOW).unwrap();
        rig.helper.app_unready(true);
        let (draining, drained) = rig.helper.pause_app_drain();
        let keeper = rig.keep();
        until("the keeper's guest", || rig.helper.app_starts().len() == 1).await;
        assert_eq!(rig.node.app_state(&rig.record("workit")), "starting");

        let asked = Instant::now();
        std::thread::scope(|threads| {
            let update = threads
                .spawn(|| rig.approved_update(&json!({"name":"workit","digest":NEW_DIGEST})));
            // The old version is told to stop, and the new one comes up.
            draining
                .recv_timeout(Duration::from_secs(10))
                .expect("the update cancels the keeper's start");
            rig.helper.app_unready(false);
            drop(drained);
            assert_eq!(update.join().unwrap().unwrap()["updated"], true);
        });
        assert!(asked.elapsed() < Duration::from_secs(20));
        until("the keeper runs the new version", || {
            rig.node.app_address(&app.entry_id()).is_some()
        })
        .await;
        assert!(rig.pinned(&app));

        // The same while the image of a start is being fetched, which nothing here ever lets finish.
        rig.execute(
            "instance_stop",
            json!({"project":app.project,"instance":app.instance}),
        )
        .unwrap();
        let (reached, fetching) = std::sync::mpsc::channel();
        let (_go, on_go) = tokio::sync::oneshot::channel();
        *rig.fetch_gate.lock().unwrap() = Some((reached, on_go));
        let mut stopped = rig.record("workit");
        stopped.start = true;
        put(&mut rig.kernel.lock().unwrap(), &stopped, UPDATE_NOW).unwrap();
        fetching
            .recv_timeout(Duration::from_secs(10))
            .expect("the keeper fetches again");
        let asked = Instant::now();
        rig.execute("service_remove", json!({"name":"workit"}))
            .unwrap();
        assert!(asked.elapsed() < Duration::from_secs(5));
        assert!(rig.helper.jails().is_empty());
        keeper.abort();
        rig.node.shutdown().await;
    }

    /// A restart asks for the app to run, as its record did: a start that fails then is made again by the keeper.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_restart_whose_start_fails_is_finished_by_the_keeper() {
        let rig = update_rig();
        let mut app = rig.add_app(true);
        app.autostart = true;
        put(&mut rig.kernel.lock().unwrap(), &app, UPDATE_NOW).unwrap();
        let instance = json!({"project":app.project,"instance":app.instance});
        let runs = || rig.node.app_address(&app.entry_id()).is_some();
        let keeper = rig.keep();
        until("the app runs", runs).await;

        rig.helper.fail_app_starts(1);
        assert!(rig.execute("instance_restart", instance.clone()).is_err());
        assert!(rig.record("workit").start, "the restart dropped the wish");
        until("the keeper starts it", runs).await;
        assert!(rig.pinned(&app));
        assert!(rig.routed());

        // Nor does one drop it whose guest cannot be ended, or whose record cannot be written once it runs.
        rig.helper.fail_ends(1);
        assert!(rig.execute("instance_restart", instance.clone()).is_err());
        assert_eq!(rig.node.app_state(&rig.record("workit")), "stopping");
        put_faults(&[(0, false)]);
        assert!(rig.execute("instance_restart", instance.clone()).is_err());
        assert!(rig.record("workit").start && runs() && rig.routed());

        // Nobody asked for an app that was stopped until its restart succeeds.
        rig.execute("instance_stop", instance.clone()).unwrap();
        rig.helper.fail_app_starts(1);
        assert!(rig.execute("instance_restart", instance.clone()).is_err());
        assert!(!rig.record("workit").start);
        rig.execute("instance_restart", instance).unwrap();
        assert!(rig.record("workit").start && runs());
        keeper.abort();
        rig.node.shutdown().await;
    }

    /// Reproduces the race between `stop_app` and `start_app` during `instance_restart`:
    /// while `Workloads::restart` is live, the keeper must stay off so the restart's own start
    /// runs first, and the keeper only takes over once the failed restart drops its guard.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_restart_holds_the_keeper_until_its_own_start_finishes() {
        let rig = update_rig();
        let mut app = rig.add_app(true);
        app.autostart = true;
        put(&mut rig.kernel.lock().unwrap(), &app, UPDATE_NOW).unwrap();
        let id = app.entry_id();
        let runs = || rig.node.app_address(&id).is_some();
        let keeper = rig.keep();
        until("the app runs", runs).await;
        assert_eq!(rig.helper.app_starts().len(), 1);

        let restart = rig.node.restart(&id);
        tokio::task::block_in_place(|| rig.node.stop_app(&id)).unwrap();
        // Add a second autostart app sorted after `app` in `wanted` (BTreeMap): once the keeper
        // starts it, we know at least one full keeper pass inspected `app` while `restart` held it.
        let mut canary = rig.add_named_app("z-canary", true);
        canary.autostart = true;
        put(&mut rig.kernel.lock().unwrap(), &canary, UPDATE_NOW).unwrap();
        let canary_id = canary.entry_id();
        assert!(canary_id > id);
        until("the keeper starts the canary past the held app", || {
            rig.node.app_address(&canary_id).is_some()
        })
        .await;
        assert!(
            !runs(),
            "the keeper must not start the app while a restart is under way"
        );
        assert_eq!(
            rig.helper.app_starts().len(),
            2,
            "only the initial app start and the canary start should have run"
        );
        rig.helper.fail_app_starts(1);
        let err = tokio::task::block_in_place(|| rig.node.start_app(app.clone())).unwrap_err();
        assert!(
            err.contains("app start failed"),
            "the restart's own start must hit the armed start failure, got: {err}"
        );
        assert!(!runs());
        drop(restart);
        until("the keeper starts it after the failed restart", runs).await;
        assert_eq!(rig.helper.app_starts().len(), 3);
        assert!(rig.pinned(&app));
        assert!(rig.routed());
        keeper.abort();
        rig.node.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_restart_that_arca_ends_in_is_finished_by_the_next_arca() {
        for ends_in in ["stop", "start"] {
            let rig = update_rig();
            let mut app = rig.add_app(true);
            app.autostart = true;
            put(&mut rig.kernel.lock().unwrap(), &app, UPDATE_NOW).unwrap();
            let id = app.entry_id();
            let instance = json!({"project":app.project,"instance":app.instance});
            let keeper = rig.keep();
            until("the app runs", || rig.node.app_address(&id).is_some()).await;

            let handle = tokio::runtime::Handle::current();
            let (draining, drained) = rig.helper.pause_app_drain();
            rig.helper.app_unready(ends_in == "start");
            tokio::task::block_in_place(|| {
                std::thread::scope(|threads| {
                    let restart = threads.spawn(|| rig.execute("instance_restart", instance));
                    draining.recv_timeout(Duration::from_secs(10)).unwrap();
                    let end = || {
                        // What the next Arca reads, were this one to end here.
                        let kept = rig.record("workit").start;
                        assert!(kept, "the restart dropped the wish in its {ends_in}");
                        assert!(
                            !rig.routed(),
                            "a request may reach the app in its {ends_in}"
                        );
                        handle.block_on(rig.node.shutdown());
                    };
                    if ends_in == "stop" {
                        let ending = threads.spawn(end);
                        handle.block_on(until("the end", || rig.node.is_ending()));
                        drop(drained);
                        ending.join().unwrap();
                    } else {
                        drop(drained);
                        handle.block_on(until("the restart's guest", || {
                            rig.helper.app_starts().len() == 2
                        }));
                        end();
                    }
                    assert!(restart.join().unwrap().is_err(), "Arca is ending");
                });
            });
            assert!(rig.helper.jails().is_empty());

            keeper.abort();
            let _ = keeper.await;
            let rig = rig.reopen();
            let keeper = rig.keep();
            until("the next Arca runs it", || {
                rig.node.app_address(&id).is_some()
            })
            .await;
            keeper.abort();
            rig.node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn service_status_says_that_the_host_has_no_memory_for_an_app() {
        let rig = update_rig();
        let mut app = rig.add_app(true);
        app.autostart = true;
        put(&mut rig.kernel.lock().unwrap(), &app, UPDATE_NOW).unwrap();
        let status = || {
            tokio::task::block_in_place(|| {
                rig.result("service_status", json!({"name": "workit"}), &doctor())
            })
        };
        rig.node.set_free_memory(Some(7));
        let keeper = rig.keep();
        until("a refusal", || status().get("note").is_some()).await;
        let refused = status();
        assert_eq!(refused["state"], "idle");
        let note = refused["note"].as_str().unwrap();
        assert!(note.ends_with("and the host has 7 MiB free"), "{note}");
        rig.node.set_free_memory(None);
        until("the app runs", || status()["state"] == "running").await;
        assert!(status().get("note").is_none());
        keeper.abort();
        rig.node.shutdown().await;
    }

    /// Its start is the one that is not cancelled: refused, the update would roll back, and there is no time for that.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_update_goes_on_as_arca_ends() {
        let rig = update_rig();
        let app = rig.add_app(true);
        rig.start(&app);
        rig.helper.app_unready(true);
        let handle = tokio::runtime::Handle::current();
        tokio::task::block_in_place(|| {
            std::thread::scope(|threads| {
                let update = threads
                    .spawn(|| rig.approved_update(&json!({"name":"workit","digest":NEW_DIGEST})));
                handle.block_on(until("the new version", || {
                    rig.helper.app_starts().len() == 2
                }));
                handle.block_on(rig.node.shutdown());
                assert_eq!(rig.helper.jails().len(), 1);
                rig.helper.app_unready(false);
                assert_eq!(update.join().unwrap().unwrap()["updated"], true);
            });
        });
        assert!(rig.record("workit").start);
        assert!(!rig.node.is_suppressed(&app.entry_id()));
        tokio::task::block_in_place(|| rig.node.stop_app(&app.entry_id())).unwrap();
    }

    /// The standalone Omni of `images/omni-app`, from its approved create to its removal, on a node whose keeper runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_standalone_omni_runs_by_itself_and_keeps_its_volume_until_it_is_removed() {
        let running = |rig: &UpdateRig, id: &str| rig.node.app_address(id).is_some();

        let rig = update_rig();
        // The file lacks only the digest its image gets when it is published.
        let mut template: Value =
            serde_json::from_str(include_str!("../../../images/omni-app/omni.json")).unwrap();
        assert!(template.get("digest").is_none());
        template["digest"] = json!(format!("sha256:{}", "a".repeat(64)));
        let file = rig.cfg.state_dir.join("templates/omni.json");
        fs::write(&file, template.to_string()).unwrap();

        let keeper = rig.keep();
        rig.execute("service_create", json!({"name":"omni","template":"omni"}))
            .unwrap();
        let made = rig.record("omni");
        let id = made.entry_id();
        assert_eq!(crate::workloads::volume(&made).unwrap(), Some(500 << 30));
        let resources = crate::workloads::resources(&made);
        assert_eq!((resources.cpu, resources.memory_mib), (2, 4096));
        until("the new Omni runs", || running(&rig, &id)).await;
        assert!(rig.pinned(&made));
        let (_, start) = rig.helper.app_starts().pop().unwrap();
        assert_eq!((start.uid, start.gid), (1000, 1000));
        assert_eq!(start.data_mount, "/data");
        assert_eq!(
            (start.health_port, start.health_path.as_str()),
            (8882, "/api/v2/info")
        );
        // The key reaches the guest as a file. Nothing is linked: Omni finds its database inside the guest.
        assert_eq!(start.secrets.keys().collect::<Vec<_>>(), ["OMNI_API_KEY"]);
        assert!(start.secrets["OMNI_API_KEY"].starts_with("omni_sk_"));
        assert!(start.env.is_empty() && start.secret_env.is_empty());
        let disk = format!("{}.ext4", made.id.as_ref().unwrap());
        let volume = rig.helper.store().join(".workload-data/apps").join(disk);
        fs::write(&volume, b"messages").unwrap();

        // An update runs the new image, on the same volume.
        rig.approved_update(&json!({"name":"omni","digest":NEW_DIGEST}))
            .unwrap();
        assert!(rig.pinned(&made));
        assert_eq!(fs::read(&volume).unwrap(), b"messages");

        // Arca restarts: nobody asks for the app, and it runs again.
        keeper.abort();
        rig.node.shutdown().await;
        let rig = rig.reopen();
        assert!(!running(&rig, &id));
        let keeper = rig.keep();
        until("Omni runs after a restart", || running(&rig, &id)).await;
        assert_eq!(fs::read(&volume).unwrap(), b"messages");

        // Its owner stops it: neither the keeper nor another restart brings it back, and instance_start does.
        let target = json!({"project":made.project,"instance":made.instance});
        rig.execute("instance_stop", target).unwrap();
        keeper.abort();
        rig.node.shutdown().await;
        let rig = rig.reopen();
        let keeper = rig.keep();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!running(&rig, &id));
        rig.instance_start(&rig.record("omni")).unwrap();
        assert!(running(&rig, &id));

        rig.execute("service_remove", json!({"name":"omni"}))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!running(&rig, &id));
        assert!(!volume.exists());
        keeper.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn alex_template_generates_its_token_and_keeps_state_on_upgrade_and_rollback() {
        use arca_mvm_engine::helper::{Command, WorkloadData};

        let rig = update_rig();
        crate::cmd_templates::install_into(&rig.cfg.state_dir.join("templates"), false).unwrap();
        rig.execute("service_create", json!({"name":"alex","template":"alex"}))
            .unwrap();
        let host = "alex.example.com";
        rig.result(
            "route_add",
            json!({"hostname":host,"instance":"alex","port":7700}),
            &doctor(),
        );
        let before = rig.record("alex");
        assert_eq!(before.ports, [7700]);
        assert_eq!(before.workload_routes[host].port, 7700);
        assert_eq!(crate::workloads::volume(&before).unwrap(), Some(20 << 30));
        let secrets = rig.cfg.state_dir.join("secrets");
        let secret = |key| service::secret_file(&secrets, &before.entry_id(), key).unwrap();
        let token = fs::read_to_string(secret("alex_daemon_token")).unwrap();
        assert_eq!(token.len(), 32);
        assert!(!secret("alex_api_key").exists());
        rig.start(&before);

        // The fake helper backs the app's data disk with a file. Leave a marker on that disk.
        let disk = format!("{}.ext4", before.id.as_ref().unwrap());
        let volume = rig.helper.store().join(".workload-data/apps").join(&disk);
        assert!(volume.is_file());
        fs::write(&volume, b"repository").unwrap();
        let original = &before.workload_app.as_ref().unwrap().image;
        let (image, digest) = original.split_once('@').unwrap();
        for target in [NEW_DIGEST, digest] {
            let answer = rig
                .approved_update(&json!({"name":"alex","digest":target}))
                .unwrap();
            assert_eq!(answer["restarted"], true);
            let after = rig.record("alex");
            let mut expected = before.clone();
            expected.workload_app.as_mut().unwrap().image = format!("{image}@{target}");
            expected.source = after.source.clone();
            assert_eq!(json!(after), json!(expected));
            assert_eq!(fs::read(&volume).unwrap(), b"repository");
            assert!(fs::read_to_string(secret("alex_daemon_token")).unwrap() == token);
            assert!(rig.node.has_live_routes(&after));
        }
        // A failed upgrade also restores the original image and reattaches the same disk.
        rig.helper.fail_app_starts(1);
        let error = rig
            .approved_update(&json!({"name":"alex","digest":NEW_DIGEST}))
            .unwrap_err();
        assert!(matches!(error, CallError::Refused { code, .. } if code == "rolled_back"));
        assert_eq!(json!(rig.record("alex")), json!(before));
        assert!(rig.node.has_live_routes(&before));
        assert_eq!(fs::read(&volume).unwrap(), b"repository");
        let attachments = rig
            .helper
            .commands()
            .into_iter()
            .filter_map(|command| match command {
                Command::JailImage {
                    data: WorkloadData::Persistent(name),
                    ..
                } => Some(name),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(attachments, vec![disk; 5]);
        let starts = rig.helper.app_starts();
        assert_eq!(starts.len(), 4);
        for (_, start) in starts {
            assert_eq!(start.entrypoint, "/usr/local/bin/alex-serve");
            assert!(
                start
                    .args
                    .windows(2)
                    .any(|pair| pair == ["--token-file", "/run/arca-secrets/alex_daemon_token"])
            );
            assert_eq!(start.secrets.len(), 1);
            assert!(start.secrets["alex_daemon_token"] == token);
            assert_eq!((start.uid, start.gid), (1000, 1000));
            assert_eq!(start.data_mount, "/alex");
            assert_eq!(start.health_port, 7700);
            assert_eq!(start.health_path, "/_alex/healthz");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_running_app_moves_to_the_new_digest_and_keeps_its_volume_secrets_and_routes() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        assert!(rig.node.app_address(&before.entry_id()).is_some());
        let answer = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap();
        assert_eq!(
            answer,
            json!({
                "updated": true, "service": "workit", "digest": NEW_DIGEST, "snapshot": null,
                "restarted": true,
                "message": format!("service workit runs {NEW_DIGEST} and answered its health check within 120 seconds"),
            })
        );
        arca_api::conforms(
            &(arca_api::verb("service_update").unwrap().result)(),
            &answer,
        )
        .unwrap();
        let after = rig.record("workit");
        assert_eq!(after.workload_app.as_ref().unwrap().image, new_image());
        assert_eq!(
            after.source["alias"],
            format!("automagik-si/workit@{NEW_DIGEST}")
        );
        // Everything but the image and the source is the record it was: the id names the data volume.
        let mut expected = before.clone();
        expected.workload_app.as_mut().unwrap().image = new_image();
        expected.source = after.source.clone();
        assert_eq!(json!(after), json!(expected));
        assert_eq!(after.id, before.id);
        assert_eq!(after.secret_refs, before.secret_refs);
        assert_eq!(after.workload_routes, before.workload_routes);
        let secret = service::secret_file(
            &rig.cfg.state_dir.join("secrets"),
            &after.entry_id(),
            "WK_MCP_MASTER_KEY",
        )
        .unwrap();
        assert_eq!(fs::read_to_string(secret).unwrap(), SECRET_VALUE);
        // Both images were built before anything was stopped, then the new version booted from its built root with the
        // same secret: the registry was not asked again.
        assert_eq!(
            *rig.pulled.lock().unwrap(),
            [old_image(), new_image(), old_image()]
        );
        let starts = rig.helper.app_starts();
        assert_eq!(starts.len(), 2);
        let (_, started) = starts.last().unwrap();
        assert_eq!(started.secrets["WK_MCP_MASTER_KEY"], SECRET_VALUE);
        assert_eq!(started.data_mount, "/data");
        assert_eq!(started.ephemeral_mounts, before.ephemeral_mounts);
        assert_eq!(started.env["WK_ARTIFACT_DIR"], "/run/workit-artifacts");
        assert!(rig.node.app_address(&after.entry_id()).is_some());
        // It was started explicitly, and runs pinned on the new version as it did on the old.
        assert!(rig.pinned(&after));
        assert!(rig.node.router.unregister("workit.example.com"));
        let journal = rig.journal();
        assert_eq!(
            steps(&journal),
            [
                ("begin".into(), true),
                ("pull".into(), true),
                ("pull".into(), true),
                ("record".into(), true),
                ("stop".into(), true),
                ("start".into(), true),
                ("end".into(), true),
            ]
        );
        assert!(
            journal
                .iter()
                .all(|line| line["entry"] == after.entry_id() && line["service"] == "workit")
        );
        assert!(!rig.journal_text().contains(SECRET_VALUE));
        assert!(!service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(after.entry_id()),
            "workit"
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_app_moves_its_record_and_stays_stopped() {
        let rig = update_rig();
        let before = rig.add_app(false);
        let answer = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap();
        assert_eq!(answer["updated"], true);
        assert_eq!(answer["restarted"], false);
        let after = rig.record("workit");
        assert!(!after.start);
        assert_eq!(after.workload_app.as_ref().unwrap().image, new_image());
        assert_eq!(after.id, before.id);
        assert!(rig.helper.app_starts().is_empty());
        assert!(rig.node.app_address(&after.entry_id()).is_none());
        assert!(!rig.node.router.unregister("workit.example.com"));
        assert_eq!(after.workload_routes, before.workload_routes);
        assert_eq!(*rig.pulled.lock().unwrap(), [new_image()]);
        assert_eq!(
            steps(&rig.journal()),
            [
                ("begin".into(), true),
                ("pull".into(), true),
                ("record".into(), true),
                ("end".into(), true),
            ]
        );
    }

    const WORKIT_MOUNT: &str = "/run/workit-artifacts (128 MiB, mode 0700)";

    fn card_row<'a>(card: &'a Value, label: &str) -> &'a str {
        card["details"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["label"] == label)
            .and_then(|row| row["value"].as_str())
            .unwrap_or_else(|| panic!("missing {label} in {}", card["details"]))
    }

    fn assert_mount_card(card: &Value, summary: &str, label: &str, from: &str, to: &str) {
        assert_eq!(card["summary"], summary);
        assert_eq!(card_row(card, label), "its ephemeral mounts");
        assert_eq!(card_row(card, "Previous ephemeral mounts"), from);
        assert_eq!(card_row(card, "New ephemeral mounts"), to);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ephemeral_mount_cards_show_template_changes_before_approval() {
        let rig = update_rig();
        let mut app = rig.add_app(false);
        let path = rig.cfg.state_dir.join("templates/workit.json");
        let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let check = |mounts: Value, from: &str, to: &str| {
            let mut template = original.clone();
            template["ephemeralMounts"] = mounts;
            fs::write(&path, template.to_string()).unwrap();
            let update = rig
                .propose(&json!({"name":"workit","digest":NEW_DIGEST,"withTemplate":true}))
                .unwrap();
            assert_mount_card(
                &update,
                "Update the service workit to a new image and make it what its template says now: its ephemeral mounts (one restart)",
                "Template changes",
                from,
                to,
            );
            let card = rig
                .propose_action("service_reconfigure", &json!({"name":"workit"}))
                .unwrap();
            assert_mount_card(
                &card,
                "Reconfigure the service workit as its template says now: its ephemeral mounts (restarting it once if it runs)",
                "Changes",
                from,
                to,
            );
            rig.approve(&update).unwrap();
            rig.approve(&card).unwrap();
        };
        for (field, value, shown) in [
            (
                "sizeMib",
                json!(64),
                "/run/workit-artifacts (64 MiB, mode 0700)",
            ),
            (
                "mode",
                json!("0750"),
                "/run/workit-artifacts (128 MiB, mode 0750)",
            ),
            ("path", json!("/run/new"), "/run/new (128 MiB, mode 0700)"),
        ] {
            let mut mounts = original["ephemeralMounts"].clone();
            mounts[0][field] = value;
            check(mounts, WORKIT_MOUNT, shown);
        }
        check(json!([]), WORKIT_MOUNT, "none");
        app.ephemeral_mounts.clear();
        put(&mut rig.kernel.lock().unwrap(), &app, UPDATE_NOW).unwrap();
        check(original["ephemeralMounts"].clone(), "none", WORKIT_MOUNT);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ephemeral_mount_switch_cards_cannot_be_masked_by_a_caller_binding() {
        let rig = dual_rig();
        // Create an Incus service before installing the template's Firecracker variant.
        let path = rig.cfg.state_dir.join("templates/workit.json");
        let original = fs::read(&path).unwrap();
        fs::write(
            &path,
            json!({
                "name":"workit","kind":"oci","image":"ghcr.io/automagik-si/workit",
                "digest":OLD_DIGEST,"ports":[8080],"env":{},"publishable":false
            })
            .to_string(),
        )
        .unwrap();
        rig.call(
            "service_create",
            json!({"name":"other","template":"workit"}),
            &doctor(),
        )
        .unwrap();
        assert_eq!(rig.record("other").runtime, Runtime::Incus);
        fs::write(&path, original).unwrap();
        let app = rig.add_app(false);
        let workload = json!({"id":app.id,"image":app.workload_app.unwrap().image,"ephemeralMounts":app.ephemeral_mounts});
        for (name, runtime, from, to) in [
            ("workit", "incus", WORKIT_MOUNT, "none"),
            ("other", "firecracker", "none", WORKIT_MOUNT),
        ] {
            for (action, args) in [
                (
                    "service_reconfigure",
                    json!({"name":name,"runtime":runtime,"workload":workload}),
                ),
                (
                    "service_reconfigure",
                    json!({"name":name,"workload":workload}),
                ),
                (
                    "service_update",
                    json!({"name":name,"digest":NEW_DIGEST,"workload":workload}),
                ),
            ] {
                assert!(
                    matches!(rig.propose_action(action, &args),
                    Err(CallError::Invalid(message)) if message.starts_with("workload:")),
                    "{action} {args}"
                );
            }
            let card = rig
                .propose_action(
                    "service_reconfigure",
                    &json!({"name":name,"runtime":runtime}),
                )
                .unwrap();
            assert!(card["args"].get("workload").is_none());
            assert_mount_card(
                &card,
                &format!("Switch service {name} to the {runtime} runtime"),
                "Template changes",
                from,
                to,
            );
            assert_eq!(card_row(&card, "Runtime"), runtime);
            if runtime == "firecracker" {
                let content =
                    service::load_template_content(&rig.cfg.state_dir.join("templates"), "workit")
                        .unwrap();
                assert_eq!(
                    card_row(&card, "Template content"),
                    content.bound().unwrap()
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mount_reconfigure_requires_a_passkey_for_approval_and_grant_consumption() {
        let rig = update_rig();
        let app = rig.add_app(false);
        let path = rig.cfg.state_dir.join("templates/workit.json");
        let mut template: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        template["ephemeralMounts"][0]["sizeMib"] = json!(64);
        fs::write(path, template.to_string()).unwrap();

        let action = ActionKind::ServiceReconfigure.as_str();
        let card = rig
            .propose_action(action, &json!({"name":"workit"}))
            .unwrap();
        let args = &card["args"];
        assert_eq!(args["workload"]["id"], json!(app.id));
        assert_eq!(
            args["changes"]["ephemeralMounts"]["to"],
            template["ephemeralMounts"]
        );
        let id = card["id"].as_str().unwrap();
        let mut kernel = rig.kernel.lock().unwrap();
        let proposal = kernel
            .action_proposals()
            .iter()
            .find(|p| p.id == id)
            .unwrap();
        assert!(!proposal.for_session());
        let created = proposal.created_ms;
        assert!(matches!(
            kernel.approve_action_in_terminal(id, "admin", created, UPDATE_NOW),
            Err(crate::kernel::ActionApprovalError::PasskeyOnly)
        ));
        for passkey in [false, true] {
            let grant = kernel.arm_grant_for_test(action, args, passkey);
            assert_eq!(kernel.consume_action_grant(action, args, &grant), passkey);
        }
    }

    /// An Incus app with `autostart` keeps the flag when it moves to Firecracker, where nothing has ever started it but a
    /// request or `instance_start`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_app_moved_from_incus_is_not_started_by_an_arca_that_keeps_apps() {
        use std::io::{Read, Write};
        let rig = dual_rig();
        let path = rig.cfg.state_dir.join("templates/workit.json");
        let firecracker = fs::read(&path).unwrap();
        fs::write(
            &path,
            json!({
                "name":"workit","kind":"oci","image":"ghcr.io/automagik-si/workit",
                "digest":OLD_DIGEST,"ports":[8080],"env":{},"publishable":false,"autostart":true
            })
            .to_string(),
        )
        .unwrap();
        rig.execute(
            "service_create",
            json!({"name":"moved","template":"workit"}),
        )
        .unwrap();
        fs::write(&path, firecracker).unwrap();
        let made = rig.record("moved");
        // This rig has no lifecycle for Incus instances, so the instance is stopped as Arca would stop it.
        let body = r#"{"action":"stop"}"#;
        let mut incus =
            std::os::unix::net::UnixStream::connect(rig.incus.as_ref().unwrap().socket()).unwrap();
        write!(
            incus,
            "PUT /1.0/instances/{}/state?project={} HTTP/1.1\r\nHost: incus\r\nContent-Length: {}\r\n\r\n{body}",
            made.instance,
            made.project,
            body.len()
        )
        .unwrap();
        assert!(incus.read(&mut [0; 64]).unwrap() > 0);
        rig.execute(
            "service_reconfigure",
            json!({"name":"moved","runtime":"firecracker"}),
        )
        .unwrap();
        // It ran when Arca was updated, after an `instance_start`.
        let mut moved = rig.record("moved");
        assert!(moved.runtime == Runtime::Firecracker && moved.autostart);
        moved.start = true;
        put(&mut rig.kernel.lock().unwrap(), &moved, UPDATE_NOW).unwrap();
        let mut created = rig.add_app(true);
        created.autostart = true;
        put(&mut rig.kernel.lock().unwrap(), &created, UPDATE_NOW).unwrap();

        let keeper = rig.keep();
        until("the created app runs", || {
            rig.node.app_address(&created.entry_id()).is_some()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(rig.node.app_state(&moved), "idle");
        assert_eq!(rig.helper.app_starts().len(), 1);
        keeper.abort();
        rig.node.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn runtime_switch_cards_show_only_node_computed_changes() {
        let rig = dual_rig();
        let mut app = rig.add_app(false);
        let args = json!({"name":"workit","runtime":"incus"});
        let mut forged = args.clone();
        forged["changes"] = json!({"environment":[
            {"key":"FORGED","change":"updated","was":"old","value":"new"}
        ]});
        // Exercise both replacement and removal when the node has no changes to show.
        for with_mounts in [true, false] {
            if !with_mounts {
                app.ephemeral_mounts.clear();
                put(&mut rig.kernel.lock().unwrap(), &app, UPDATE_NOW).unwrap();
            }
            let clean = rig.propose_action("service_reconfigure", &args).unwrap();
            let card = rig.propose_action("service_reconfigure", &forged).unwrap();
            assert_eq!(card["args"], clean["args"]);
            assert_eq!(card["details"], clean["details"]);
            if with_mounts {
                assert_eq!(
                    card["args"]["changes"],
                    json!({
                        "ephemeralMounts":{"from":app.ephemeral_mounts,"to":[]}
                    })
                );
                assert_eq!(card_row(&card, "Previous ephemeral mounts"), WORKIT_MOUNT);
                assert_eq!(card_row(&card, "New ephemeral mounts"), "none");
            } else {
                assert!(card["args"].get("changes").is_none());
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ephemeral_mount_bindings_exclude_runtime_switch_fields() {
        let rig = update_rig();
        let app = rig.add_app(false);
        let args = json!({"name":"workit"});
        let card = rig.propose_action("service_reconfigure", &args).unwrap();
        let entries = rig.kernel.lock().unwrap().entries().to_vec();
        let stale = |args: &Value| {
            service_update::stale_binding(
                ActionKind::ServiceReconfigure,
                args,
                &entries,
                &rig.cfg.state_dir,
            )
        };
        assert!(stale(&card["args"]).is_none());
        for (key, value) in [
            ("runtime", json!("incus")),
            ("runtimeTemplateDigest", json!("a".repeat(64))),
        ] {
            let mut mixed = card["args"].clone();
            mixed[key] = value;
            assert!(stale(&mixed).is_some());
            assert!(
                matches!(app_update_target(&rig.cfg.state_dir, &app, &mixed, true),
                Err(CallError::Invalid(message)) if message.starts_with(key))
            );
        }
        for args in [
            json!({"name":"workit","runtime":"firecracker"}),
            json!({"name":"workit","runtime":"firecracker","runtimeTemplateDigest":"a".repeat(64)}),
            json!({"name":"workit","runtimeTemplateDigest":"a".repeat(64)}),
        ] {
            assert!(
                matches!(rig.propose_action("service_reconfigure", &args),
                Err(CallError::Invalid(message)) if message.starts_with("runtime")),
                "{args}"
            );
        }
        let result = rig.run(&rig.approve(&card).unwrap()).unwrap();
        assert_eq!(result["reconfigured"], false);
        assert_eq!(
            result["message"],
            "the service already matches its template; nothing was changed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tenant_ephemeral_mount_proposals_refuse_explicit_runtimes() {
        let rig = zero_rig(zero_policy(), false);
        rig.create_tenant(TENANT_A).unwrap();
        rig.result(
            "service_create",
            app_args(TENANT_A, "web"),
            &tenant_caller(TENANT_A),
        );
        let mut args = json!({"name":"web","tenant":TENANT_A});
        let card = rig.propose_action("service_reconfigure", &args).unwrap();
        assert!(card["args"]["workload"]["id"].is_string());
        for runtime in ["firecracker", "incus"] {
            args["runtime"] = json!(runtime);
            assert!(matches!(rig.propose_action("service_reconfigure", &args),
                Err(CallError::Invalid(message)) if message.starts_with("runtime:")));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ephemeral_mount_changes_are_bound_applied_and_rolled_back() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let path = rig.cfg.state_dir.join("templates/workit.json");
        let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let write = |value: &Value| fs::write(&path, value.to_string()).unwrap();
        let mut template = original.clone();
        let args = json!({"name":"workit", "digest":NEW_DIGEST, "withTemplate":true});
        template["ephemeralMounts"][0]["path"] = json!("/data/sub");
        write(&template);
        assert!(rig.propose(&args).is_err());
        assert!(
            rig.propose_action("service_reconfigure", &json!({"name":"workit"}))
                .is_err()
        );

        template = original.clone();
        template["ephemeralMounts"][0]["sizeMib"] = json!(64);
        write(&template);
        let card = rig.propose(&args).unwrap();
        let changes = &card["args"]["changes"];
        assert_eq!(
            changes["ephemeralMounts"]["from"],
            original["ephemeralMounts"]
        );
        assert_eq!(
            changes["ephemeralMounts"]["to"],
            template["ephemeralMounts"]
        );
        write(&original);
        assert!(rig.approve(&card).is_err());
        write(&template);
        rig.helper.fail_app_starts(1);
        let error = rig.approved_update(&args).unwrap_err();
        assert!(
            matches!(error, CallError::Refused { ref code, .. } if code == "rolled_back"),
            "{error:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert_eq!(
            rig.helper.app_starts().last().unwrap().1.ephemeral_mounts,
            before.ephemeral_mounts
        );
        let answer = rig.approved_update(&args).unwrap();
        assert_eq!(answer["changes"], *changes);
        assert_eq!(rig.record("workit").ephemeral_mounts[0].size_mib, 64);
        assert_eq!(
            rig.helper.app_starts().last().unwrap().1.ephemeral_mounts[0].size_mib,
            64
        );

        // An image-only update keeps the approved settings even if the installed template changes.
        write(&original);
        rig.approved_update(&json!({"name":"workit","digest":OLD_DIGEST}))
            .unwrap();
        assert_eq!(rig.record("workit").ephemeral_mounts[0].size_mib, 64);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconfigure_removes_and_restores_mounts_and_their_environment() {
        let rig = update_rig();
        let before = rig.add_app(false);
        let path = rig.cfg.state_dir.join("templates/workit.json");
        let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut removed = original.clone();
        removed.as_object_mut().unwrap().remove("ephemeralMounts");
        removed["env"]
            .as_object_mut()
            .unwrap()
            .remove("WK_ARTIFACT_DIR");
        for (template, change) in [(&removed, "removed"), (&original, "added")] {
            fs::write(&path, template.to_string()).unwrap();
            let card = rig
                .propose_action("service_reconfigure", &json!({"name":"workit"}))
                .unwrap();
            let changes = &card["args"]["changes"];
            assert_eq!(changes["environment"][0]["change"], change);
            assert_eq!(changes["environment"][0]["key"], "WK_ARTIFACT_DIR");
            let answer = rig.run(&rig.approve(&card).unwrap()).unwrap();
            assert_eq!(answer["changes"], *changes);
            assert_eq!(answer["reconfigured"], true);
            assert_eq!(answer["restarted"], false);
            let after = rig.record("workit");
            assert_eq!(
                json!(after.ephemeral_mounts),
                changes["ephemeralMounts"]["to"]
            );
            assert_eq!(json!(after.workload_app.unwrap().env), template["env"]);
        }
        assert_eq!(json!(rig.record("workit")), json!(before));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconfigure_syncs_optional_secrets_for_service_secret_set_and_keeps_existing_refs() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let secret_set = rig.handler("service_secret_set");
        let set = |key: &str, value: &str| {
            tokio::task::block_in_place(|| {
                secret_set.call(
                    json!({"name": "workit", "key": key, "value": value}),
                    &doctor(),
                )
            })
        };
        assert!(matches!(
            set("desktop_mcp_token", "desktop-secret-value-123"),
            Err(CallError::Refused { message, .. })
                if message.contains("does not declare this secret")
        ));

        let path = rig.cfg.state_dir.join("templates/workit.json");
        let mut template: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        template["secrets"]
            .as_array_mut()
            .unwrap()
            .push(json!("desktop_mcp_token"));
        template["optionalSecrets"]
            .as_array_mut()
            .unwrap()
            .push(json!("desktop_mcp_token"));
        fs::write(&path, template.to_string()).unwrap();

        let card = rig
            .propose_action("service_reconfigure", &json!({"name": "workit"}))
            .unwrap();
        let changes = &card["args"]["changes"];
        assert_eq!(
            changes["secrets"],
            json!([{"name": "desktop_mcp_token", "change": "declared"}])
        );
        assert_eq!(
            card["summary"],
            "Reconfigure the service workit as its template says now: 1 secret (restarting it once if it runs)"
        );
        assert_eq!(card_row(&card, "Changes"), "1 secret");
        assert_eq!(
            card_row(&card, "Secret desktop_mcp_token"),
            "added: secret, value set separately"
        );
        assert!(!card.to_string().contains(SECRET_VALUE));

        let answer = rig.run(&rig.approve(&card).unwrap()).unwrap();
        assert_eq!(answer["reconfigured"], true);
        assert_eq!(answer["restarted"], true);
        assert_eq!(answer["changes"], *changes);

        let after = rig.record("workit");
        let app = after.workload_app.as_ref().unwrap();
        assert!(app.secrets.iter().any(|key| key == "desktop_mcp_token"));
        assert!(
            app.optional_secrets
                .iter()
                .any(|key| key == "desktop_mcp_token")
        );
        assert_eq!(after.secret_refs, before.secret_refs);
        let master_file = service::secret_file(
            &rig.cfg.state_dir.join("secrets"),
            &after.entry_id(),
            "WK_MCP_MASTER_KEY",
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&master_file).unwrap(), SECRET_VALUE);

        assert_eq!(
            set("desktop_mcp_token", "desktop-secret-value-123").unwrap(),
            json!({"ok": true})
        );
        let after_set = rig.record("workit");
        assert_eq!(
            after_set.secret_refs["WK_MCP_MASTER_KEY"],
            before.secret_refs["WK_MCP_MASTER_KEY"]
        );
        assert_eq!(
            after_set.secret_refs["desktop_mcp_token"],
            service::secret_reference(&after_set.entry_id(), "desktop_mcp_token")
        );
        let desktop_file = service::secret_file(
            &rig.cfg.state_dir.join("secrets"),
            &after_set.entry_id(),
            "desktop_mcp_token",
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(desktop_file).unwrap(),
            "desktop-secret-value-123"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_update_with_template_syncs_added_and_removed_secrets_without_leaking_values() {
        const CLIENT_SECRET: &str = "client-secret-top-secret-value";
        let rig = update_rig();
        let before = rig.add_app(false);
        let secret_set = rig.handler("service_secret_set");
        let set = |key: &str, value: &str| {
            tokio::task::block_in_place(|| {
                secret_set.call(
                    json!({"name": "workit", "key": key, "value": value}),
                    &doctor(),
                )
            })
        };
        set("WK_CLIENT_ID", CLIENT_SECRET).unwrap();
        let before_with_client = rig.record("workit");
        assert!(before_with_client.secret_refs.contains_key("WK_CLIENT_ID"));
        assert!(
            before_with_client
                .secret_refs
                .contains_key("WK_MCP_MASTER_KEY")
        );

        let path = rig.cfg.state_dir.join("templates/workit.json");
        let mut template: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for field in ["secrets", "optionalSecrets"] {
            let list = template[field].as_array_mut().unwrap();
            list.retain(|entry| entry != "WK_CLIENT_ID");
            list.push(json!("desktop_mcp_token"));
        }
        fs::write(&path, template.to_string()).unwrap();

        let args = json!({"name": "workit", "digest": NEW_DIGEST, "withTemplate": true});
        let card = rig.propose(&args).unwrap();
        let changes = &card["args"]["changes"];
        assert_eq!(
            changes["secrets"],
            json!([
                {"name": "desktop_mcp_token", "change": "declared"},
                {"name": "WK_CLIENT_ID", "change": "removed"},
            ])
        );
        assert_eq!(
            card["summary"],
            "Update the service workit to a new image and make it what its template says now: 2 secrets (one restart)"
        );
        assert_eq!(card_row(&card, "Template changes"), "2 secrets");
        assert_eq!(
            card_row(&card, "Secret desktop_mcp_token"),
            "added: secret, value set separately"
        );
        assert_eq!(
            card_row(&card, "Secret WK_CLIENT_ID"),
            "removed: the template no longer declares it"
        );
        let card_text = card.to_string();
        assert!(!card_text.contains(SECRET_VALUE));
        assert!(!card_text.contains(CLIENT_SECRET));

        let answer = rig.run(&rig.approve(&card).unwrap()).unwrap();
        assert_eq!(answer["updated"], true);
        assert_eq!(answer["changes"], *changes);
        assert!(!rig.journal_text().contains(SECRET_VALUE));
        assert!(!rig.journal_text().contains(CLIENT_SECRET));

        let after = rig.record("workit");
        let app = after.workload_app.as_ref().unwrap();
        assert_eq!(app.image, new_image());
        assert!(app.secrets.iter().any(|key| key == "desktop_mcp_token"));
        assert!(!app.secrets.iter().any(|key| key == "WK_CLIENT_ID"));
        assert!(
            app.optional_secrets
                .iter()
                .any(|key| key == "desktop_mcp_token")
        );
        assert!(!app.optional_secrets.iter().any(|key| key == "WK_CLIENT_ID"));
        assert_eq!(
            after.secret_refs["WK_MCP_MASTER_KEY"],
            before.secret_refs["WK_MCP_MASTER_KEY"]
        );
        assert!(!after.secret_refs.contains_key("WK_CLIENT_ID"));

        assert_eq!(
            set("desktop_mcp_token", "desktop-value-after-update").unwrap(),
            json!({"ok": true})
        );
        assert!(matches!(
            set("WK_CLIENT_ID", "should-be-rejected"),
            Err(CallError::Refused { message, .. })
                if message.contains("does not declare this secret")
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn template_secret_sync_fails_closed_on_missing_required_secret_and_supports_generated() {
        let rig = update_rig();
        let before = rig.add_app(false);
        let path = rig.cfg.state_dir.join("templates/workit.json");
        let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();

        // Adding a new required (non-optional, non-generated) secret fails closed before approval.
        let mut missing_new = original.clone();
        missing_new["secrets"]
            .as_array_mut()
            .unwrap()
            .push(json!("MISSING_REQUIRED_KEY"));
        fs::write(&path, missing_new.to_string()).unwrap();
        for err in [
            rig.propose_action("service_reconfigure", &json!({"name": "workit"}))
                .unwrap_err(),
            rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST, "withTemplate": true}))
                .unwrap_err(),
        ] {
            assert!(
                matches!(
                    err,
                    CallError::Refused { ref message, .. }
                        if message.contains("MISSING_REQUIRED_KEY")
                            && !message.contains(SECRET_VALUE)
                ),
                "{err:?}"
            );
        }

        // Promoting an unset optional secret to required also fails closed.
        let mut promoted = original.clone();
        promoted["optionalSecrets"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry != "WK_CLIENT_ID");
        fs::write(&path, promoted.to_string()).unwrap();
        assert!(matches!(
            rig.propose_action("service_reconfigure", &json!({"name": "workit"})),
            Err(CallError::Refused { message, .. }) if message.contains("WK_CLIENT_ID")
        ));

        // Adding a generated secret shows it on the card without writing before approval, then
        // generates it on the approved run while preserving existing secret_refs.
        let mut with_generated = original.clone();
        with_generated["secrets"]
            .as_array_mut()
            .unwrap()
            .push(json!("AUTO_GEN_KEY"));
        with_generated["generate"] = json!({"AUTO_GEN_KEY": "gen_"});
        fs::write(&path, with_generated.to_string()).unwrap();
        let gen_file = service::secret_file(
            &rig.cfg.state_dir.join("secrets"),
            &before.entry_id(),
            "AUTO_GEN_KEY",
        )
        .unwrap();

        let card = rig
            .propose_action("service_reconfigure", &json!({"name": "workit"}))
            .unwrap();
        assert!(!gen_file.exists());
        assert_eq!(
            card["args"]["changes"]["secrets"],
            json!([{"name": "AUTO_GEN_KEY", "change": "generated"}])
        );
        assert_eq!(
            card_row(&card, "Secret AUTO_GEN_KEY"),
            "added: secret, Arca makes its value now (never shown)"
        );

        let answer = rig.run(&rig.approve(&card).unwrap()).unwrap();
        assert_eq!(answer["reconfigured"], true);
        let generated = fs::read_to_string(&gen_file).unwrap();
        assert!(generated.starts_with("gen_"));
        assert!(!card.to_string().contains(&generated));
        assert!(!rig.journal_text().contains(&generated));
        let after = rig.record("workit");
        assert!(
            after
                .workload_app
                .as_ref()
                .unwrap()
                .secrets
                .iter()
                .any(|key| key == "AUTO_GEN_KEY")
        );
        assert_eq!(after.secret_refs, before.secret_refs);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_update_to_the_running_digest_changes_nothing() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let update = rig.handler("service_update");
        // No card is needed when nothing would move.
        let answer = tokio::task::block_in_place(|| {
            update.call(json!({"name": "workit", "digest": OLD_DIGEST}), &doctor())
        })
        .unwrap();
        assert_eq!(
            answer,
            json!({
                "updated": false, "service": "workit", "digest": OLD_DIGEST,
                "message": "the service already runs this digest; nothing was changed",
            })
        );
        // An approved card for it changes nothing either.
        let approved = rig
            .approved_update(&json!({"name": "workit", "digest": OLD_DIGEST}))
            .unwrap();
        assert_eq!(approved["updated"], false);
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.pulled.lock().unwrap().is_empty());
        assert!(rig.journal().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_version_that_does_not_start_is_rolled_back_to_the_old_one() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        rig.helper.fail_app_starts(1);
        let error = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST, "timeoutSeconds": 30}))
            .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rolled_back");
        assert!(message.contains("rolled back"), "{message}");
        assert!(message.contains("app start failed"), "{message}");
        assert!(!message.contains(SECRET_VALUE));
        // The old record is back and the old version runs again, pinned as it was.
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.node.app_address(&before.entry_id()).is_some());
        assert!(rig.pinned(&before));
        assert!(rig.node.router.unregister("workit.example.com"));
        assert_eq!(rig.helper.app_starts().len(), 2);
        // Neither start asked the registry: both roots were built before the old version stopped.
        assert_eq!(
            *rig.pulled.lock().unwrap(),
            [old_image(), new_image(), old_image()]
        );
        let journal = rig.journal();
        assert_eq!(
            steps(&journal),
            [
                ("begin".into(), true),
                ("pull".into(), true),
                ("pull".into(), true),
                ("record".into(), true),
                ("stop".into(), true),
                ("start".into(), false),
                ("stop".into(), true),
                // The old version runs before its record, and with it its routes, comes back.
                ("start".into(), true),
                ("put back".into(), true),
                ("end".into(), false),
            ]
        );
        assert_eq!(journal[0]["detail"]["timeoutSeconds"], 30);
        assert_eq!(journal[0]["detail"]["pinned"], true);
        assert_eq!(
            journal.last().unwrap()["detail"],
            json!({"rolledBack": true, "recordRestored": true, "restored": true, "routesRestored": true, "changedAnything": true})
        );
        assert!(!rig.journal_text().contains(SECRET_VALUE));
        // A clean rollback leaves the service settled.
        assert!(!service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_image_that_cannot_be_fetched_stops_nothing() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let address = rig.node.app_address(&before.entry_id()).unwrap();
        let jails = rig.helper.jails();
        rig.unreachable.lock().unwrap().insert(new_image());
        let error = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { message, .. }
                if message.contains("fixture registry refused the manifest")
                    && message.contains("the app was not stopped")),
            "{error:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert_eq!(rig.node.app_address(&before.entry_id()), Some(address));
        assert_eq!(rig.helper.jails(), jails);
        assert_eq!(rig.helper.app_starts().len(), 1);
        let journal = rig.journal();
        assert_eq!(
            steps(&journal),
            [
                ("begin".into(), true),
                ("pull".into(), false),
                ("end".into(), false),
            ]
        );
        assert_eq!(
            journal[2]["detail"],
            json!({"rolledBack": false, "changedAnything": false})
        );
        assert!(!service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn firecracker_updates_refuse_functions_incus_options_bad_digests_and_no_card() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let update = rig.handler("service_update");
        let call = |args: Value| tokio::task::block_in_place(|| update.call(args, &doctor()));

        // Without the owner's card nothing moves, and nothing is fetched.
        assert!(matches!(
            call(json!({"name": "workit", "digest": NEW_DIGEST})).unwrap_err(),
            CallError::Refused { code, .. } if code == "NotApproved"
        ));
        assert!(matches!(
            call(json!({"name": "workit", "digest": NEW_DIGEST, "approval": "not-a-grant"})).unwrap_err(),
            CallError::Refused { code, .. } if code == "NotApproved"
        ));

        // What only an Incus container update takes is refused by name, at the proposal and at the call.
        for (key, value) in [
            ("eraseData", json!(true)),
            ("changes", json!({})),
            ("noNewPrivileges", json!(true)),
            ("updateNow", json!(true)),
            ("settings", json!({})),
        ] {
            let mut args = json!({"name": "workit", "digest": NEW_DIGEST});
            args[key] = value;
            assert!(
                matches!(rig.propose(&args), Err(CallError::Invalid(message)) if message.starts_with(key)),
                "{key} at the proposal"
            );
            let answer = call(args);
            assert!(
                matches!(&answer, Err(CallError::Invalid(message)) if message.starts_with(key)),
                "{key} at the call: {answer:?}"
            );
        }
        for (key, value) in [("follow", json!(true)), ("fingerprint", json!("abc"))] {
            let args = json!({"name": "workit", key: value});
            assert!(
                matches!(rig.propose(&args), Err(CallError::Invalid(message)) if message.starts_with(key)),
                "{key} at the proposal"
            );
            assert!(
                matches!(call(args), Err(CallError::Invalid(message)) if message.contains(key))
            );
        }

        // A digest is required, must be another build of the template's own image, and the timeout is bounded.
        for args in [
            json!({"name": "workit"}),
            json!({"name": "workit", "digest": "sha256:ABC"}),
            json!({"name": "workit", "digest": format!("ghcr.io/other/image@{NEW_DIGEST}")}),
            json!({"name": "workit", "digest": NEW_DIGEST, "timeoutSeconds": 0}),
            json!({"name": "workit", "digest": NEW_DIGEST, "timeoutSeconds": 901}),
        ] {
            assert!(
                matches!(rig.propose(&args), Err(CallError::Invalid(_))),
                "proposal {args}"
            );
            assert!(
                matches!(call(args.clone()), Err(CallError::Invalid(_))),
                "call {args}"
            );
        }
        // The proposal binds the digest and the timeout exactly as given.
        let args = json!({"name": "workit", "digest": NEW_DIGEST, "timeoutSeconds": 45});
        assert_eq!(
            rig.propose(&args).unwrap()["args"],
            rig.bound(&args, &before, &new_image())
        );
        // What the proposal binds is never stated by a caller, for any service.
        let mut stated = args.clone();
        stated["workload"] = json!({"id": "svc-other", "image": new_image()});
        assert!(matches!(
            rig.propose(&stated),
            Err(CallError::Invalid(message)) if message.starts_with("workload:")
        ));

        // A Firecracker function is not updated in place.
        let definition = crate::function::definition(
            &crate::function::prepare(&json!({
                "name": "job", "image": "ghcr.io/automagik-si/job", "digest": OLD_DIGEST,
                "command": ["/bin/job"], "triggers": [{"timer": {"everySeconds": 60}}],
            }))
            .unwrap(),
        )
        .unwrap();
        let mut function = base(&definition.name, crate::function::TEMPLATE, UPDATE_NOW).unwrap();
        function.limits = Some(definition.limits);
        function.environment = definition.function.env.clone();
        function.function = Some(definition.function);
        function.source = crate::function::pinned_source(&function).unwrap();
        put(&mut rig.kernel.lock().unwrap(), &function, UPDATE_NOW).unwrap();
        let args = json!({"name": "job", "digest": NEW_DIGEST});
        assert!(matches!(
            rig.propose(&args),
            Err(CallError::Refused { message, .. }) if message.contains("Firecracker function is not updated in place")
        ));
        assert!(matches!(
            call(args),
            Err(CallError::Refused { message, .. }) if message.contains("Firecracker function is not updated in place")
        ));

        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.pulled.lock().unwrap().is_empty());
        assert!(rig.journal().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_without_incus_takes_an_update_proposal_for_a_firecracker_app_only() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let proposals = || rig.kernel.lock().unwrap().action_proposals().len();

        // Anything that is not a Firecracker workload of the node's own needs Incus, and no card is recorded for it.
        for args in [
            json!({"name": "nothing-here", "digest": NEW_DIGEST}),
            json!({"name": "workit", "tenant": "someone", "digest": NEW_DIGEST}),
            json!({"name": "nothing-here", "follow": true}),
            json!({"digest": NEW_DIGEST}),
        ] {
            assert!(
                matches!(
                    rig.propose(&args),
                    Err(CallError::Refused { code, .. }) if code == SUBSTRATE_ABSENT
                ),
                "{args}"
            );
        }
        // What only an Incus container takes is refused by name for the Firecracker app.
        assert!(matches!(
            rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST, "eraseData": true})),
            Err(CallError::Invalid(message)) if message.starts_with("eraseData")
        ));
        assert_eq!(proposals(), 0);

        // The Firecracker app's update is a card, and the owner's approval of it moves the app.
        let card = rig
            .propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap();
        assert_eq!(card["action"], "service_update");
        assert_eq!(
            card["args"],
            rig.bound(
                &json!({"name": "workit", "digest": NEW_DIGEST}),
                &before,
                &new_image()
            )
        );
        assert_eq!(proposals(), 1);
        let answer = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap();
        assert_eq!(answer["updated"], true);
        let after = rig.record("workit");
        assert_ne!(json!(after.workload_app), json!(before.workload_app));
        assert!(
            after
                .workload_app
                .as_ref()
                .is_some_and(|app| app.image.ends_with(NEW_DIGEST))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_without_incus_says_it_has_no_edge_for_a_certificate_of_its_own() {
        let rig = update_rig();
        rig.add_app(true);
        let before = rig.record("workit");
        let args = json!({"hostname": "www.example.com", "instance": "workit", "port": 8080,
            "reach": "public", "certificate": "tls-alpn"});
        let mut tenants = args.clone();
        tenants["tenant"] = json!(TENANT_A);
        for refused in [
            rig.propose_action("route_add", &args),
            rig.call("route_add", args.clone(), &doctor()),
            rig.call("route_add", tenants, &doctor()),
        ] {
            let error = refused.unwrap_err();
            assert!(
                service_routes::words(&error).contains("no Incus, so it has no edge"),
                "{}",
                service_routes::words(&error)
            );
        }
        assert!(rig.kernel.lock().unwrap().action_proposals().is_empty());
        assert_eq!(json!(rig.record("workit")), json!(before));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_the_owners_passkey_approves_a_firecracker_update_and_only_its_grant_runs_it() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let args = json!({"name": "workit", "digest": NEW_DIGEST});
        let card = rig.propose(&args).unwrap();
        let id = card["id"].as_str().unwrap().to_string();
        let created = {
            let kernel = rig.kernel.lock().unwrap();
            let proposal = kernel
                .action_proposals()
                .iter()
                .find(|proposal| proposal.id == id)
                .cloned()
                .unwrap();
            // The owner's signed-in session neither approves it nor holds it open: it keeps its passkey card.
            assert!(!proposal.for_session());
            proposal.created_ms
        };
        // Neither the admin token in the terminal nor the owner's signed-in session approves it.
        for token in ["admin", "oauth:session (passkey p1)"] {
            assert!(matches!(
                rig.kernel
                    .lock()
                    .unwrap()
                    .approve_action_in_terminal(&id, token, created, UPDATE_NOW),
                Err(crate::kernel::ActionApprovalError::PasskeyOnly)
            ));
        }
        // A grant armed without the passkey for exactly the card's arguments is never consumed: nothing moves.
        let bound = card["args"].clone();
        let mut call = bound.clone();
        call["approval"] = json!(rig.kernel.lock().unwrap().arm_grant_for_test(
            "service_update",
            &bound,
            false
        ));
        let update = rig.handler("service_update");
        assert!(matches!(
            tokio::task::block_in_place(|| update.call(call.clone(), &doctor())),
            Err(CallError::Refused { code, .. }) if code == "NotApproved"
        ));
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert_eq!(*rig.pulled.lock().unwrap(), [old_image()]);
        assert!(rig.journal().is_empty());
        // The same arguments with a grant the passkey armed move the app.
        call["approval"] = json!(rig.kernel.lock().unwrap().arm_grant_for_test(
            "service_update",
            &bound,
            true
        ));
        let answer = tokio::task::block_in_place(|| update.call(call, &doctor())).unwrap();
        assert_eq!(answer["updated"], true);
        // And the card the owner approves with the passkey runs as the executor runs it.
        let back = json!({"name": "workit", "digest": OLD_DIGEST});
        assert_eq!(rig.approved_update(&back).unwrap()["updated"], true);
        assert_eq!(
            rig.record("workit").workload_app.unwrap().image,
            old_image()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn neither_the_swap_nor_its_rollback_asks_the_registry_once_both_images_are_built() {
        // The registry answers the two builds made before anything is stopped, and refuses every call after them.
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        *rig.calls_left.lock().unwrap() = Some(2);
        let answer = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap();
        assert_eq!(answer["restarted"], true);
        assert!(rig.node.app_address(&before.entry_id()).is_some());
        assert!(rig.pinned(&before));
        assert_eq!(
            *rig.pulled.lock().unwrap(),
            [old_image(), new_image(), old_image()]
        );
        assert_eq!(rig.helper.app_starts().len(), 2);

        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        *rig.calls_left.lock().unwrap() = Some(2);
        rig.helper.fail_app_starts(1);
        let error = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { code, .. } if code == "rolled_back"),
            "{error:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.node.app_address(&before.entry_id()).is_some());
        assert!(rig.pinned(&before));
        // The old version came back from its built root while the registry was down.
        assert_eq!(
            *rig.pulled.lock().unwrap(),
            [old_image(), new_image(), old_image()]
        );
        assert_eq!(rig.helper.app_starts().len(), 2);

        // With the registry down before the old image is readied, the running app is never stopped.
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let address = rig.node.app_address(&before.entry_id()).unwrap();
        *rig.calls_left.lock().unwrap() = Some(1);
        let error = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { message, .. }
                if message.contains("readied for a rollback") && message.contains("the app was not stopped")),
            "{error:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert_eq!(rig.node.app_address(&before.entry_id()), Some(address));
        assert_eq!(rig.helper.app_starts().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_parked_record_kept_before_its_write_failed_is_put_back_and_journalled_as_a_change() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let address = rig.node.app_address(&before.entry_id()).unwrap();
        put_faults(&[(0, true)]);
        let error = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rolled_back");
        assert!(message.contains("old record was put back"), "{message}");
        // The old record is back, its routes served, and the old version was never stopped.
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert_eq!(rig.node.app_address(&before.entry_id()), Some(address));
        assert!(rig.node.router.unregister("workit.example.com"));
        assert_eq!(rig.helper.app_starts().len(), 1);
        let journal = rig.journal();
        assert_eq!(
            steps(&journal),
            [
                ("begin".into(), true),
                ("pull".into(), true),
                ("pull".into(), true),
                ("record".into(), false),
                ("put back".into(), true),
                ("end".into(), false),
            ]
        );
        assert_eq!(
            journal.last().unwrap()["detail"],
            json!({"rolledBack": true, "recordRestored": true, "routesRestored": true, "changedAnything": true})
        );
        assert!(!service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));

        // A write refused before the kernel kept anything changed nothing, and says so.
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        put_faults(&[(0, false)]);
        rig.approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap_err();
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.node.app_address(&before.entry_id()).is_some());
        assert_eq!(
            rig.journal().last().unwrap()["detail"],
            json!({"rolledBack": false, "changedAnything": false})
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_or_request_woken_app_is_health_checked_and_left_idle_never_pinned() {
        // Idle: nothing runs. The new version boots once for its health check and is stopped again.
        let rig = update_rig();
        let before = rig.add_app(true);
        let answer = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap();
        assert_eq!(answer["updated"], true);
        assert_eq!(answer["restarted"], false);
        assert!(answer["message"].as_str().unwrap().contains("idle"));
        arca_api::conforms(
            &(arca_api::verb("service_update").unwrap().result)(),
            &answer,
        )
        .unwrap();
        let after = rig.record("workit");
        assert!(after.start);
        assert_eq!(after.id, before.id);
        assert_eq!(after.workload_app.as_ref().unwrap().image, new_image());
        assert_eq!(rig.helper.app_starts().len(), 1);
        assert!(rig.node.app_address(&after.entry_id()).is_none());
        assert!(!rig.pinned(&after));
        // Its routes are registered again, so its next request wakes the new version.
        assert!(rig.node.router.unregister("workit.example.com"));
        // An idle app has no running version to roll back to, so its old image is not built.
        assert_eq!(*rig.pulled.lock().unwrap(), [new_image()]);
        assert_eq!(
            steps(&rig.journal()),
            [
                ("begin".into(), true),
                ("pull".into(), true),
                ("record".into(), true),
                ("stop".into(), true),
                ("start".into(), true),
                ("release".into(), true),
                ("end".into(), true),
            ]
        );

        // Idle, and the new version does not come up: the old record is back and the app idle on it.
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.helper.fail_app_starts(1);
        let error = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { code, message }
                if code == "rolled_back" && message.contains("idle on the old version")),
            "{error:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.node.app_address(&before.entry_id()).is_none());
        assert!(!rig.pinned(&before));
        assert!(rig.helper.app_starts().is_empty());
        assert!(rig.node.router.unregister("workit.example.com"));

        // Woken by a request (running, not pinned): it is left idle on the new version, not pinned into a slot.
        let rig = update_rig();
        let before = rig.add_app(true);
        tokio::task::block_in_place(|| rig.node.wake_for_request(before.clone())).unwrap();
        assert!(rig.node.app_address(&before.entry_id()).is_some());
        assert!(!rig.pinned(&before));
        let answer = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap();
        assert_eq!(answer["restarted"], false);
        let after = rig.record("workit");
        assert!(after.start);
        assert_eq!(after.workload_app.as_ref().unwrap().image, new_image());
        assert!(rig.node.app_address(&after.entry_id()).is_none());
        assert!(!rig.pinned(&after));
        assert_eq!(rig.helper.app_starts().len(), 2);

        // Woken by a request, and the new version fails: rolled back to the old record, idle, not pinned.
        let rig = update_rig();
        let before = rig.add_app(true);
        tokio::task::block_in_place(|| rig.node.wake_for_request(before.clone())).unwrap();
        rig.helper.fail_app_starts(1);
        let error = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { code, .. } if code == "rolled_back"),
            "{error:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.node.app_address(&before.entry_id()).is_none());
        assert!(!rig.pinned(&before));
        assert_eq!(rig.helper.app_starts().len(), 1);
        assert!(!service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
    }

    /// Removes the workit app's record and makes another app under the same name, as a delete and create do.
    fn replace_app(rig: &UpdateRig, old: &ServiceConfig) -> ServiceConfig {
        rig.kernel
            .lock()
            .unwrap()
            .propose(
                vec![crate::desired_store::EntryChange::Remove(EntryId(
                    old.entry_id(),
                ))],
                UPDATE_NOW,
            )
            .unwrap();
        // The new app's secret is its own: the old one went with the removal.
        fs::remove_file(
            service::secret_file(
                &rig.cfg.state_dir.join("secrets"),
                &old.entry_id(),
                "WK_MCP_MASTER_KEY",
            )
            .unwrap(),
        )
        .unwrap();
        let replacement = rig.add_app(true);
        assert_ne!(replacement.id, old.id);
        replacement
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_card_for_an_app_removed_and_made_again_under_its_name_is_refused() {
        let args = json!({"name": "workit", "digest": NEW_DIGEST});
        // Replaced while the card waits: the approval is refused before it is checked, and no nonce is spent.
        let rig = update_rig();
        let before = rig.add_app(true);
        let card = rig.propose(&args).unwrap();
        assert_eq!(card["args"]["workload"]["id"], json!(before.id));
        let replacement = replace_app(&rig, &before);
        let error = rig.approve(&card).unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { message, .. } if message.contains("removed")),
            "{error:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(replacement));

        // Replaced after the approval: the run refuses it and changes nothing of the new app.
        let rig = update_rig();
        let before = rig.add_app(true);
        let approved = rig.approve(&rig.propose(&args).unwrap()).unwrap();
        let replacement = replace_app(&rig, &before);
        let error = rig.run(&approved).unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { message, .. } if message.contains("removed")),
            "{error:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(replacement));
        assert!(rig.pulled.lock().unwrap().is_empty());
        assert!(rig.journal().is_empty());
        assert!(rig.helper.app_starts().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_same_digest_call_waits_for_the_update_in_flight_and_keeps_its_grant() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": OLD_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // An update of the service is in flight: its record parked on the new digest, not yet settled.
        let claim = service_update::Claim::take(&service_update::claim_key(
            &rig.cfg,
            &EntryId(before.entry_id()),
        ))
        .unwrap();
        let mut parked = before.clone();
        parked.workload_app.as_mut().unwrap().image = new_image();
        parked.start = false;
        put(&mut rig.kernel.lock().unwrap(), &parked, UPDATE_NOW).unwrap();
        let update = rig.handler("service_update");
        for args in [
            json!({"name": "workit", "digest": NEW_DIGEST}),
            json!({"name": "workit", "digest": OLD_DIGEST}),
        ] {
            assert!(matches!(
                tokio::task::block_in_place(|| update.call(args, &doctor())),
                Err(CallError::Refused { message, .. }) if message.contains("another update of this service is running")
            ));
        }
        assert!(matches!(
            rig.run(&approved),
            Err(CallError::Refused { message, .. }) if message.contains("another update of this service is running")
        ));
        assert!(
            rig.kernel
                .lock()
                .unwrap()
                .action_grant_id(&approved.grant)
                .is_some()
        );
        // The update settles back on the old digest; then the card's grant is spent on the settled record.
        put(&mut rig.kernel.lock().unwrap(), &before, UPDATE_NOW).unwrap();
        drop(claim);
        assert_eq!(rig.run(&approved).unwrap()["updated"], false);
        assert!(
            rig.kernel
                .lock()
                .unwrap()
                .action_grant_id(&approved.grant)
                .is_none()
        );
        // An update that never settled leaves it unknown what runs: the same digest is not said to run.
        service_update::Journal {
            path: rig.cfg.state_dir.join(service_update::SERVICE_UPDATES_FILE),
            id: "crashed".into(),
            service: "workit".into(),
            entry: Some(before.entry_id()),
            clock: Arc::new(|| UPDATE_NOW),
        }
        .line("begin", true, json!({}))
        .unwrap();
        assert!(matches!(
            tokio::task::block_in_place(|| update.call(json!({"name": "workit", "digest": OLD_DIGEST}), &doctor())),
            Err(CallError::Refused { message, .. }) if message.contains("did not settle")
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_update_proposal_with_incus_resolves_its_service_or_is_refused() {
        let rig = update_rig();
        rig.add_app(true);
        let entries = rig.kernel.lock().unwrap().entries().to_vec();
        // On a node with Incus, `check_proposal` is the whole proposal check: a name the node does not hold is refused.
        for args in [
            json!({"name": "nothing-here", "digest": NEW_DIGEST}),
            json!({"name": "nothing-here", "follow": true}),
            json!({"name": "nothing-here", "settings": {}}),
        ] {
            assert!(
                matches!(
                    service_update::check_proposal(&rig.cfg, &entries, &args),
                    Err(CallError::Refused { code, .. }) if code == "not_found"
                ),
                "{args}"
            );
        }
        // A tenant's name is resolved in that tenant: a node without tenants refuses it.
        assert!(
            service_update::check_proposal(
                &rig.cfg,
                &entries,
                &json!({"name": "workit", "tenant": "someone", "digest": NEW_DIGEST})
            )
            .is_err()
        );
        assert!(matches!(
            service_update::check_proposal(&rig.cfg, &entries, &json!({"digest": NEW_DIGEST})),
            Err(CallError::Invalid(_))
        ));
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_parked_record_left_on_disk_by_a_failed_directory_sync_is_put_back_or_left_unsettled()
    {
        let args = json!({"name": "workit", "digest": NEW_DIGEST});
        // The parked document is renamed into place and the directory sync fails: the kernel still holds the old record
        // in memory, but a restart would load the parked one. It is written over with the old record.
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let address = rig.node.app_address(&before.entry_id()).unwrap();
        let approved = rig.approve(&rig.propose(&args).unwrap()).unwrap();
        crate::desired_store::AFTER_RENAME_FAULTS.with(|left| left.set(1));
        let error = rig.run(&approved).unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rolled_back");
        assert!(message.contains("old record was put back"), "{message}");
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(!rig.kernel.lock().unwrap().desired_disk_differs());
        assert_eq!(rig.node.app_address(&before.entry_id()), Some(address));
        assert!(rig.node.router.unregister("workit.example.com"));
        assert_eq!(rig.helper.app_starts().len(), 1);
        let journal = rig.journal();
        assert_eq!(
            steps(&journal),
            [
                ("begin".into(), true),
                ("pull".into(), true),
                ("pull".into(), true),
                ("record".into(), false),
                ("put back".into(), true),
                ("end".into(), false),
            ]
        );
        assert_eq!(
            journal.last().unwrap()["detail"],
            json!({"rolledBack": true, "recordRestored": true, "routesRestored": true, "changedAnything": true})
        );
        assert!(!service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));

        // The put-back's own sync fails too: it is not confirmed on disk, so the update is left unsettled.
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let approved = rig.approve(&rig.propose(&args).unwrap()).unwrap();
        crate::desired_store::AFTER_RENAME_FAULTS.with(|left| left.set(2));
        let error = rig.run(&approved).unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { code, .. } if code == "rollback_failed"),
            "{error:?}"
        );
        assert_eq!(
            steps(&rig.journal())[3..],
            [
                ("record".into(), false),
                ("put back".into(), false),
                ("end".into(), false),
            ]
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
        // A later call for the old digest is not told the service runs it.
        let update = rig.handler("service_update");
        assert!(matches!(
            tokio::task::block_in_place(|| update.call(json!({"name": "workit", "digest": OLD_DIGEST}), &doctor())),
            Err(CallError::Refused { message, .. }) if message.contains("did not settle")
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_rollback_whose_probe_cannot_be_stopped_fails_and_stays_unsettled() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        let executor = ActionExecutor::new(rig.handlers.iter().cloned());
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                // Once the new version's VM is restored, its health check passes, then neither its release nor the
                // rollback's stop can end that VM.
                let (reached, go) = rig.helper.gate("jail-restore");
                let run = scope.spawn(|| {
                    executor.run_as(
                        &approved.action,
                        &approved.args,
                        &approved.grant,
                        APPROVED_CALLER,
                    )
                });
                reached.recv().unwrap();
                rig.helper.fail_ends(2);
                drop(go);
                run.join().unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed");
        assert!(message.contains("could not be stopped"), "{message}");
        // The old record is back all the same.
        assert_eq!(json!(rig.record("workit")), json!(before));
        let journal = rig.journal();
        assert_eq!(
            steps(&journal)[3..],
            [
                ("stop".into(), true),
                ("start".into(), true),
                ("release".into(), false),
                ("stop".into(), false),
                ("put back".into(), true),
                ("end".into(), false),
            ]
        );
        assert_eq!(
            journal.last().unwrap()["detail"],
            json!({"rolledBack": false, "recordRestored": true, "restored": false, "routesRestored": false, "changedAnything": true})
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
        let update = rig.handler("service_update");
        assert!(matches!(
            tokio::task::block_in_place(|| update.call(json!({"name": "workit", "digest": OLD_DIGEST}), &doctor())),
            Err(CallError::Refused { message, .. }) if message.contains("did not settle")
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pinned_rollback_keeps_the_routes_parked_until_the_old_version_runs() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        rig.helper.fail_app_starts(1);
        let executor = ActionExecutor::new(rig.handlers.iter().cloned());
        let routed = || rig.node.router.unregister("workit.example.com");
        let parked = || !rig.record("workit").start;
        let answer = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                // Each VM restore pauses once it took effect: the first is the new version's, the second the old one's.
                let (reached, go) = rig.helper.gate("jail-restore");
                let run = scope.spawn(|| {
                    executor.run_as(
                        &approved.action,
                        &approved.args,
                        &approved.grant,
                        APPROVED_CALLER,
                    )
                });
                reached.recv().unwrap();
                assert!(parked());
                assert!(!routed());
                let (reached_old, go_old) = rig.helper.gate("jail-restore");
                drop(go);
                reached_old.recv().unwrap();
                // The old version is being started from its built root: its record is still parked and no route
                // can wake it, so no request fetches its image meanwhile.
                assert!(parked());
                assert!(!routed());
                drop(go_old);
                run.join().unwrap()
            })
        });
        assert!(
            matches!(&answer, Err(CallError::Refused { code, .. }) if code == "rolled_back"),
            "{answer:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.pinned(&before));
        assert!(routed());
        assert_eq!(
            *rig.pulled.lock().unwrap(),
            [old_image(), new_image(), old_image()]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn update_rollback_waits_for_the_timed_out_stop_and_restores_the_pinned_app() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        let executor = ActionExecutor::new(rig.handlers.iter().cloned());
        let (reached, resume) = rig.helper.gate("end");
        let update = tokio::task::spawn_blocking(move || {
            executor.run_as(
                &approved.action,
                &approved.args,
                &approved.grant,
                APPROVED_CALLER,
            )
        });
        tokio::task::block_in_place(|| reached.recv_timeout(Duration::from_secs(3))).unwrap();
        tokio::time::timeout(stop_deadline(), async {
            while !steps(&rig.journal()).contains(&("stop".into(), false)) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        // End is still held after the failed stop was journalled and rollback began.
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(resume);
        let answer = tokio::time::timeout(Duration::from_secs(3), update)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(answer, Err(CallError::Refused { ref code, .. }) if code == "rolled_back"),
            "{answer:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.pinned(&before));
        assert!(!rig.marked(&before.entry_id()));
        assert!(rig.node.router.unregister("workit.example.com"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pinned_rollback_whose_old_record_cannot_be_written_stops_the_old_version_again() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        // The new version does not start; the rollback starts the old one, then its record's write is refused.
        rig.helper.fail_app_starts(1);
        put_faults(&[(1, false)]);
        let error = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed");
        assert!(message.contains("stopped again"), "{message}");
        // The record still names the new image, parked, and the old version is not left pinned under it.
        let held = rig.record("workit");
        assert!(!held.start);
        assert_eq!(held.workload_app.as_ref().unwrap().image, new_image());
        assert!(rig.node.app_address(&before.entry_id()).is_none());
        assert!(!rig.pinned(&before));
        assert!(!rig.node.router.unregister("workit.example.com"));
        let journal = rig.journal();
        assert_eq!(
            steps(&journal)[4..],
            [
                ("stop".into(), true),
                ("start".into(), false),
                ("stop".into(), true),
                ("start".into(), true),
                ("stop".into(), true),
                ("put back".into(), false),
                ("end".into(), false),
            ]
        );
        assert_eq!(
            journal.last().unwrap()["detail"],
            json!({"rolledBack": false, "recordRestored": false, "restored": false, "routesRestored": false, "changedAnything": true})
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
        // A later start boots what the record names, the new image, in a fresh VM: the old one is not reused.
        let booted = rig.helper.app_starts().len();
        let pulls = rig.pulled.lock().unwrap().len();
        let started = tokio::task::block_in_place(|| {
            power(
                &rig.kernel,
                ActionKind::InstanceStart,
                &json!({"project": before.project, "instance": before.instance}),
                &doctor(),
                UPDATE_NOW,
            )
        })
        .unwrap()
        .unwrap();
        assert_eq!(started["status"], "running");
        assert_eq!(rig.helper.app_starts().len(), booted + 1);
        assert_eq!(rig.pulled.lock().unwrap()[pulls..], [new_image()]);
        assert!(rig.record("workit").start);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pinned_rollback_whose_old_version_does_not_start_keeps_its_old_record_parked() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        // Neither the new version nor the old one, started again from its built root, comes up.
        rig.helper.fail_app_starts(2);
        let error = rig
            .approved_update(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed");
        assert!(message.contains("did not start again"), "{message}");
        assert!(message.contains("routes off"), "{message}");
        // The old digest is back on disk, parked: no route wakes it with an ordinary fetch.
        let mut parked = before.clone();
        parked.start = false;
        assert_eq!(json!(rig.record("workit")), json!(parked));
        assert!(!rig.kernel.lock().unwrap().desired_disk_differs());
        assert!(!rig.node.router.unregister("workit.example.com"));
        assert!(rig.node.app_address(&before.entry_id()).is_none());
        assert_eq!(
            *rig.pulled.lock().unwrap(),
            [old_image(), new_image(), old_image()]
        );
        let journal = rig.journal();
        assert_eq!(
            steps(&journal)[4..],
            [
                ("stop".into(), true),
                ("start".into(), false),
                ("stop".into(), true),
                ("start".into(), false),
                ("put back".into(), true),
                ("end".into(), false),
            ]
        );
        assert_eq!(
            journal[journal.len() - 2]["detail"],
            json!({"parked": true})
        );
        assert_eq!(
            journal.last().unwrap()["detail"],
            json!({"rolledBack": false, "recordRestored": true, "restored": false, "routesRestored": false, "changedAnything": true})
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_rollback_whose_failed_probe_cannot_be_torn_down_fails_and_stays_unsettled() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        let executor = ActionExecutor::new(rig.handlers.iter().cloned());
        rig.helper.fail_app_starts(1);
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                // Once the idle app's probe VM is restored, its app start fails, its discard cannot end the VM, and
                // neither can the rollback's retry of that slot.
                let (reached, go) = rig.helper.gate("jail-restore");
                let run = scope.spawn(|| {
                    executor.run_as(
                        &approved.action,
                        &approved.args,
                        &approved.grant,
                        APPROVED_CALLER,
                    )
                });
                reached.recv().unwrap();
                rig.helper.fail_ends(2);
                drop(go);
                run.join().unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed");
        assert!(
            message.contains("left behind could not be torn down"),
            "{message}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert_eq!(rig.helper.jails().len(), 1);
        let journal = rig.journal();
        assert_eq!(
            steps(&journal)[3..],
            [
                ("stop".into(), true),
                ("start".into(), false),
                ("stop".into(), false),
                ("put back".into(), true),
                ("end".into(), false),
            ]
        );
        assert_eq!(
            journal.last().unwrap()["detail"],
            json!({"rolledBack": false, "recordRestored": true, "restored": false, "routesRestored": false, "changedAnything": true})
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
        let update = rig.handler("service_update");
        assert!(matches!(
            tokio::task::block_in_place(|| update.call(json!({"name": "workit", "digest": OLD_DIGEST}), &doctor())),
            Err(CallError::Refused { message, .. }) if message.contains("did not settle")
        ));
        // Once the teardown works, a stop ends the slot the failed probe left behind.
        tokio::task::block_in_place(|| rig.node.stop_app(&before.entry_id())).unwrap();
        assert!(rig.helper.jails().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_rollback_whose_probe_restore_and_its_teardown_fail_stays_unsettled() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        let executor = ActionExecutor::new(rig.handlers.iter().cloned());
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                // Once the idle app's probe jail is made, its snapshot load fails before there is any instance, and
                // neither that activation's cleanup nor the rollback's retry can end the jail.
                let (reached, go) = rig.helper.gate("jail-restore");
                let run = scope.spawn(|| {
                    executor.run_as(
                        &approved.action,
                        &approved.args,
                        &approved.grant,
                        APPROVED_CALLER,
                    )
                });
                reached.recv().unwrap();
                rig.helper.fail_restores(1);
                rig.helper.fail_ends(2);
                drop(go);
                run.join().unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed");
        assert!(
            message.contains("left behind could not be torn down"),
            "{message}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert_eq!(rig.helper.jails().len(), 1);
        let journal = rig.journal();
        assert_eq!(
            steps(&journal)[3..],
            [
                ("stop".into(), true),
                ("start".into(), false),
                ("stop".into(), false),
                ("put back".into(), true),
                ("end".into(), false),
            ]
        );
        assert_eq!(
            journal.last().unwrap()["detail"],
            json!({"rolledBack": false, "recordRestored": true, "restored": false, "routesRestored": false, "changedAnything": true})
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
        // Once the teardown works, a stop ends the jail the failed restore left behind.
        tokio::task::block_in_place(|| rig.node.stop_app(&before.entry_id())).unwrap();
        assert!(rig.helper.jails().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_is_refused_while_a_run_a_failed_start_left_behind_cannot_be_ended() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let id = before.entry_id();
        rig.start(&before);
        tokio::task::block_in_place(|| rig.node.stop_app(&id)).unwrap();
        let restores = || {
            rig.helper
                .commands()
                .iter()
                .filter(|command| {
                    matches!(
                        command,
                        // An app only reads its root file, so its host needs no reflinks.
                        arca_mvm_engine::helper::Command::JailRestore {
                            require_reflinks: false,
                            ..
                        }
                    )
                })
                .count()
        };
        // A start whose app does not come up and whose VM cannot be torn down leaves its run behind.
        rig.helper.fail_app_starts(1);
        rig.helper.fail_ends(1);
        assert!(tokio::task::block_in_place(|| rig.node.start_app(before.clone())).is_err());
        assert_eq!(rig.helper.jails().len(), 1);
        let restored = restores();
        // A retry while that run still cannot be ended boots nothing: another slot's failed boot would take the app's
        // only reference to the first run, and a stop would then call the app stopped with that run still there.
        rig.helper.fail_app_starts(1);
        rig.helper.fail_ends(2);
        let retry = tokio::task::block_in_place(|| rig.node.start_app(before.clone())).unwrap_err();
        assert!(
            retry.contains("left behind could not be torn down"),
            "{retry}"
        );
        assert_eq!(restores(), restored);
        assert_eq!(rig.helper.jails().len(), 1);
        // The run is still the app's: a stop fails while its end does, and succeeds once the end works.
        let stop = tokio::task::block_in_place(|| rig.node.stop_app(&id)).unwrap_err();
        assert!(
            stop.contains("left behind could not be torn down"),
            "{stop}"
        );
        assert_eq!(rig.helper.jails().len(), 1);
        rig.helper.disarm();
        tokio::task::block_in_place(|| rig.node.stop_app(&id)).unwrap();
        assert!(rig.helper.jails().is_empty());
        // With nothing left behind, the app starts again. The app-start failure armed for the refused retry was never
        // taken, since nothing booted: it is dropped here.
        rig.helper.fail_app_starts(0);
        rig.start(&before);
        assert_eq!(rig.helper.jails().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rollback_whose_records_are_not_confirmed_keeps_the_routes_off_through_any_sync() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        let executor = ActionExecutor::new(rig.handlers.iter().cloned());
        let routed = || rig.node.router.unregister("workit.example.com");
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                // The new version comes up. Its healthy record's write publishes it, `start` and all, then fails; the
                // pinned old version does not start again; and the write of the parked old record fails before the
                // kernel takes it.
                let (reached, go) = rig.helper.gate("jail-restore");
                let run = scope.spawn(|| {
                    put_faults(&[(1, true), (0, false)]);
                    executor.run_as(
                        &approved.action,
                        &approved.args,
                        &approved.grant,
                        APPROVED_CALLER,
                    )
                });
                reached.recv().unwrap();
                let (reached_old, go_old) = rig.helper.gate("jail-restore");
                drop(go);
                reached_old.recv().unwrap();
                rig.helper.fail_app_starts(1);
                drop(go_old);
                run.join().unwrap()
            })
        })
        .unwrap_err();
        drop(executor);
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed");
        assert!(message.contains("did not start again"), "{message}");
        // The kernel still holds the new record with `start`, but nothing routes a request to its image.
        let held = rig.record("workit");
        assert!(held.start);
        assert_eq!(held.workload_app.as_ref().unwrap().image, new_image());
        assert!(rig.node.app_address(&before.entry_id()).is_none());
        assert!(!routed());
        // Nor does any other caller's sync.
        rig.node.sync();
        assert!(!routed());
        assert_eq!(
            rig.journal().last().unwrap()["detail"],
            json!({"rolledBack": false, "recordRestored": false, "restored": false, "routesRestored": false, "changedAnything": true})
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
        // A restart reloads the new record, `start` and all, from disk; its routes stay off from the first sync on.
        let rig = rig.reopen();
        let held = rig.record("workit");
        assert!(held.start);
        assert_eq!(held.workload_app.as_ref().unwrap().image, new_image());
        rig.node.sync();
        assert!(!rig.node.router.unregister("workit.example.com"));
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
        // A start whose record is confirmed brings the routes back with the version it runs, and journals it settled.
        let started = tokio::task::block_in_place(|| {
            power(
                &rig.kernel,
                ActionKind::InstanceStart,
                &json!({"project": before.project, "instance": before.instance}),
                &doctor(),
                UPDATE_NOW,
            )
        })
        .unwrap()
        .unwrap();
        assert_eq!(started["status"], "running");
        assert!(rig.node.router.unregister("workit.example.com"));
        assert!(!service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(before.entry_id()),
            "workit"
        ));
        assert_eq!(
            rig.journal().last().unwrap()["detail"],
            json!({"settledBy": "instance_start"})
        );
        // So the next restart routes it again.
        let rig = rig.reopen();
        rig.node.sync();
        assert!(rig.node.router.unregister("workit.example.com"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recovery_update_whose_record_is_not_confirmed_on_disk_does_not_settle() {
        let rig = update_rig();
        let before = rig.add_app(true);
        rig.start(&before);
        let id = before.entry_id();
        // An earlier update never settled (Arca stopped in the middle of it), so the app's routes are kept off.
        service_update::Journal {
            path: rig.cfg.state_dir.join(service_update::SERVICE_UPDATES_FILE),
            id: "crashed".into(),
            service: "workit".into(),
            entry: Some(id.clone()),
            clock: Arc::new(|| UPDATE_NOW),
        }
        .line("begin", true, json!({}))
        .unwrap();
        rig.node.suppress_routes(&id).unwrap();
        rig.node.sync();
        assert!(!rig.node.router.unregister("workit.example.com"));
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The new version comes up and its healthy record is written, but from then on the document on disk cannot be
        // read back to confirm it, nor the old record the rollback writes.
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        DISK_DIFFERS.with(|differs| differs.set(true));
                        rig.run(&approved)
                    })
                    .join()
                    .unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed", "{message}");
        assert!(
            message.contains("could not be written and confirmed"),
            "{message}"
        );
        // No end says the update went well, the journal stays unsettled and the routes stay off, whoever syncs.
        assert!(
            rig.journal()
                .iter()
                .all(|line| line["step"] != "end" || line["ok"] == false),
            "{}",
            rig.journal_text()
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(id.clone()),
            "workit"
        ));
        rig.node.sync();
        assert!(!rig.node.router.unregister("workit.example.com"));
        // A call for the digest the record names now is refused as unsettled, not answered as nothing to do.
        let held = rig.record("workit");
        let image = &held.workload_app.as_ref().unwrap().image;
        let digest = image.rsplit_once('@').unwrap().1.to_string();
        let update = rig.handler("service_update");
        let retried = tokio::task::block_in_place(|| {
            update.call(json!({"name": "workit", "digest": digest}), &doctor())
        });
        assert!(
            matches!(&retried, Err(CallError::Refused { message, .. }) if message.contains("did not settle")),
            "{retried:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unsettled_app_stays_off_after_the_journal_rotates_twice_until_a_confirmed_start() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let id = before.entry_id();
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The idle app's new version answers its health check. Its healthy record's write publishes it, `start` and
        // all, then fails; and the write of the old record fails before the kernel takes it.
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        put_faults(&[(1, true), (0, false)]);
                        rig.run(&approved)
                    })
                    .join()
                    .unwrap()
            })
        })
        .unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { code, .. } if code == "rollback_failed"),
            "{error:?}"
        );
        let held = rig.record("workit");
        assert!(held.start);
        assert_eq!(held.workload_app.as_ref().unwrap().image, new_image());
        assert!(rig.marked(&id));
        // Another service's updates rotate the journal twice: nothing of this app's update is left in it.
        let other = service_update::Journal {
            path: rig.cfg.state_dir.join(service_update::SERVICE_UPDATES_FILE),
            id: "other".into(),
            service: "other".into(),
            entry: Some("service-other".into()),
            clock: Arc::new(|| UPDATE_NOW),
        };
        let filler = "x".repeat(1024 * 1024);
        for _ in 0..20 {
            other
                .line("step", true, json!({ "filler": filler }))
                .unwrap();
        }
        assert!(
            !service_update::journal_read(&rig.cfg.state_dir)
                .unwrap()
                .contains(&id)
        );
        // A restart reloads the new record, `start` and all; its routes stay off.
        let rig = rig.reopen();
        rig.node.sync();
        assert!(!rig.routed());
        assert!(rig.node.is_suppressed(&id));
        // A start whose record is confirmed brings them back, for good.
        let started = rig.instance_start(&before).unwrap().unwrap();
        assert_eq!(started["status"], "running");
        assert!(!rig.marked(&id));
        assert!(rig.routed());
        let rig = rig.reopen();
        rig.node.sync();
        assert!(rig.routed());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_update_of_an_app_whose_routes_are_off_leaves_them_off() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let id = before.entry_id();
        // An earlier update left the app's routes off, then the node restarted: its record says start, nothing runs.
        rig.node.suppress_routes(&id).unwrap();
        let rig = rig.reopen();
        rig.node.sync();
        assert!(!rig.routed());
        assert!(!rig.pinned(&before));
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The new version does not boot: the idle rollback puts the old record back, confirmed.
        rig.helper.fail_app_starts(1);
        let error = rig.run(&approved).unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rolled_back", "{message}");
        assert!(
            message.starts_with(&format!(
                "update service workit to {NEW_DIGEST}: start failed: "
            )),
            "{message}"
        );
        assert!(
            message.ends_with(
                ". The update was rolled back: the app is idle on the old version again, with its routes still off \
                 from an earlier update that did not settle: instance_start, or a service_update that succeeds, turns \
                 them on again"
            ),
            "{message}"
        );
        assert_eq!(
            rig.journal().last().unwrap()["detail"]["routesRestored"],
            false
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        // That settles nothing of what kept the routes off: they stay off, whoever syncs, and across a restart.
        assert!(rig.marked(&id));
        assert!(!rig.routed());
        rig.node.sync();
        assert!(!rig.routed());
        let rig = rig.reopen();
        rig.node.sync();
        assert!(!rig.routed());
        assert!(rig.marked(&id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_while_an_update_fetches_is_refused_and_keeps_the_routes_off() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let id = before.entry_id();
        rig.node.suppress_routes(&id).unwrap();
        let rig = rig.reopen();
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The update holds the app's claim while it fetches the new image, which then fails.
        rig.unreachable.lock().unwrap().insert(new_image());
        let (reached, on_reached) = std::sync::mpsc::channel();
        let (go, on_go) = oneshot::channel();
        *rig.fetch_gate.lock().unwrap() = Some((reached, on_go));
        let (started, updated) = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                let update = scope.spawn(|| rig.run(&approved));
                on_reached.recv().unwrap();
                let started = rig.instance_start(&before);
                drop(go);
                (started, update.join().unwrap())
            })
        });
        assert!(
            matches!(&started, Err(CallError::Refused { message, .. })
                if message.contains("another update of service workit is running")),
            "{started:?}"
        );
        assert!(
            matches!(&updated, Err(CallError::Refused { message, .. })
                if message.contains("could not be fetched")),
            "{updated:?}"
        );
        assert!(rig.helper.app_starts().is_empty());
        assert!(rig.marked(&id));
        rig.node.sync();
        assert!(!rig.routed());
        let rig = rig.reopen();
        rig.node.sync();
        assert!(!rig.routed());
        assert!(rig.marked(&id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_confirmed_start_beside_an_unreadable_journal_line_keeps_the_routes_across_a_restart()
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        // The unreadable line ends the file with or without its newline: the start's `end` is a line of its own.
        for torn in [&b"{not a journal line\n"[..], &b"{not a journal line"[..]] {
            let rig = update_rig();
            let before = rig.add_app(true);
            let id = before.entry_id();
            rig.node.suppress_routes(&id).unwrap();
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(rig.cfg.state_dir.join(service_update::SERVICE_UPDATES_FILE))
                .unwrap()
                .write_all(torn)
                .unwrap();
            let rig = rig.reopen();
            rig.node.sync();
            assert!(!rig.routed());
            // A start confirms the record; the line the journal cannot parse does not hold it up, nor hide it later.
            let started = rig.instance_start(&before).unwrap().unwrap();
            assert_eq!(started["status"], "running");
            assert!(!rig.marked(&id));
            assert!(rig.routed());
            let rig = rig.reopen();
            rig.node.sync();
            assert!(rig.routed());
            assert!(!rig.node.is_suppressed(&id));
            // The confirmed start settles the app: a call for the digest it runs is answered as nothing to do.
            let update = rig.handler("service_update");
            let answer = tokio::task::block_in_place(|| {
                update.call(json!({"name": "workit", "digest": OLD_DIGEST}), &doctor())
            })
            .unwrap();
            assert_eq!(answer["updated"], false, "{answer}");
            assert_eq!(json!(rig.record("workit")), json!(before));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recovery_update_whose_marker_cannot_be_removed_keeps_its_confirmed_version() {
        use crate::workloads::{SuppressFault, UnsuppressFault, suppress_fault, unsuppress_fault};

        // The marker's removal fails before or after its unlink, and the marker is written again; or it is unlinked
        // and cannot be written again.
        for (fault, remark) in [
            (UnsuppressFault::SyncAfterRemove, true),
            (UnsuppressFault::Remove, true),
            (UnsuppressFault::SyncAfterRemove, false),
        ] {
            let rig = update_rig();
            let before = rig.add_app(true);
            let id = before.entry_id();
            // An earlier update left the idle app's routes off.
            rig.node.suppress_routes(&id).unwrap();
            let rig = rig.reopen();
            rig.node.sync();
            assert!(!rig.routed());
            let approved = rig
                .approve(
                    &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                        .unwrap(),
                )
                .unwrap();
            // The new version answers its health check and its record and journal end are confirmed; then the marker's
            // removal fails, before or after its unlink.
            let error = tokio::task::block_in_place(|| {
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            unsuppress_fault(fault);
                            if !remark {
                                // The update's own marker is written; the one written again after the failure is not.
                                suppress_fault(1, SuppressFault::Write);
                            }
                            rig.run(&approved)
                        })
                        .join()
                        .unwrap()
                })
            })
            .unwrap_err();
            let CallError::Refused { code, message } = error else {
                panic!("expected a refusal, got {error:?}");
            };
            assert_eq!(code, "refused", "{fault:?}: {message}");
            assert!(
                message.contains("is confirmed on disk") && message.contains("instance_start"),
                "{fault:?}: {message}"
            );
            assert_eq!(
                message.contains("across a restart"),
                remark,
                "{fault:?}: {message}"
            );
            assert_eq!(
                message.contains("a restart may turn them on"),
                !remark,
                "{fault:?}: {message}"
            );
            // Not rolled back: the confirmed, healthy record stays, its routes off until a confirmed start.
            let held = rig.record("workit");
            assert!(held.start);
            assert_eq!(held.workload_app.as_ref().unwrap().image, new_image());
            assert!(rig.node.is_suppressed(&id));
            rig.node.sync();
            assert!(!rig.routed());
            let journal = rig.journal();
            assert!(
                journal
                    .iter()
                    .any(|line| line["step"] == "end" && line["ok"] == true),
                "{}",
                rig.journal_text()
            );
            let routes = journal.last().unwrap();
            assert_eq!(routes["step"], "routes", "{}", rig.journal_text());
            assert_eq!(routes["ok"], false);
            assert_eq!(routes["detail"]["suppressedOnDisk"], remark);
            assert_eq!(routes["detail"]["restoreWhy"].is_string(), !remark);
            // A restart never brings the old version back, routed or not. A marker written again keeps the new
            // version's routes off until a confirmed start, as the answer says; one that could not be is gone.
            let rig = rig.reopen();
            rig.node.sync();
            let held = rig.record("workit");
            assert_eq!(held.workload_app.as_ref().unwrap().image, new_image());
            assert_eq!(rig.marked(&id), remark, "{fault:?}");
            assert_eq!(rig.routed(), !remark, "{fault:?}");
            // A confirmed start lets the new version's routes back.
            rig.instance_start(&held).unwrap().unwrap();
            assert!(!rig.marked(&id));
            assert!(rig.routed());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_app_whose_marker_cannot_be_removed_keeps_its_routes_off_across_a_restart() {
        use crate::workloads::{UnsuppressFault, unsuppress_fault};

        let rig = update_rig();
        let before = rig.add_app(false);
        let id = before.entry_id();
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The parked record and the journal end are confirmed; then the marker is unlinked and its directory not synced.
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        unsuppress_fault(UnsuppressFault::SyncAfterRemove);
                        rig.run(&approved)
                    })
                    .join()
                    .unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "refused", "{message}");
        assert!(
            message.contains("is confirmed on disk")
                && message.contains("across a restart")
                && message.contains("instance_start"),
            "{message}"
        );
        assert_eq!(
            rig.journal().last().unwrap()["detail"]["suppressedOnDisk"],
            true
        );
        let held = rig.record("workit");
        assert!(!held.start);
        assert_eq!(held.workload_app.as_ref().unwrap().image, new_image());
        // The marker is on disk again: a restart keeps the routes off until a confirmed start.
        let rig = rig.reopen();
        rig.node.sync();
        assert!(rig.marked(&id));
        assert!(rig.node.is_suppressed(&id));
        assert!(!rig.routed());
        rig.instance_start(&held).unwrap().unwrap();
        assert!(!rig.marked(&id));
        assert!(rig.routed());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_calls_during_a_swap_are_refused_at_once_and_keep_their_grants() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let id = before.entry_id();
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        let instance = json!({"project": before.project, "instance": before.instance});
        let removal = json!({"name": "workit"});
        let (stop_grant, remove_grant) = {
            let mut kernel = rig.kernel.lock().unwrap();
            (
                kernel.arm_grant_for_test("instance_stop", &instance, true),
                kernel.arm_grant_for_test("service_remove", &removal, true),
            )
        };
        let mut stop = instance.clone();
        stop["approval"] = json!(stop_grant);
        let mut remove = removal.clone();
        remove["approval"] = json!(remove_grant);
        let remover = rig.handler("service_remove");
        let busy = |answer: &Result<Option<Value>, CallError>| {
            matches!(answer, Err(CallError::Refused { message, .. })
                if message.contains("another update of service workit is running"))
        };
        let (reached, on_reached) = std::sync::mpsc::channel();
        let (go, on_go) = std::sync::mpsc::channel::<()>();
        let updated = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                // The update holds the write gate, has the routes off and the old version stopped, and waits.
                let update = scope.spawn(|| {
                    SWAP_PAUSE.with(|pause| *pause.borrow_mut() = Some((reached, on_go)));
                    rig.run(&approved)
                });
                on_reached.recv().unwrap();
                let (answers, heard) = std::sync::mpsc::channel();
                type Call<'a> =
                    Box<dyn Fn() -> Result<Option<Value>, CallError> + Send + Sync + 'a>;
                let calls: [(&str, Call); 3] = [
                    ("instance_start", Box::new(|| rig.instance_start(&before))),
                    (
                        "instance_stop",
                        Box::new(|| {
                            power(
                                &rig.kernel,
                                ActionKind::InstanceStop,
                                &stop,
                                &doctor(),
                                UPDATE_NOW,
                            )
                        }),
                    ),
                    (
                        "service_remove",
                        Box::new(|| remover.call(remove.clone(), &doctor()).map(Some)),
                    ),
                ];
                for (verb, call) in calls {
                    let answers = answers.clone();
                    scope.spawn(move || answers.send((verb, call())).unwrap());
                }
                // Each is refused while the swap still waits: none waits for the write gate.
                for _ in 0..3 {
                    let (verb, answer) = heard
                        .recv_timeout(Duration::from_secs(10))
                        .expect("a lifecycle call waited for the swap instead of being refused");
                    assert!(busy(&answer), "{verb}: {answer:?}");
                }
                assert!(rig.marked(&id));
                assert!(rig.node.is_suppressed(&id));
                // Neither grant is spent while the swap still waits.
                {
                    let kernel = rig.kernel.lock().unwrap();
                    assert!(kernel.action_grant_id(&stop_grant).is_some());
                    assert!(kernel.action_grant_id(&remove_grant).is_some());
                }
                drop(go);
                update.join().unwrap()
            })
        });
        assert_eq!(updated.unwrap()["updated"], true);
        let held = rig.record("workit");
        assert!(held.start);
        assert_eq!(held.workload_app.as_ref().unwrap().image, new_image());
        // Nor once it is done.
        let mut kernel = rig.kernel.lock().unwrap();
        assert!(kernel.consume_action_grant("instance_stop", &stop, &stop_grant));
        assert!(kernel.consume_action_grant("service_remove", &remove, &remove_grant));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rollback_whose_routes_cannot_be_turned_on_again_is_not_said_rolled_back() {
        use crate::workloads::{UnsuppressFault, unsuppress_fault};

        let rig = update_rig();
        let before = rig.add_app(true);
        let id = before.entry_id();
        assert!(rig.routed());
        rig.node.sync();
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The new version does not boot, and the rollback's removal of the marker fails.
        rig.helper.fail_app_starts(1);
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        unsuppress_fault(UnsuppressFault::Remove);
                        rig.run(&approved)
                    })
                    .join()
                    .unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed", "{message}");
        assert!(
            message.contains("its routes could not be turned on again")
                && message.contains("instance_start turns them on"),
            "{message}"
        );
        assert!(!message.contains("next request wakes"), "{message}");
        assert_eq!(
            rig.journal().last().unwrap()["detail"]["routesRestored"],
            false
        );
        // The old record is back, and its routes stay off, whoever syncs, and across a restart.
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.marked(&id));
        rig.node.sync();
        assert!(!rig.routed());
        let rig = rig.reopen();
        rig.node.sync();
        assert!(!rig.routed());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_app_whose_parked_record_is_not_confirmed_is_not_said_updated() {
        let rig = update_rig();
        let before = rig.add_app(false);
        let id = before.entry_id();
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The parked record is written, but the document on disk cannot be read back to confirm it.
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        DISK_DIFFERS.with(|differs| differs.set(true));
                        rig.run(&approved)
                    })
                    .join()
                    .unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "unsettled", "{message}");
        assert!(
            message.contains("could not be confirmed on disk"),
            "{message}"
        );
        assert!(
            rig.journal()
                .iter()
                .all(|line| line["step"] != "end" || line["ok"] == false),
            "{}",
            rig.journal_text()
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(id.clone()),
            "workit"
        ));
        assert!(rig.marked(&id));
        assert!(rig.node.is_suppressed(&id));
        let rig = rig.reopen();
        assert!(rig.node.is_suppressed(&id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_card_whose_template_changed_image_repository_is_stale_and_spends_no_nonce() {
        let rig = update_rig();
        let before = rig.add_app(true);
        let card = rig
            .propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
            .unwrap();
        assert_eq!(card["args"]["workload"]["image"], json!(new_image()));
        let approval = rig.approval(&card);
        let template = rig.cfg.state_dir.join("templates").join("workit.json");
        let original = fs::read_to_string(&template).unwrap();
        let moved = original.replace(
            "\"ghcr.io/automagik-si/workit\"",
            "\"ghcr.io/automagik-si/workit-next\"",
        );
        assert_ne!(moved, original);
        fs::write(&template, moved).unwrap();
        let error = rig.approve_with(&card, &approval).unwrap_err();
        assert!(
            matches!(&error, CallError::Refused { message, .. } if message.contains("another image")),
            "{error:?}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        // The refusal came before the signature was checked: with the template as it was, the same signed approval,
        // nonce and all, still approves the card.
        fs::write(&template, original).unwrap();
        let approved = rig.approve_with(&card, &approval).unwrap();
        assert_eq!(rig.run(&approved).unwrap()["updated"], true);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tenant_update_reaches_the_tenant_service_not_the_node_app_of_its_name() {
        let rig = dual_rig();
        let fake = rig.incus.as_ref().unwrap();
        let tenant = "aaaaaaaa";
        let project = arca_kernel::ownership::tenant_project(tenant, false);
        // A tenant, and in it an Incus container service made from an image by digest, with the node app's name.
        let owner = Caller {
            tools: Some(vec!["tenant_create".into()]),
            ..doctor()
        };
        tokio::task::block_in_place(|| {
            rig.handler("tenant_create")
                .call(json!({"id": tenant}), &owner)
        })
        .unwrap();
        fs::write(
            rig.cfg.state_dir.join("templates").join("app.json"),
            json!({
                "name": "app", "kind": "oci", "image": "docker.io/library/app", "digest": OLD_DIGEST,
                "ports": [8080], "env": {}, "publishable": false,
            })
            .to_string(),
        )
        .unwrap();
        tokio::task::block_in_place(|| {
            rig.handler("service_create").call(
                json!({"name": "workit", "template": "app", "tenant": tenant}),
                &doctor(),
            )
        })
        .unwrap();
        let tenant_id = service::entry_id(Some(tenant), "workit");
        let made = rig.record_of(&tenant_id);
        assert!(
            made.source.to_string().contains(OLD_DIGEST),
            "{}",
            made.source
        );
        // And the node's own Firecracker app of that name, running.
        let before = rig.add_app(true);
        rig.start(&before);
        let entries = rig.kernel.lock().unwrap().entries().to_vec();
        assert_eq!(
            service_entries(&entries)
                .iter()
                .filter(|(_, cfg)| cfg.name == "workit")
                .count(),
            2
        );
        let tenant_args =
            json!({"name": "workit", "tenant": tenant, "digest": NEW_DIGEST, "timeoutSeconds": 1});
        let node_args = json!({"name": "workit", "digest": NEW_DIGEST});
        assert!(service_update::firecracker_target(&entries, &tenant_args).is_none());

        // The tenant's card: proposed for the tenant's Incus service, it binds no Firecracker app.
        let card = rig.propose(&tenant_args).unwrap();
        assert_eq!(card["action"], "service_update");
        assert!(card["args"].get("workload").is_none(), "{card}");
        assert_eq!(card["args"]["tenant"], json!(tenant));
        // The node's own card binds the node app.
        let node_card = rig.propose(&node_args).unwrap();
        assert_eq!(node_card["args"]["workload"]["id"], json!(before.id));

        // The run: the owner approves the tenant's card and the tenant service moves to the new digest in Incus.
        let asked = fake.requests().len();
        let done = rig.run(&rig.approve(&card).unwrap()).unwrap();
        assert_eq!(done["updated"], true, "{done}");
        assert_eq!(done["digest"], NEW_DIGEST, "{done}");
        assert!(fake.requests().len() > asked);
        assert_eq!(
            fake.rebuilds(&project, &made.instance),
            vec!["registry".to_string()]
        );
        let moved = rig.record_of(&tenant_id);
        assert!(
            moved.source.to_string().contains(NEW_DIGEST),
            "{}",
            moved.source
        );
        assert!(
            !moved.source.to_string().contains(OLD_DIGEST),
            "{}",
            moved.source
        );
        assert_eq!(moved.id, made.id);

        // The node app is untouched: same record, still running pinned on the old image, nothing fetched for it, and
        // no line of the update journal names it.
        assert_eq!(json!(rig.record_of(&before.entry_id())), json!(before));
        assert!(rig.pinned(&before));
        assert_eq!(*rig.pulled.lock().unwrap(), [old_image()]);
        assert_eq!(rig.helper.app_starts().len(), 1);
        assert!(
            rig.journal()
                .iter()
                .all(|line| line["entry"] != json!(before.entry_id())),
            "{}",
            rig.journal_text()
        );

        // The same name without a tenant reaches the node's Firecracker app, which needs its card, and not Incus.
        let asked = fake.requests().len();
        let update = rig.handler("service_update");
        let answer = tokio::task::block_in_place(|| update.call(node_args, &doctor()));
        assert!(
            matches!(&answer, Err(CallError::Refused { code, .. }) if code == "NotApproved"),
            "{answer:?}"
        );
        assert_eq!(fake.requests().len(), asked);
        assert_eq!(json!(rig.record_of(&before.entry_id())), json!(before));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lifecycle_call_whose_app_is_made_again_under_its_name_is_refused_and_keeps_its_grant()
     {
        for verb in ["instance_stop", "service_remove"] {
            let rig = update_rig();
            let before = rig.add_app(true);
            let bare = if verb == "instance_stop" {
                json!({"project": before.project, "instance": before.instance})
            } else {
                json!({"name": "workit"})
            };
            let grant = rig
                .kernel
                .lock()
                .unwrap()
                .arm_grant_for_test(verb, &bare, true);
            let mut args = bare.clone();
            args["approval"] = json!(grant);
            let remover = rig.handler("service_remove");
            let (reached, on_reached) = std::sync::mpsc::channel();
            let (go, on_go) = std::sync::mpsc::channel::<()>();
            let (rig_ref, args_ref, remover_ref) = (&rig, &args, &remover);
            // The call holds the app's claim and waits before the write gate, while the app is removed and made again
            // under its name.
            let (answer, replacement) = tokio::task::block_in_place(|| {
                std::thread::scope(|scope| {
                    let call = scope.spawn(move || {
                        CLAIMED_PAUSE.with(|pause| *pause.borrow_mut() = Some((reached, on_go)));
                        if verb == "instance_stop" {
                            power(
                                &rig_ref.kernel,
                                ActionKind::InstanceStop,
                                args_ref,
                                &doctor(),
                                UPDATE_NOW,
                            )
                        } else {
                            remover_ref.call(args_ref.clone(), &doctor()).map(Some)
                        }
                    });
                    on_reached.recv().unwrap();
                    let replacement = replace_app(rig_ref, &before);
                    drop(go);
                    (call.join().unwrap(), replacement)
                })
            });
            assert!(
                matches!(&answer, Err(CallError::Refused { message, .. })
                    if message.contains("changed during the request")),
                "{verb}: {answer:?}"
            );
            // The replacement is untouched, and the grant meant for the app that was removed is not spent on it.
            assert_eq!(json!(rig.record("workit")), json!(replacement), "{verb}");
            assert!(
                rig.kernel.lock().unwrap().action_grant_id(&grant).is_some(),
                "{verb}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_marker_that_cannot_be_written_or_cleaned_up_is_said_to_keep_the_routes_off() {
        use crate::workloads::{SuppressFault, UnsuppressFault, suppress_fault, unsuppress_fault};

        for cleanup_fails in [false, true] {
            let rig = update_rig();
            let before = rig.add_app(true);
            let id = before.entry_id();
            rig.node.sync();
            assert!(rig.routed());
            rig.node.sync();
            let approved = rig
                .approve(
                    &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                        .unwrap(),
                )
                .unwrap();
            // The marker is renamed into place, then its directory cannot be synced; and its removal may fail too.
            let error = tokio::task::block_in_place(|| {
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            suppress_fault(0, SuppressFault::SyncAfterRename);
                            if cleanup_fails {
                                unsuppress_fault(UnsuppressFault::Remove);
                            }
                            rig.run(&approved)
                        })
                        .join()
                        .unwrap()
                })
            })
            .unwrap_err();
            let CallError::Refused { code, message } = error else {
                panic!("expected a refusal, got {error:?}");
            };
            assert_eq!(json!(rig.record("workit")), json!(before));
            assert!(rig.helper.app_starts().is_empty());
            let end = rig.journal().last().unwrap()["detail"].clone();
            if !cleanup_fails {
                assert_eq!(code, "refused", "{message}");
                assert!(message.contains("Nothing was changed"), "{message}");
                assert_eq!(end, json!({"rolledBack": false, "changedAnything": false}));
                assert!(!rig.marked(&id));
                rig.node.sync();
                assert!(rig.routed());
                continue;
            }
            assert_eq!(code, "rollback_failed", "{message}");
            assert!(
                message.contains("could not be turned on again")
                    && message.contains("instance_start turns them on"),
                "{message}"
            );
            assert!(!message.contains("Nothing was changed"), "{message}");
            assert_eq!(
                end,
                json!({"rolledBack": false, "recordRestored": true, "routesRestored": false, "changedAnything": true})
            );
            assert!(service_update::journal_unsettled(
                &rig.cfg,
                &EntryId(id.clone()),
                "workit"
            ));
            // The routes stay off, whoever syncs, and across a restart, until a confirmed start.
            assert!(rig.marked(&id));
            rig.node.sync();
            assert!(!rig.routed());
            let rig = rig.reopen();
            rig.node.sync();
            assert!(!rig.routed());
            rig.instance_start(&before).unwrap().unwrap();
            assert!(!rig.marked(&id));
            assert!(rig.routed());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_record_write_refused_whose_marker_cannot_be_removed_is_said_to_keep_the_routes_off()
    {
        use crate::workloads::{UnsuppressFault, unsuppress_fault};

        let rig = update_rig();
        let before = rig.add_app(true);
        let id = before.entry_id();
        rig.node.sync();
        assert!(rig.routed());
        rig.node.sync();
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The parked record's write is refused before the kernel takes it, and the marker cannot be removed.
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        put_faults(&[(0, false)]);
                        unsuppress_fault(UnsuppressFault::Remove);
                        rig.run(&approved)
                    })
                    .join()
                    .unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed", "{message}");
        assert!(
            message.contains("could not be turned on again")
                && message.contains("instance_start turns them on"),
            "{message}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.helper.app_starts().is_empty());
        let journal = rig.journal();
        assert!(
            journal
                .iter()
                .any(|line| line["step"] == "record" && line["ok"] == false),
            "{}",
            rig.journal_text()
        );
        assert_eq!(
            journal.last().unwrap()["detail"],
            json!({"rolledBack": false, "recordRestored": true, "routesRestored": false, "changedAnything": true})
        );
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(id.clone()),
            "workit"
        ));
        // The routes stay off, whoever syncs, and across a restart, until a confirmed start.
        assert!(rig.marked(&id));
        rig.node.sync();
        assert!(!rig.routed());
        let rig = rig.reopen();
        rig.node.sync();
        assert!(!rig.routed());
        rig.instance_start(&before).unwrap().unwrap();
        assert!(!rig.marked(&id));
        assert!(rig.routed());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_confirmed_start_that_rotates_a_journal_ending_mid_row_settles_the_app() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let rig = update_rig();
        let before = rig.add_app(true);
        let id = before.entry_id();
        let path = rig.cfg.state_dir.join(service_update::SERVICE_UPDATES_FILE);
        // An update of the app began and never ended; another service's line takes the journal past its size; and
        // Arca stopped in the middle of a row.
        let journal = |update: &str, service: &str, entry: &str| service_update::Journal {
            path: path.clone(),
            id: update.into(),
            service: service.into(),
            entry: Some(entry.into()),
            clock: Arc::new(|| UPDATE_NOW),
        };
        journal("u1", "workit", &id)
            .line("begin", true, json!({}))
            .unwrap();
        journal("o1", "other", "service-other")
            .line(
                "step",
                true,
                json!({ "filler": "x".repeat(9 * 1024 * 1024) }),
            )
            .unwrap();
        fs::OpenOptions::new()
            .append(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(b"{\"update\": \"u2\", \"st")
            .unwrap();
        assert!(service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(id.clone()),
            "workit"
        ));
        // A confirmed start sets the journal aside and journals its end as the first row of a new one.
        rig.instance_start(&before).unwrap().unwrap();
        let mut aside = path.clone().into_os_string();
        aside.push(".1");
        assert!(fs::read_to_string(&aside).unwrap().ends_with("\"st"));
        let first: Value =
            serde_json::from_str(fs::read_to_string(&path).unwrap().lines().next().unwrap())
                .unwrap();
        assert_eq!(first["step"], "end");
        assert_eq!(first["detail"]["settledBy"], "instance_start");
        // The torn row stays alone on its line: the end after it settles the app, across a restart too.
        assert!(!service_update::journal_unsettled(
            &rig.cfg,
            &EntryId(id.clone()),
            "workit"
        ));
        let rig = rig.reopen();
        let update = rig.handler("service_update");
        let answer = tokio::task::block_in_place(|| {
            update.call(json!({"name": "workit", "digest": OLD_DIGEST}), &doctor())
        })
        .unwrap();
        assert_eq!(answer["updated"], false, "{answer}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_whose_function_is_made_again_as_an_app_under_its_name_is_refused_and_keeps_its_grant()
     {
        let rig = update_rig();
        // The name is a function's when the removal looks it up.
        let definition = crate::function::definition(
            &crate::function::prepare(&json!({
                "name": "workit", "image": "ghcr.io/automagik-si/job", "digest": OLD_DIGEST,
                "command": ["/bin/job"], "triggers": [{"timer": {"everySeconds": 60}}],
            }))
            .unwrap(),
        )
        .unwrap();
        let mut function = base(&definition.name, crate::function::TEMPLATE, UPDATE_NOW).unwrap();
        function.limits = Some(definition.limits);
        function.environment = definition.function.env.clone();
        function.function = Some(definition.function);
        function.source = crate::function::pinned_source(&function).unwrap();
        put(&mut rig.kernel.lock().unwrap(), &function, UPDATE_NOW).unwrap();
        let bare = json!({"name": "workit"});
        let grant = rig
            .kernel
            .lock()
            .unwrap()
            .arm_grant_for_test("service_remove", &bare, true);
        let mut args = bare.clone();
        args["approval"] = json!(grant);
        let remover = rig.handler("service_remove");
        let (reached, on_reached) = std::sync::mpsc::channel();
        let (go, on_go) = std::sync::mpsc::channel::<()>();
        let (rig_ref, args_ref, remover_ref, function_ref) = (&rig, &args, &remover, &function);
        // The call waits before the write gate, while the function is removed and an app is made under its name.
        let (answer, replacement) = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                let call = scope.spawn(move || {
                    CLAIMED_PAUSE.with(|pause| *pause.borrow_mut() = Some((reached, on_go)));
                    remover_ref.call(args_ref.clone(), &doctor())
                });
                on_reached.recv().unwrap();
                rig_ref
                    .kernel
                    .lock()
                    .unwrap()
                    .propose(
                        vec![crate::desired_store::EntryChange::Remove(EntryId(
                            function_ref.entry_id(),
                        ))],
                        UPDATE_NOW,
                    )
                    .unwrap();
                let replacement = rig_ref.add_app(true);
                drop(go);
                (call.join().unwrap(), replacement)
            })
        });
        assert!(
            matches!(&answer, Err(CallError::Refused { message, .. })
                if message.contains("changed during the request")),
            "{answer:?}"
        );
        // The replacement app is untouched, and the grant meant for the function is not spent on it.
        assert_eq!(json!(rig.record("workit")), json!(replacement));
        assert!(rig.kernel.lock().unwrap().action_grant_id(&grant).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_marker_never_written_whose_cleanup_fails_is_said_to_leave_the_routes_live() {
        use crate::workloads::{SuppressFault, UnsuppressFault, suppress_fault, unsuppress_fault};

        let rig = update_rig();
        let before = rig.add_app(true);
        let id = before.entry_id();
        rig.node.sync();
        assert!(rig.routed());
        rig.node.sync();
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The marker cannot be written, so it is never renamed into place; and its cleanup cannot be confirmed.
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        suppress_fault(0, SuppressFault::Write);
                        unsuppress_fault(UnsuppressFault::Remove);
                        rig.run(&approved)
                    })
                    .join()
                    .unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed", "{message}");
        // The routes were never off: the message says they are live, never that they could not be turned on again.
        assert!(
            !message.contains("could not be turned on again")
                && !message.contains("Nothing was changed")
                && message.contains("still live")
                && message.contains("could not be confirmed"),
            "{message}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.helper.app_starts().is_empty());
        assert_eq!(
            rig.journal().last().unwrap()["detail"],
            json!({"rolledBack": false, "recordRestored": true, "routesRestored": false, "routesLive": true, "changedAnything": true})
        );
        assert!(!rig.node.is_suppressed(&id));
        assert!(!rig.marked(&id));
        rig.node.sync();
        assert!(rig.routed());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_app_whose_marker_was_never_written_and_whose_cleanup_fails_is_said_to_stay_off()
     {
        use crate::workloads::{SuppressFault, UnsuppressFault, suppress_fault, unsuppress_fault};

        let rig = update_rig();
        let before = rig.add_app(false);
        let id = before.entry_id();
        assert!(!before.workload_routes.is_empty());
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The marker cannot be written, so it is never renamed into place; and its cleanup cannot be confirmed.
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        suppress_fault(0, SuppressFault::Write);
                        unsuppress_fault(UnsuppressFault::Remove);
                        rig.run(&approved)
                    })
                    .join()
                    .unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "rollback_failed", "{message}");
        // The stopped app was never routed: the message says so, never that its routes are live.
        assert!(
            !message.contains("still live")
                && !message.contains("Nothing was changed")
                && message.contains("remains stopped and its routes are off")
                && message.contains("could not be confirmed")
                && message.contains("instance_start")
                && message.contains("service_status"),
            "{message}"
        );
        assert_eq!(json!(rig.record("workit")), json!(before));
        assert!(rig.helper.app_starts().is_empty());
        assert_eq!(
            rig.journal().last().unwrap()["detail"],
            json!({"rolledBack": false, "recordRestored": true, "routesRestored": false, "routesLive": false, "changedAnything": true})
        );
        assert!(!rig.node.is_suppressed(&id));
        assert!(!rig.node.has_live_routes(&before));
        assert!(!rig.routed());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_app_whose_marker_cannot_be_written_again_is_never_said_to_be_routed_by_a_restart()
     {
        use crate::workloads::{SuppressFault, UnsuppressFault, suppress_fault, unsuppress_fault};

        let rig = update_rig();
        let before = rig.add_app(false);
        let id = before.entry_id();
        let approved = rig
            .approve(
                &rig.propose(&json!({"name": "workit", "digest": NEW_DIGEST}))
                    .unwrap(),
            )
            .unwrap();
        // The marker is unlinked and its directory not synced; then it cannot be written again.
        let error = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        unsuppress_fault(UnsuppressFault::SyncAfterRemove);
                        suppress_fault(1, SuppressFault::Write);
                        rig.run(&approved)
                    })
                    .join()
                    .unwrap()
            })
        })
        .unwrap_err();
        let CallError::Refused { code, message } = error else {
            panic!("expected a refusal, got {error:?}");
        };
        assert_eq!(code, "refused", "{message}");
        assert!(
            message.contains("is confirmed on disk")
                && message.contains("stays stopped")
                && message.contains("could not be written on disk again")
                && !message.contains("may turn them on"),
            "{message}"
        );
        assert_eq!(
            rig.journal().last().unwrap()["detail"]["suppressedOnDisk"],
            false
        );
        let held = rig.record("workit");
        assert!(!held.start);
        // A restart keeps the stopped app's routes off without the marker.
        let rig = rig.reopen();
        rig.node.sync();
        assert!(!rig.marked(&id));
        assert!(!rig.routed());
    }

    const TENANT_A: &str = "aaaaaaaa";
    const TENANT_B: &str = "bbbbbbbb";
    const APP_SECRET: &str = "WK_MCP_MASTER_KEY";

    fn zero_policy() -> Value {
        json!({
            "capacity": {"instances": 40, "cpu": 64, "memory": "128GiB", "disk": "1TiB"},
            "maxTenants": 6,
            "defaultCaps": {"instances": 4, "containers": 0, "virtualMachines": 2,
                            "cpu": 8, "memory": "16GiB", "disk": "64GiB"},
            "createRate": {"count": 6, "perSeconds": 3600}
        })
    }

    fn zero_rig(policy: Value, workspace: bool) -> UpdateRig {
        rig_on_config(false, zero_config(policy, workspace, "apps"))
    }

    fn zero_config(
        policy: Value,
        workspace: bool,
        pool: &'static str,
    ) -> impl FnOnce(&std::path::Path, &mut Value) {
        move |_, node| {
            node["kernel"]["serviceCidr"] = json!("192.0.2.0/24");
            node["kernel"]["tenants"] = policy;
            if workspace {
                node["kernel"]["workspaceMicrovm"] = json!({"rootfs": "workspace.ext4"});
            }
            node["workloads"] = json!({
                "listen": "127.0.0.1:8088", "app": {"name": "apps", "settings": {
                    "subnet": format!("{}/28", std::net::Ipv4Addr::new(10, 245, 0, 0)), "uidRange": 21, "dns": ["203.0.113.53"],
                    "egress": ["203.0.113.53"], "kernel": "vmlinux", "supervisor": "workload.ext4",
                    "scratch": "empty.ext4", "helper": ["true"], "maxInstances": 2
                }}
            });
            node["workloads"]["app"]["name"] = json!(pool);
        }
    }

    fn tenant_caller(tenant: &str) -> Caller {
        Caller {
            token_id: format!("token-{tenant}"),
            limits: arca_mcp::auth::Limits {
                tenant: Some(tenant.to_string()),
                ..Default::default()
            },
            tools: Some(
                arca_api::verbs()
                    .iter()
                    .filter(|verb| arca_api::tenant::offered(verb))
                    .map(|verb| verb.name.to_string())
                    .collect(),
            ),
            ..doctor()
        }
    }

    impl UpdateRig {
        fn call(&self, verb: &str, args: Value, caller: &Caller) -> Result<Value, CallError> {
            tokio::task::block_in_place(|| self.handler(verb).call(args, caller))
        }

        fn create_tenant(&self, id: &str) -> Result<Value, CallError> {
            self.call(
                "tenant_create",
                json!({"id":id, "label":"Example"}),
                &Caller {
                    tools: Some(vec!["tenant_create".into()]),
                    ..doctor()
                },
            )
        }

        fn execute(&self, verb: &str, args: Value) -> Result<Value, CallError> {
            let card = self.propose_action(verb, &args)?;
            self.run(&self.approve(&card)?)
        }

        fn app_paths(&self, tenant: &str, name: &str) -> (PathBuf, PathBuf) {
            let id = service::entry_id(Some(tenant), name);
            let app = self.record_of(&id);
            let secret =
                service::secret_file(&self.cfg.state_dir.join("secrets"), &id, APP_SECRET).unwrap();
            let volume = self
                .helper
                .store()
                .join(".workload-data")
                .join(app.workload_pool.as_deref().unwrap_or("apps"))
                .join(format!("{}.ext4", app.id.unwrap()));
            (secret, volume)
        }

        fn result(&self, verb: &str, args: Value, caller: &Caller) -> Value {
            let value = self.call(verb, args, caller).unwrap();
            arca_api::conforms(&(arca_api::verb(verb).unwrap().result)(), &value).unwrap();
            value
        }
    }

    fn app_args(tenant: &str, name: &str) -> Value {
        json!({"tenant": tenant, "name": name, "template":"workit", "start":false})
    }

    fn set_app_secret(rig: &UpdateRig, tenant: &str, value: &str) {
        rig.result(
            "service_secret_set",
            json!({"tenant":tenant,"name":"web","key":APP_SECRET,"value":value}),
            &tenant_caller(tenant),
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn standalone_unscoped_route_writes_only_change_node_routes() {
        let rig = zero_rig(zero_policy(), false);
        rig.add_app(false);
        let who = doctor();
        let listed = rig.result("route_list", json!({}), &who);
        assert_eq!(listed["edge"]["name"], "arca-router");
        assert_eq!(listed["routes"][0]["hostname"], "workit.example.com");
        let added = rig.result(
            "route_add",
            json!({"hostname":"workit.example.com","instance":"workit","port":8080,"pathPrefix":"/work"}),
            &who,
        );
        assert_eq!(added["pathPrefix"], "/work");
        assert_eq!(
            rig.result(
                "route_remove",
                json!({"hostname":"workit.example.com"}),
                &who
            )["removed"],
            true
        );
        assert!(rig.record("workit").workload_routes.is_empty());

        rig.create_tenant(TENANT_A).unwrap();
        rig.result(
            "service_create",
            app_args(TENANT_A, "web"),
            &tenant_caller(TENANT_A),
        );
        rig.result(
            "route_add",
            json!({"tenant":TENANT_A,"hostname":"web.example.com","instance":"web","port":8080}),
            &who,
        );
        for (verb, args) in [
            (
                "route_add",
                json!({"hostname":"web.example.com","instance":"workit","port":8080}),
            ),
            ("route_remove", json!({"hostname":"web.example.com"})),
        ] {
            assert!(rig.call(verb, args, &who).is_err());
        }
        let listed = rig.result("route_list", json!({}), &who);
        let summary = arca_api::verb("route_list").unwrap().summary_text;
        assert_eq!(listed["edge"]["name"], "arca-router");
        assert_eq!(
            summary(&listed),
            "1 route(s) on arca-link, 0 on the edge arca-router"
        );
        assert_eq!(listed["routes"][0]["tenant"], TENANT_A);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn suppression_refuses_cold_ingress_and_a_restart_does_not_wait_for_its_image() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rig = zero_rig(zero_policy(), false);
        rig.create_tenant(TENANT_A).unwrap();
        let mut args = app_args(TENANT_A, "web");
        args.as_object_mut().unwrap().remove("start");
        rig.result("service_create", args, &tenant_caller(TENANT_A));
        set_app_secret(&rig, TENANT_A, "fixture-value");
        rig.result(
            "route_add",
            json!({"tenant":TENANT_A,"hostname":"web.example.com","instance":"web","port":8080}),
            &doctor(),
        );
        let id = service::entry_id(Some(TENANT_A), "web");
        let routes = rig.kernel.lock().unwrap().http_routes();
        let ingress =
            crate::http_ingress::Ingress::bind((*rig.cfg).clone(), routes, Some(rig.node.clone()))
                .unwrap();
        let serving = tokio::spawn(async move { ingress.serve().await.unwrap() });
        let (reached, fetching) = std::sync::mpsc::channel();
        let (resume, paused) = oneshot::channel();
        *rig.fetch_gate.lock().unwrap() = Some((reached, paused));
        let mut client =
            tokio::net::UnixStream::connect(rig.cfg.state_dir.join(crate::http_ingress::SOCKET))
                .await
                .unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: web.example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tokio::task::block_in_place(|| fetching.recv_timeout(Duration::from_secs(3))).unwrap();
        rig.node.suppress_routes(&id).unwrap();
        let mut status = [0; 12];
        tokio::time::timeout(Duration::from_millis(500), client.read_exact(&mut status))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&status, b"HTTP/1.1 503");

        let restart = rig.handler("instance_restart");
        let restarting = tokio::task::spawn_blocking(move || {
            restart.call(
                json!({"tenant":TENANT_A,"service":"web"}),
                &tenant_caller(TENANT_A),
            )
        });
        // The request's image is still being fetched, and nothing waits for it any more.
        let restarted = tokio::time::timeout(Duration::from_secs(5), restarting)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(restarted["status"], "running");
        assert!(resume.is_closed());
        assert_eq!(rig.helper.jails().len(), 1);
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_helper_end_releases_the_power_gate_at_the_stop_deadline() {
        stop_with_paused_end(false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_end_after_the_stop_deadline_can_be_retried() {
        stop_with_paused_end(true).await;
    }

    async fn stop_with_paused_end(fail_end: bool) {
        let rig = zero_rig(zero_policy(), false);
        rig.create_tenant(TENANT_A).unwrap();
        let tenant = tenant_caller(TENANT_A);
        rig.result("service_create", app_args(TENANT_A, "web"), &tenant);
        set_app_secret(&rig, TENANT_A, "fixture-value");
        let target = json!({"tenant":TENANT_A,"service":"web"});
        rig.result("instance_start", target.clone(), &tenant);
        let id = service::entry_id(Some(TENANT_A), "web");
        let (reached, resume) = rig.helper.gate("end");
        rig.helper.fail_ends(u32::from(fail_end));
        let stop = rig.handler("instance_stop");
        let stop_args = target.clone();
        let stopped = tokio::task::spawn_blocking(move || stop.call(stop_args, &tenant));
        tokio::task::block_in_place(|| reached.recv_timeout(Duration::from_secs(3))).unwrap();
        let error = tokio::time::timeout(stop_deadline(), stopped)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(error.refusal().unwrap().1.contains("stop deadline"));
        assert!(rig.kernel.lock().unwrap().write_gate().try_lock().is_ok());
        let start = rig.handler("instance_start");
        let start_args = target.clone();
        let started =
            tokio::task::spawn_blocking(move || start.call(start_args, &tenant_caller(TENANT_A)));
        let error = tokio::time::timeout(Duration::from_secs(2), started)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(error.refusal().unwrap().1.contains("already stopping"));
        let write = rig.handler("tenant_create");
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || {
                write.call(
                    json!({"id":TENANT_B, "label":"Example"}),
                    &Caller {
                        tools: Some(vec!["tenant_create".into()]),
                        ..doctor()
                    },
                )
            }),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        drop(resume);
        tokio::time::timeout(Duration::from_secs(2), async {
            while rig.node.check_stop(&id, true).is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        if fail_end {
            let error = rig
                .call("instance_start", target.clone(), &tenant_caller(TENANT_A))
                .unwrap_err();
            assert!(error.refusal().unwrap().1.contains("teardown failed"));
            assert_eq!(rig.helper.jails().len(), 1);
            rig.result("instance_stop", target, &tenant_caller(TENANT_A));
        }
        rig.node.with_app_io_held(&id, || ()).await;
        assert!(rig.node.app_address(&id).is_none());
        assert!(rig.helper.jails().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn standalone_tenant_ingress_wakes_idle_apps_and_denies_suppressed_or_stopped_apps() {
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UnixStream};

        async fn head(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                bytes.push(stream.read_u8().await.unwrap());
            }
            bytes
        }

        tokio::time::timeout(Duration::from_secs(85), async {
            let rig = zero_rig(zero_policy(), false);
            rig.create_tenant(TENANT_A).unwrap();
            let mut args = app_args(TENANT_A, "web");
            args.as_object_mut().unwrap().remove("start");
            rig.result("service_create", args, &tenant_caller(TENANT_A));
            set_app_secret(&rig, TENANT_A, "fixture-value");
            let doctor = doctor();
            rig.result(
                "route_add",
                json!({"tenant":TENANT_A,"hostname":"web.example.com","instance":"web","port":8080}),
                &doctor,
            );
            let id = service::entry_id(Some(TENANT_A), "web");
            assert!(rig.record_of(&id).start);
            assert!(rig.node.app_address(&id).is_none());

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
                unreachable!();
            };
            let routes = rig.kernel.lock().unwrap().http_routes();
            let path = rig.cfg.state_dir.join(crate::http_ingress::SOCKET);
            let mut ingress = crate::http_ingress::Ingress::bind(
                (*rig.cfg).clone(), routes, Some(rig.node.clone()),
            ).unwrap();
            let suppress_on_connect = Arc::new(AtomicBool::new(false));
            ingress.set_test_upstream(address, {
                let armed = suppress_on_connect.clone();
                let node = rig.node.clone();
                let id = id.clone();
                move || {
                    if armed.swap(false, Ordering::AcqRel) {
                        node.suppress_routes(&id).unwrap();
                    }
                }
            });
            let serving = tokio::spawn(async move { ingress.serve().await.unwrap() });
            let send = |message: &'static [u8]| async {
                let mut client = UnixStream::connect(&path).await.unwrap();
                client.write_all(message).await.unwrap();
                client
            };
            let request = || send(b"GET / HTTP/1.1\r\nHost: web.example.com\r\nConnection: close\r\n\r\n");
            let mut client = request().await;
            let (mut upstream, _) = listener.accept().await.unwrap();
            assert!(head(&mut upstream).await.starts_with(b"GET / "));
            upstream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nfirst").await.unwrap();
            let mut status = [0; 12];
            client.read_exact(&mut status).await.unwrap();
            assert_eq!(&status, b"HTTP/1.1 200");
            assert!(rig.node.app_address(&id).is_some());
            // The lease keeps the app running, while the response holds no guest I/O lock.
            rig.node.with_app_io_held(&id, || ()).await;
            upstream.write_all(b"!").await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.ends_with("first!"));
            drop(upstream);

            let pulled = rig.pulled.lock().unwrap().len();
            assert_eq!(pulled, 1);
            // Wait long enough for the first release to run before asking for another turn.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(rig.node.app_address(&id).is_some());
            let mut client = request().await;
            let (mut upstream, _) = listener.accept().await.unwrap();
            assert!(head(&mut upstream).await.starts_with(b"GET / "));
            upstream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond").await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.ends_with("second"));
            assert_eq!(rig.pulled.lock().unwrap().len(), pulled);
            drop(upstream);
            while rig.node.app_address(&id).is_some() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }

            let target = json!({"tenant":TENANT_A,"service":"web"});
            rig.result("instance_start", target.clone(), &tenant_caller(TENANT_A));
            suppress_on_connect.store(true, Ordering::Release);
            request().await.read_exact(&mut status).await.unwrap();
            assert_eq!(&status, b"HTTP/1.1 503");
            let (mut blocked, _) = listener.accept().await.unwrap();
            assert_eq!(blocked.read(&mut [0; 1]).await.unwrap(), 0);
            assert!(rig.marked(&id));
            assert!(rig.node.app_address(&id).is_some());
            request().await.read_exact(&mut status).await.unwrap();
            assert_eq!(&status, b"HTTP/1.1 503");
            assert!(tokio::time::timeout(Duration::from_millis(25), listener.accept()).await.is_err());
            rig.node.unsuppress_routes(&id).unwrap();

            let open_sse = || async {
                let mut client = request().await;
                let (mut upstream, _) = listener.accept().await.unwrap();
                head(&mut upstream).await;
                upstream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n").await.unwrap();
                assert!(head(&mut client).await.starts_with(b"HTTP/1.1 200"));
                (client, upstream)
            };
            let (mut suppressed, mut suppressed_upstream) = open_sse().await;
            rig.node.suppress_routes(&id).unwrap();
            let mut buffered = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), suppressed.read_to_end(&mut buffered)).await.unwrap().unwrap();
            assert_eq!(suppressed_upstream.read(&mut [0; 1]).await.unwrap(), 0);
            rig.node.unsuppress_routes(&id).unwrap();

            let (mut sse, mut sse_upstream) = open_sse().await;
            let mut ws = send(b"GET / HTTP/1.1\r\nHost: web.example.com\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n").await;
            let (mut ws_upstream, _) = listener.accept().await.unwrap();
            head(&mut ws_upstream).await;
            ws_upstream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
            assert!(head(&mut ws).await.starts_with(b"HTTP/1.1 101"));
            ws.write_all(b"live").await.unwrap();
            let mut relayed = [0; 4];
            ws_upstream.read_exact(&mut relayed).await.unwrap();
            assert_eq!(&relayed, b"live");
            let mut upload = send(b"POST / HTTP/1.1\r\nHost: web.example.com\r\nContent-Length: 10\r\n\r\nx").await;
            let (mut upload_upstream, _) = listener.accept().await.unwrap();
            assert!(head(&mut upload_upstream).await.starts_with(b"POST / "));
            assert_eq!(upload_upstream.read_u8().await.unwrap(), b'x');

            let (draining, allow_drain) = rig.helper.pause_app_drain();
            let restart = rig.handler("instance_restart");
            let restart_args = target.clone();
            let started = tokio::time::Instant::now();
            let mut restarting = tokio::task::spawn_blocking(move || {
                restart.call(restart_args, &tenant_caller(TENANT_A))
            });
            let restarted = tokio::time::timeout(stop_deadline(), &mut restarting).await;
            if restarted.is_err() {
                drop((sse, sse_upstream, ws, ws_upstream, upload, upload_upstream));
                let _ = restarting.await;
                panic!("tenant restart was held by open ingress streams after the grace period");
            }
            assert_eq!(restarted.unwrap().unwrap().unwrap()["status"], "running");
            draining.try_recv().expect("the guest received Drain before End");
            drop(allow_drain);
            assert!(started.elapsed() >= crate::workloads::STOP.streams);
            assert!(rig.kernel.lock().unwrap().write_gate().try_lock().is_ok());
            sse.read_to_end(&mut buffered).await.unwrap();
            assert_eq!(sse_upstream.read(&mut [0; 1]).await.unwrap(), 0);
            assert_eq!(ws.read(&mut [0; 1]).await.unwrap(), 0);
            assert_eq!(ws_upstream.read(&mut [0; 1]).await.unwrap(), 0);
            let mut upload_reply = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), upload.read_to_end(&mut upload_reply)).await.unwrap().unwrap();
            assert!(upload_reply.is_empty() || upload_reply.starts_with(b"HTTP/1.1 503"));
            assert_eq!(upload_upstream.read(&mut [0; 1]).await.unwrap(), 0);
            assert!(rig.node.app_address(&id).is_some());
            assert_eq!(rig.helper.jails().len(), 1);
            rig.result("instance_stop", target, &tenant_caller(TENANT_A));
            assert!(rig.node.app_address(&id).is_none());
            assert!(rig.helper.jails().is_empty());
            request().await.read_exact(&mut status).await.unwrap();
            assert_eq!(&status, b"HTTP/1.1 503");
            serving.abort();
            assert!(serving.await.unwrap_err().is_cancelled());
        }).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn standalone_tenant_routes_move_persist_and_follow_service_removals() {
        let rig = zero_rig(zero_policy(), false);
        let caller = doctor();
        for tenant in [TENANT_A, TENANT_B] {
            rig.create_tenant(tenant).unwrap();
            rig.result(
                "service_create",
                app_args(tenant, "web"),
                &tenant_caller(tenant),
            );
        }
        let mut second = app_args(TENANT_A, "preview");
        second["deploy"] = json!("trial");
        rig.result("service_create", second, &tenant_caller(TENANT_A));
        rig.add_app(false);
        let args = |host: &str, tenant: &str, instance: &str, port: u16| {
            json!({
                "hostname":host, "tenant":tenant, "instance":instance, "port":port
            })
        };
        let host = "tenant.example.com";
        let add = |rig: &UpdateRig, tenant: &str, instance: &str, port: u16| {
            rig.call("route_add", args(host, tenant, instance, port), &caller)
        };
        let list = |rig: &UpdateRig, tenant| {
            rig.result("route_list", json!({"tenant":tenant}), &caller)["routes"].clone()
        };
        let remove = |rig: &UpdateRig, tenant| {
            rig.call(
                "route_remove",
                json!({"hostname":host,"tenant":tenant}),
                &caller,
            )
        };
        let other_instance = format!("web-{TENANT_B}");
        assert!(add(&rig, TENANT_A, &other_instance, 8080).is_err());
        assert_eq!(
            add(&rig, TENANT_A, "web", 3000)
                .unwrap_err()
                .refusal()
                .unwrap()
                .1,
            "the app does not declare the route port"
        );
        assert!(
            rig.call(
                "route_add",
                args("workit.example.com", TENANT_A, "web", 8080),
                &caller
            )
            .is_err()
        );
        assert!(
            rig.call(
                "route_remove",
                json!({"hostname":"workit.example.com","tenant":TENANT_A}),
                &caller
            )
            .is_err()
        );
        for (field, value) in [
            ("reach", json!("public")),
            ("reach", json!("tailnet")),
            ("reach", json!("lan")),
            ("adopt_unmanaged_dns", json!(true)),
            ("confirm", json!(true)),
        ] {
            let mut bad = args(host, TENANT_A, "web", 8080);
            bad[field] = value;
            assert!(rig.call("route_add", bad, &caller).is_err(), "{field}");
        }
        let route = rig.result("route_add", args(host, TENANT_A, "web", 8080), &caller);
        assert_eq!(route["reach"], "private");
        assert_eq!(route["tenant"], TENANT_A);
        let seq = rig.kernel.lock().unwrap().applied_seq();
        assert_eq!(add(&rig, TENANT_A, "web", 8080).unwrap(), route);
        assert_eq!(rig.kernel.lock().unwrap().applied_seq(), seq);
        assert!(add(&rig, TENANT_B, "web", 8080).is_err());
        assert!(remove(&rig, TENANT_B).is_err());
        assert_eq!(list(&rig, TENANT_B), json!([]));
        assert_eq!(
            add(&rig, TENANT_A, "preview", 8080).unwrap()["instance"],
            format!("preview-{TENANT_A}")
        );
        assert!(
            rig.record_of(&service::entry_id(Some(TENANT_A), "web"))
                .workload_routes
                .is_empty()
        );

        let rig = rig.reopen_with(zero_config(zero_policy(), false, "apps"));
        let snapshot = rig.kernel.lock().unwrap().http_routes();
        assert_eq!(snapshot.port_for_test(host), Some(8080));
        assert_eq!(
            list(&rig, TENANT_A)[0]["instance"],
            format!("preview-{TENANT_A}")
        );
        assert_eq!(remove(&rig, TENANT_A).unwrap()["removed"], true);
        assert_eq!(snapshot.port_for_test(host), None);
        assert_eq!(remove(&rig, TENANT_A).unwrap()["removed"], false);

        add(&rig, TENANT_A, "preview", 8080).unwrap();
        rig.result(
            "deploy_rollback",
            json!({"tenant":TENANT_A,"deploy":"trial"}),
            &tenant_caller(TENANT_A),
        );
        assert_eq!(list(&rig, TENANT_A), json!([]));
        assert_eq!(snapshot.port_for_test(host), None);
        add(&rig, TENANT_A, "web", 8080).unwrap();
        rig.execute("service_remove", json!({"tenant":TENANT_A, "name":"web"}))
            .unwrap();
        assert_eq!(list(&rig, TENANT_A), json!([]));
        add(&rig, TENANT_B, "web", 8080).unwrap();

        let mut tombstone = rig.record_of(&service::entry_id(Some(TENANT_B), "web"));
        tombstone.removing = true;
        put(&mut rig.kernel.lock().unwrap(), &tombstone, UPDATE_NOW).unwrap();
        assert_eq!(snapshot.port_for_test(host), None);
        assert!(add(&rig, TENANT_B, "web", 8080).is_err());
        rig.execute("tenant_remove", json!({"id":TENANT_B}))
            .unwrap();
        let all = rig.result("route_list", json!({}), &caller);
        assert_eq!(all["routes"].as_array().unwrap().len(), 1);
        assert_eq!(all["routes"][0]["hostname"], "workit.example.com");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_only_route_writes_refuse_and_listing_is_available() {
        let rig = zero_rig(zero_policy(), false);
        rig.create_tenant(TENANT_A).unwrap();
        let who = doctor();
        rig.result(
            "service_create",
            app_args(TENANT_A, "web"),
            &tenant_caller(TENANT_A),
        );
        let add =
            json!({"hostname":"web.example.com", "tenant":TENANT_A,"instance":"web","port":8080});
        rig.result("route_add", add.clone(), &who);
        let rig = rig.reopen_with(|dir, node| {
            zero_config(zero_policy(), false, "apps")(dir, node);
            node["incus"] = json!({"socket": dir.join("incus.sock")});
        });
        assert!(node_only_looks(&rig.cfg));
        for (verb, args) in [
            ("route_add", add),
            (
                "route_remove",
                json!({"hostname":"web.example.com","tenant":TENANT_A}),
            ),
            ("route_remove", json!({"hostname":"web.example.com"})),
            (
                "route_add",
                json!({"hostname":"web.example.com","instance":"web","port":8080}),
            ),
        ] {
            assert_eq!(
                rig.call(verb, args, &who).unwrap_err().refusal().unwrap().1,
                arca_mcp::jsonrpc::ONLY_LOOKS_NOTE
            );
        }
        assert_eq!(
            rig.result("route_list", json!({"tenant":TENANT_A}), &who)["routes"][0]["port"],
            8080
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_only_incus_node_refuses_retained_firecracker_app_power() {
        let rig = zero_rig(zero_policy(), false);
        rig.create_tenant(TENANT_A).unwrap();
        let who = tenant_caller(TENANT_A);
        rig.result("service_create", app_args(TENANT_A, "web"), &who);
        set_app_secret(&rig, TENANT_A, "fixture-value");

        let rig = rig.reopen_with(|dir, node| {
            zero_config(zero_policy(), false, "apps")(dir, node);
            node["incus"] = json!({"socket": dir.join("incus.sock")});
        });
        assert!(node_only_looks(&rig.cfg));
        let power = json!({"tenant":TENANT_A,"service":"web"});
        let (_, retained) = power_target(&rig.kernel.lock().unwrap(), &power).unwrap();
        assert!(!retained.start);
        let desired = rig.cfg.state_dir.join(crate::desired_store::STATE_FILE);
        let before = fs::read(&desired).unwrap();
        let commands = rig.helper.commands();
        for verb in ["instance_start", "instance_stop", "instance_restart"] {
            let error = rig.call(verb, power.clone(), &who).unwrap_err();
            assert_eq!(
                error.refusal(),
                Some((
                    "InstanceLifecycleDisabled",
                    arca_mcp::jsonrpc::ONLY_LOOKS_NOTE
                )),
                "{verb}: {error:?}"
            );
        }
        assert_eq!(fs::read(desired).unwrap(), before);
        assert!(!rig.record_of(&retained.entry_id()).start);
        assert_eq!(rig.helper.commands(), commands);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_incus_app_pool_change_preserves_the_record_and_disk() {
        let rig = rig_on_config(false, zero_config(zero_policy(), false, "apps-a"));
        rig.create_tenant(TENANT_A).unwrap();
        let who = tenant_caller(TENANT_A);
        let service = json!({"tenant":TENANT_A,"name":"web"});
        let power = json!({"tenant":TENANT_A,"service":"web"});
        rig.result("service_create", app_args(TENANT_A, "web"), &who);
        set_app_secret(&rig, TENANT_A, "fixture-value");
        rig.result("instance_start", power.clone(), &who);
        let entry = service::entry_id(Some(TENANT_A), "web");
        let original = rig.record_of(&entry);
        assert_eq!(original.workload_pool.as_deref(), Some("apps-a"));
        let (secret, volume) = rig.app_paths(TENANT_A, "web");
        assert!(secret.is_file() && volume.is_file());
        rig.result("instance_stop", power.clone(), &who);
        let rig = rig.reopen_with(zero_config(zero_policy(), false, "apps-b"));
        for error in [
            rig.call("instance_start", power, &who).unwrap_err(),
            rig.execute("service_remove", service.clone()).unwrap_err(),
        ] {
            let message = error.refusal().unwrap().1;
            assert!(
                message.contains("apps-a") && message.contains("apps-b"),
                "{message}"
            );
        }
        assert_eq!(rig.record_of(&entry).id, original.id);
        assert!(secret.is_file() && volume.is_file());
        let rig = rig.reopen_with(zero_config(zero_policy(), false, "apps-a"));
        assert_eq!(
            rig.execute("service_remove", service).unwrap()["removed"],
            true
        );
        assert!(!secret.exists() && !volume.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_incus_app_removal_tombstone_blocks_writes_after_disk_deletion() {
        let rig = zero_rig(zero_policy(), false);
        rig.create_tenant(TENANT_A).unwrap();
        let who = tenant_caller(TENANT_A);
        rig.result("service_create", app_args(TENANT_A, "web"), &who);
        set_app_secret(&rig, TENANT_A, "fixture-value");
        let power = json!({"tenant":TENANT_A,"service":"web"});
        rig.result("instance_start", power.clone(), &who);
        let service = json!({"tenant":TENANT_A,"name":"web"});
        let entry = service::entry_id(Some(TENANT_A), "web");
        let original_id = rig.record_of(&entry).id;
        let (secret, volume) = rig.app_paths(TENANT_A, "web");
        let directory = secret.parent().unwrap();
        assert!(secret.is_file() && volume.is_file());
        fs::remove_dir_all(directory).unwrap();
        fs::write(directory, []).unwrap();
        let error = rig.execute("service_remove", service.clone()).unwrap_err();
        assert!(
            error
                .refusal()
                .unwrap()
                .1
                .contains("workload secrets could not be removed")
        );
        assert!(!volume.exists());

        let rig = rig.reopen_with(zero_config(zero_policy(), false, "apps"));
        let record = rig.record_of(&entry);
        assert_eq!(record.id, original_id);
        assert!(record.removing);
        let claim = claim_app(&rig.node, &record).unwrap();
        for (verb, args) in [
            ("instance_start", power.clone()),
            ("instance_restart", power),
            (
                "service_update",
                json!({"tenant":TENANT_A,"name":"web","digest":NEW_DIGEST}),
            ),
            (
                "service_secret_set",
                json!({"tenant":TENANT_A,"name":"web","key":APP_SECRET,"value":"fixture-new"}),
            ),
        ] {
            let error = rig.call(verb, args, &who).unwrap_err();
            assert!(
                error
                    .refusal()
                    .unwrap()
                    .1
                    .contains("service is being removed"),
                "{verb}: {error:?}"
            );
        }
        drop(claim);
        assert!(!volume.exists());
        fs::remove_file(directory).unwrap();
        assert_eq!(
            rig.execute("service_remove", service).unwrap()["removed"],
            true
        );
        assert!(
            !rig.kernel
                .lock()
                .unwrap()
                .entries()
                .iter()
                .any(|held| held.id.0 == entry)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_incus_tenant_app_lifecycle_and_deploy_confirmation() {
        let rig = zero_rig(zero_policy(), false);
        assert!(crate::config::check(&rig.cfg).is_ok());
        assert_eq!(rig.create_tenant(TENANT_A).unwrap()["instances"], 0);
        let who = tenant_caller(TENANT_A);
        let tenant = json!({"id":TENANT_A});
        let service = json!({"tenant":TENANT_A,"name":"web"});
        let power = json!({"tenant":TENANT_A,"service":"web"});
        let deploy = json!({"tenant":TENANT_A,"deploy":"first"});
        let rows = rig.result("tenant_list", json!({}), &doctor());
        let caps = &rows["tenants"][0]["caps"];
        assert_eq!(caps.as_object().unwrap().len(), 6);
        assert_eq!(caps["containers"], 0);

        let mut create = app_args(TENANT_A, "web");
        create["deploy"] = json!("first");
        assert_eq!(
            rig.result("service_create", create.clone(), &who)["state"],
            "stopped"
        );
        assert!(rig.call("service_create", create, &who).is_err());
        let status = rig.result("tenant_status", tenant.clone(), &who);
        assert_eq!(status["instances"], 0);
        assert_eq!(
            status["use"],
            json!({
                "instances":1, "containers":0, "virtualMachines":0,
                "cpu":1, "memoryBytes":256 << 20, "diskBytes":10u64 << 30
            })
        );
        set_app_secret(&rig, TENANT_A, "fixture-a");
        assert_eq!(
            rig.result("instance_start", power.clone(), &who)["status"],
            "running"
        );
        let entry_id = service::entry_id(Some(TENANT_A), "web");
        let address = rig.node.app_address(&entry_id).unwrap().to_string();
        let usage = rig
            .node
            .with_app_io_held(&entry_id, || {
                assert_eq!(
                    rig.result("tenant_status", tenant.clone(), &who)["instances"],
                    1
                );
                rig.result("tenant_usage", tenant.clone(), &who)
            })
            .await;
        assert_eq!(
            usage["instances"][0],
            json!({
                "name":format!("web-{TENANT_A}"),"service":"web","kind":"vm","state":"running",
                "limitsCpu":"1","limitsMemory":"256MiB","rootDiskSize":"10GiB","ipv4":address,
                "provisional":true,"deploy":"first"
            })
        );
        assert_eq!(
            rig.result("service_list", json!({"tenant":TENANT_A}), &who)["services"][0]["state"],
            "running"
        );
        assert_eq!(
            rig.result("service_status", service.clone(), &who)["state"],
            "running"
        );
        assert_eq!(
            rig.result("service_logs", service.clone(), &who)["source"],
            "journal"
        );
        let denied = rig
            .call(
                "service_connect",
                json!({"tenant":TENANT_A,"from":"web","to":"db"}),
                &who,
            )
            .unwrap_err();
        assert!(
            denied
                .refusal()
                .unwrap()
                .1
                .contains("links are unavailable")
        );
        assert_eq!(
            rig.result("deploy_confirm", deploy, &who)["confirmed"],
            true
        );
        let usage = rig.result("tenant_usage", tenant.clone(), &who);
        assert!(usage["instances"][0].get("provisional").is_none());

        let update = rig
            .execute(
                "service_update",
                json!({"tenant":TENANT_A,"name":"web","digest":NEW_DIGEST}),
            )
            .unwrap();
        assert_eq!(update["updated"], true);
        assert_eq!(
            rig.record_of(&entry_id).workload_pool.as_deref(),
            Some("apps")
        );
        assert_eq!(
            rig.execute("instance_restart", power.clone()).unwrap()["status"],
            "running"
        );
        assert_eq!(
            rig.execute("instance_stop", power).unwrap()["status"],
            "stopped"
        );
        let (secret, volume) = rig.app_paths(TENANT_A, "web");
        assert!(secret.is_file() && volume.is_file());
        assert_eq!(
            rig.execute("service_remove", service).unwrap()["removed"],
            true
        );
        assert!(!secret.exists() && !volume.exists());
        assert_eq!(
            rig.execute("tenant_remove", tenant).unwrap()["removed"],
            true
        );
        assert_eq!(
            rig.result("tenant_list", json!({}), &doctor())["tenants"],
            json!([])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_incus_same_name_apps_are_isolated_through_rollback_and_tenant_removal() {
        let rig = zero_rig(zero_policy(), false);
        let a = rig.create_tenant(TENANT_A).unwrap();
        let b = rig.create_tenant(TENANT_B).unwrap();
        assert_ne!(a["block"], b["block"]);
        let first = tenant_caller(TENANT_A);
        let second = tenant_caller(TENANT_B);
        rig.execute(
            "service_create",
            json!({"name":"web","template":"workit","start":false}),
        )
        .unwrap();
        rig.result(
            "service_create",
            json!({
                "tenant":TENANT_A,"name":"web","template":"workit","start":false,"deploy":"preview"
            }),
            &first,
        );
        rig.result("service_create", app_args(TENANT_B, "web"), &second);
        rig.execute("service_create", app_args(TENANT_B, "only-b"))
            .unwrap();
        for (id, who, value) in [
            (TENANT_A, &first, "alpha-fixture"),
            (TENANT_B, &second, "beta-fixture"),
        ] {
            set_app_secret(&rig, id, value);
            rig.result("instance_start", json!({"tenant":id,"service":"web"}), who);
        }
        let (a_secret, a_volume) = rig.app_paths(TENANT_A, "web");
        let (b_secret, b_volume) = rig.app_paths(TENANT_B, "web");
        assert_ne!(a_volume, b_volume);
        assert_eq!(
            fs::read_to_string(&a_secret).unwrap().trim(),
            "alpha-fixture"
        );
        assert_eq!(
            fs::read_to_string(&b_secret).unwrap().trim(),
            "beta-fixture"
        );
        let starts = rig.helper.app_starts();
        assert_eq!(starts[0].1.secrets[APP_SECRET], "alpha-fixture");
        assert_eq!(starts[1].1.secrets[APP_SECRET], "beta-fixture");

        let own = rig.result("service_list", json!({"tenant":TENANT_A}), &first);
        assert_eq!(own["services"].as_array().unwrap().len(), 1);
        assert_eq!(
            own["services"][0]["id"],
            json!(rig.record_of(&service::entry_id(Some(TENANT_A), "web")).id)
        );
        let node = rig.result("service_list", json!({}), &doctor());
        assert_eq!(node["services"].as_array().unwrap().len(), 1);
        assert_eq!(
            node["services"][0]["id"],
            json!(rig.record_of("service-web").id)
        );
        for (verb, named) in [
            ("service_list", json!({})),
            ("service_status", json!({"name":"web"})),
            ("service_logs", json!({"name":"web"})),
            (
                "service_secret_set",
                json!({"name":"web","key":APP_SECRET,"value":"other-fixture"}),
            ),
            ("instance_start", json!({"service":"web"})),
            ("instance_stop", json!({"service":"web"})),
            ("service_remove", json!({"name":"web","approval":"fixture"})),
        ] {
            let mut foreign = named.clone();
            foreign["tenant"] = json!(TENANT_B);
            assert!(rig.call(verb, foreign, &first).is_err(), "{verb}");
            let node = if verb.starts_with("instance_") {
                json!({"project":arca_netproject::PROJECT,"instance":"web"})
            } else {
                named
            };
            assert!(rig.call(verb, node, &first).is_err(), "{verb}");
        }
        assert!(
            rig.call(
                "instance_stop",
                json!({"tenant":TENANT_A,"instance":format!("web-{TENANT_B}")}),
                &first
            )
            .is_err()
        );
        let rolled_back = rig.result(
            "deploy_rollback",
            json!({"tenant":TENANT_A,"deploy":"preview"}),
            &first,
        );
        assert_eq!(rolled_back["removed"], json!(["web"]));
        assert!(!a_secret.exists() && !a_volume.exists());
        assert!(b_secret.is_file() && b_volume.is_file());
        assert_eq!(
            rig.result(
                "service_status",
                json!({"tenant":TENANT_B,"name":"web"}),
                &second
            )["state"],
            "running"
        );
        assert_eq!(
            rig.result("service_status", json!({"name":"web"}), &doctor())["state"],
            "stopped"
        );
        rig.execute("tenant_remove", json!({"id":TENANT_B}))
            .unwrap();
        assert!(!b_secret.exists() && !b_volume.exists());
        assert_eq!(
            rig.result("service_list", json!({}), &doctor())["services"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_incus_confirmed_deploy_removal_and_tenant_cap_changes() {
        let rig = zero_rig(zero_policy(), false);
        rig.create_tenant(TENANT_A).unwrap();
        let who = tenant_caller(TENANT_A);
        let deploy = json!({"tenant":TENANT_A,"deploy":"first"});
        let mut create = app_args(TENANT_A, "web");
        create["deploy"] = json!("first");
        rig.result("service_create", create, &who);
        rig.result(
            "tenant_label_set",
            json!({"id":TENANT_A,"label":"Updated"}),
            &doctor(),
        );
        assert_eq!(
            rig.result("tenant_status", json!({"id":TENANT_A}), &who)["label"],
            "Updated"
        );
        let floor = rig
            .propose_action(
                "tenant_caps_set",
                &json!({"id":TENANT_A,"caps":{"disk":"1GiB"}}),
            )
            .unwrap_err();
        assert_eq!(floor.refusal().unwrap().0, "capacity");
        assert_eq!(
            rig.execute("tenant_caps_set", json!({"id":TENANT_A,"caps":{"cpu":6}}))
                .unwrap()["caps"]["cpu"],
            6
        );
        set_app_secret(&rig, TENANT_A, "fixture-secret");
        rig.result(
            "instance_start",
            json!({"tenant":TENANT_A,"service":"web"}),
            &who,
        );
        let (secret, volume) = rig.app_paths(TENANT_A, "web");
        assert!(rig.propose_action("deploy_remove", &deploy).is_err());
        rig.result("deploy_confirm", deploy.clone(), &who);
        assert_eq!(
            rig.execute("deploy_remove", deploy).unwrap()["parts"],
            json!(["web"])
        );
        assert!(!secret.exists() && !volume.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_incus_admission_refuses_each_app_cap_and_tenant_limit() {
        for (key, value, reason) in [
            ("instances", json!(1), "limits.instances"),
            ("cpu", json!(1), "limits.cpu"),
            ("memory", json!("256MiB"), "limits.memory"),
            ("disk", json!("10GiB"), "limits.disk"),
        ] {
            let mut policy = zero_policy();
            policy["defaultCaps"]["virtualMachines"] = json!(0);
            policy["defaultCaps"][key] = value;
            let rig = zero_rig(policy, false);
            rig.create_tenant(TENANT_A).unwrap();
            let who = tenant_caller(TENANT_A);
            rig.call("service_create", app_args(TENANT_A, "web"), &who)
                .unwrap();
            let refusal = rig
                .call("service_create", app_args(TENANT_A, "extra"), &who)
                .unwrap_err();
            assert_eq!(refusal.refusal().unwrap().0, "capacity");
            assert!(refusal.refusal().unwrap().1.contains(reason), "{refusal:?}");
        }
        for (section, field, expected) in [
            ("", "maxTenants", "maxTenants"),
            ("capacity", "instances", "capacity.instances"),
            ("createRate", "count", "rate"),
        ] {
            let mut policy = zero_policy();
            if section.is_empty() {
                policy[field] = json!(1);
            } else {
                policy[section][field] = if section == "capacity" {
                    json!(4)
                } else {
                    json!(1)
                };
            }
            let rig = zero_rig(policy, false);
            rig.create_tenant(TENANT_A).unwrap();
            if expected == "rate" {
                rig.execute("tenant_remove", json!({"id":TENANT_A}))
                    .unwrap();
            }
            let error = rig.create_tenant(TENANT_B).unwrap_err();
            let (code, message) = error.refusal().unwrap();
            if expected == "rate" {
                assert_eq!(code, expected);
            } else {
                assert_eq!(code, "capacity");
                assert!(message.contains(expected), "{message}");
            }
        }
        let rig = zero_rig(zero_policy(), false);
        let mut no_pool = (*rig.cfg).clone();
        no_pool.workloads = None;
        assert!(matches!(
            crate::config::check(&no_pool),
            Err(crate::config::ConfigError::Tenants(_))
        ));

        let mut policy = zero_policy();
        policy["createRate"]["count"] = json!(2);
        let rig = zero_rig(policy, false);
        rig.create_tenant(TENANT_A).unwrap();
        let journal = rig.cfg.state_dir.join("tenant-creates");
        fs::write(&journal, format!("{UPDATE_NOW}\n{}", u64::MAX)).unwrap();
        rig.create_tenant(TENANT_B).unwrap();
        assert_eq!(
            fs::read_to_string(&journal).unwrap(),
            format!("{UPDATE_NOW}\n{UPDATE_NOW}\n")
        );
    }

    fn write_workspace_template(rig: &UpdateRig) {
        let template = crate::workspace::TEMPLATE;
        fs::write(
            rig.cfg
                .state_dir
                .join("templates")
                .join(format!("{template}.json")),
            json!({
                "name":template, "kind":"virtual-machine", "image":"images:debian/13",
                "limits":{"cpu":"2","memory":"4GiB"},"rootSize":"20GiB","ports":[3082],
                "settings":{"reach":"cloud","publicUrl":"https://workspace.example.test/default"},
                "createSettings":["publicUrl"],"secrets":["APP_TOKEN"]
            })
            .to_string(),
        )
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn divergent_route_move_from_a_pending_workspace_keeps_both_services_unresolved() {
        use crate::kernel::PendingRoute;
        let rig = zero_rig(zero_policy(), true);
        write_workspace_template(&rig);
        crate::workspace::TEST_HELPER.set(Some(rig.helper.clone()));
        rig.create_tenant(TENANT_A).unwrap();
        let tenant = tenant_caller(TENANT_A);
        rig.result("service_create", json!({
            "tenant":TENANT_A,"name":"workspace","template":crate::workspace::TEMPLATE,"start":false
        }), &tenant);
        rig.result(
            "service_secret_set",
            json!({
                "tenant":TENANT_A,"name":"workspace","key":"APP_TOKEN","value":"fixture-value"
            }),
            &tenant,
        );
        let power = json!({"tenant":TENANT_A,"service":"workspace"});
        rig.result("instance_start", power.clone(), &tenant);
        rig.result("service_create", app_args(TENANT_A, "web"), &tenant);
        let who = doctor();
        let host = "workspace.example.com";
        let add = |hostname: &str, instance: &str| {
            json!({
                "hostname":hostname,"tenant":TENANT_A,"instance":instance,"port":8080
            })
        };
        rig.result("route_add", add(host, "workspace"), &who);
        let existing = add("web.example.com", "web");
        rig.result("route_add", existing.clone(), &who);
        let helper = rig.helper.clone();
        let rig = rig.reopen_with(zero_config(zero_policy(), true, "apps"));
        let source = service::entry_id(Some(TENANT_A), "workspace");
        let dest = service::entry_id(Some(TENANT_A), "web");
        let changes = [&source, &dest].map(|id| {
            let mut cfg = rig.record_of(id);
            cfg.workload_routes.clear();
            service_wiring::change(&cfg).unwrap()
        });
        {
            let mut kernel = rig.kernel.lock().unwrap();
            assert_eq!(kernel.unresolved_routes.len(), 1);
            assert!(
                kernel
                    .unresolved_routes
                    .contains_key(&PendingRoute::Workspace(source.clone()))
            );
            crate::desired_store::AFTER_RENAME_FAULTS.set(1);
            assert!(kernel.propose(Vec::from(changes), UPDATE_NOW).is_err());
            assert!(kernel.desired_disk_differs());
        }
        let refuses = |args| {
            let error = rig.call("route_add", args, &who).unwrap_err();
            assert!(error.refusal().unwrap().1.contains("unresolved"));
        };
        refuses(add(host, "web"));
        let mut ids = vec![source, dest];
        ids.sort();
        assert_eq!(
            rig.kernel.lock().unwrap().unresolved_routes[&PendingRoute::Host(host.into())].services,
            ids
        );
        refuses(existing.clone());
        rig.kernel.lock().unwrap().restore_desired_disk().unwrap();
        let calls = helper.commands().len();
        crate::desired_store::AFTER_RENAME_FAULTS.set(1);
        rig.result("route_add", existing.clone(), &who);
        assert_eq!(crate::desired_store::AFTER_RENAME_FAULTS.replace(0), 1);
        use arca_mvm_engine::helper::{Command, WorkspaceCommand};
        assert!(helper.commands()[calls..].iter().any(|cmd| matches!(cmd,
            Command::Workspace(WorkspaceCommand::Network(_, net)) if net.routed_tcp_ports == [8080])));
        assert!(rig.kernel.lock().unwrap().unresolved_routes.is_empty());
        let calls = helper.commands().len();
        rig.result("route_add", existing, &who);
        assert_eq!(helper.commands().len(), calls);
        rig.result("instance_stop", power, &tenant);
        crate::workspace::TEST_HELPER.set(None);
    }

    fn running_route_workspace() -> (UpdateRig, Value, Caller) {
        let rig = zero_rig(zero_policy(), true);
        write_workspace_template(&rig);
        crate::workspace::TEST_HELPER.set(Some(rig.helper.clone()));
        rig.create_tenant(TENANT_A).unwrap();
        let tenant = tenant_caller(TENANT_A);
        rig.result("service_create", json!({
            "tenant":TENANT_A,"name":"workspace","template":crate::workspace::TEMPLATE,"start":false
        }), &tenant);
        rig.result(
            "service_secret_set",
            json!({
                "tenant":TENANT_A,"name":"workspace","key":"APP_TOKEN","value":"fixture-value"
            }),
            &tenant,
        );
        let power = json!({"tenant":TENANT_A,"service":"workspace"});
        rig.result("instance_start", power.clone(), &tenant);
        (rig, power, tenant)
    }

    const REFUSED_HOST: &str = "refused.example.com";

    /// Leave the refused add on disk and keep the pre-rename rollback fault armed.
    fn refuse_workspace_route(rig: &UpdateRig) {
        let who = doctor();
        let add = |host, port| json!({"hostname":host,"tenant":TENANT_A,"instance":"workspace","port":port});
        rig.result("route_add", add("prior.example.com", 4000), &who);
        let temp = rig.cfg.state_dir.join("desired.json.tmp");
        rig.helper.refuse_workspace_network(true);
        let (reached, resume) = rig.helper.gate("workspace");
        let error = std::thread::scope(|scope| {
            let temp = &temp;
            scope.spawn(move || {
                // Inspect precedes the firewall grant, after the forward document was saved.
                reached.recv_timeout(Duration::from_secs(3)).unwrap();
                fs::create_dir(temp).unwrap();
                drop(resume);
            });
            rig.call("route_add", add(REFUSED_HOST, 4001), &who)
                .unwrap_err()
        });
        assert!(error.refusal().unwrap().1.contains("unresolved"));
        let id = service::entry_id(Some(TENANT_A), "workspace");
        assert_eq!(rig.record_of(&id).workload_routes[REFUSED_HOST].port, 4001);
        assert!(!rig.kernel.lock().unwrap().desired_disk_differs());
        rig.helper.refuse_workspace_network(false);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn route_recovery_retries_the_refused_adds_inverse_before_evaluating_remove() {
        use arca_mvm_engine::helper::{Command, WorkspaceCommand};
        let (rig, power, tenant) = running_route_workspace();
        refuse_workspace_route(&rig);
        fs::remove_dir(rig.cfg.state_dir.join("desired.json.tmp")).unwrap();
        let who = doctor();
        let refused = REFUSED_HOST;
        let id = service::entry_id(Some(TENANT_A), "workspace");
        let calls = rig.helper.commands().len();
        let removed = rig.result(
            "route_remove",
            json!({"tenant":TENANT_A,"hostname":refused}),
            &who,
        );
        assert_eq!(removed["removed"], false);
        let routes = rig.record_of(&id).workload_routes;
        assert!(!routes.contains_key(refused));
        assert_eq!(routes["prior.example.com"].port, 4000);
        assert!(!rig.kernel.lock().unwrap().desired_disk_differs());
        let ports: Vec<_> = rig
            .helper
            .commands()
            .into_iter()
            .skip(calls)
            .filter_map(|command| match command {
                Command::Workspace(WorkspaceCommand::Network(_, rules)) => {
                    Some(rules.routed_tcp_ports)
                }
                _ => None,
            })
            .collect();
        assert_eq!(ports, [vec![4000]]);
        assert!(rig.kernel.lock().unwrap().unresolved_routes.is_empty());
        rig.result("instance_stop", power, &tenant);
        crate::workspace::TEST_HELPER.set(None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn route_retry_adopts_only_the_renamed_inverse_before_replaying_grants() {
        use crate::desired_store::{AFTER_RENAME_FAULTS, STATE_FILE};
        use arca_mvm_engine::helper::{Command, WorkspaceCommand};

        let (rig, power, tenant) = running_route_workspace();
        refuse_workspace_route(&rig);
        fs::remove_dir(rig.cfg.state_dir.join("desired.json.tmp")).unwrap();
        let path = rig.cfg.state_dir.join(STATE_FILE);
        let intents = rig.cfg.state_dir.join("route-intents.json");
        let pending = fs::read(&intents).unwrap();
        crate::before::reads_route_intents(&pending);
        assert_ne!(pending, b"{}");
        crate::before::reads_desired(&fs::read(&path).unwrap());
        let calls = rig.helper.commands().len();
        let seq = rig.kernel.lock().unwrap().applied_seq().unwrap();
        let id = service::entry_id(Some(TENANT_A), "workspace");
        let retry = || {
            rig.call(
                "route_remove",
                json!({"tenant":TENANT_A,"hostname":REFUSED_HOST}),
                &doctor(),
            )
        };

        AFTER_RENAME_FAULTS.set(1);
        let refusal = retry().unwrap_err();
        assert!(refusal.refusal().unwrap().1.contains("unresolved"));
        assert_eq!(AFTER_RENAME_FAULTS.get(), 0);
        assert!(rig.kernel.lock().unwrap().desired_disk_differs());
        let renamed = fs::read(&path).unwrap();

        // A valid successor at the same sequence with a different prior port must stay untouched.
        let mut other = rig.record_of(&id);
        other.workload_routes.remove(REFUSED_HOST);
        other
            .workload_routes
            .get_mut("prior.example.com")
            .unwrap()
            .port = 4999;
        let mut kernel = rig.kernel.lock().unwrap();
        AFTER_RENAME_FAULTS.set(1);
        assert!(
            kernel
                .propose(vec![service_wiring::change(&other).unwrap()], UPDATE_NOW)
                .is_err()
        );
        drop(kernel);
        let unrelated = fs::read(&path).unwrap();

        let original: Value = serde_json::from_slice(&renamed).unwrap();
        let mut forged = original.clone();
        forged["current"]["signature"] = json!("00".repeat(64));
        for document in [unrelated, serde_json::to_vec(&forged).unwrap()] {
            fs::write(&path, &document).unwrap();
            let file = fs::File::open(&path).unwrap();
            AFTER_RENAME_FAULTS.set(1);
            assert_eq!(retry().unwrap_err().refusal(), refusal.refusal());
            assert_eq!(AFTER_RENAME_FAULTS.replace(0), 1);
            assert_eq!(fs::read(&path).unwrap(), document);
            assert_eq!(
                fs::metadata(&path).unwrap().ino(),
                file.metadata().unwrap().ino()
            );
        }
        fs::write(&path, &renamed).unwrap();
        // An ongoing directory-sync failure keeps the journal pending and withholds the grant.
        AFTER_RENAME_FAULTS.set(1);
        assert_eq!(retry().unwrap_err().refusal(), refusal.refusal());
        assert_eq!(AFTER_RENAME_FAULTS.get(), 0);
        assert_eq!(rig.kernel.lock().unwrap().applied_seq(), Some(seq));
        assert_eq!(fs::read(&intents).unwrap(), pending);
        assert_eq!(rig.helper.commands().len(), calls);

        assert_eq!(retry().unwrap()["removed"], false);
        let settled: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(settled["current"], original["current"]);
        let kernel = rig.kernel.lock().unwrap();
        assert_eq!(kernel.applied_seq(), Some(seq + 1));
        assert!(!kernel.desired_disk_differs());
        assert!(kernel.unresolved_routes.is_empty());
        drop(kernel);
        let routes = rig.record_of(&id).workload_routes;
        assert_eq!(routes.len(), 1);
        assert_eq!(routes["prior.example.com"].port, 4000);
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(intents).unwrap()).unwrap(),
            json!({})
        );
        let grants: Vec<_> = rig.helper.commands()[calls..]
            .iter()
            .filter_map(|cmd| match cmd {
                Command::Workspace(WorkspaceCommand::Network(_, network)) => {
                    Some(network.routed_tcp_ports.clone())
                }
                _ => None,
            })
            .collect();
        assert_eq!(grants, [vec![4000]]);
        rig.result("instance_stop", power, &tenant);
        crate::workspace::TEST_HELPER.set(None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn workspace_restart_recovers_refused_route_before_boot() {
        use arca_mvm_engine::helper::{Command, WorkspaceCommand};
        let (rig, power, tenant) = running_route_workspace();
        refuse_workspace_route(&rig);
        let calls = rig.helper.commands().len();
        let error = rig
            .call("instance_restart", power.clone(), &tenant)
            .unwrap_err();
        assert!(error.refusal().unwrap().1.contains("unresolved"));
        assert!(!rig.helper.commands()[calls..].iter().any(|cmd| matches!(
            cmd,
            Command::Workspace(WorkspaceCommand::Network(_, _) | WorkspaceCommand::Boot { .. })
        )));

        fs::remove_dir(rig.cfg.state_dir.join("desired.json.tmp")).unwrap();
        assert_eq!(
            rig.result("instance_restart", power.clone(), &tenant)["status"],
            "Running"
        );
        let mut booted = false;
        for command in &rig.helper.commands()[calls..] {
            match command {
                Command::Workspace(WorkspaceCommand::Boot { network, .. }) => {
                    assert_eq!(network.routed_tcp_ports, [4000]);
                    booted = true;
                }
                Command::Workspace(WorkspaceCommand::Network(_, network)) => {
                    assert_eq!(network.routed_tcp_ports, [4000]);
                }
                _ => {}
            }
        }
        assert!(booted);
        assert!(rig.kernel.lock().unwrap().unresolved_routes.is_empty());
        rig.result("instance_stop", power, &tenant);
        crate::workspace::TEST_HELPER.set(None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kernel_reopen_recovers_refused_route_before_firewall_replay() {
        use arca_mvm_engine::helper::{Command, WorkspaceCommand};
        let (rig, power, tenant) = running_route_workspace();
        refuse_workspace_route(&rig);
        let temp = rig.cfg.state_dir.join("desired.json.tmp");
        fs::remove_dir(&temp).unwrap();
        let helper = rig.helper.clone();
        let calls = helper.commands().len();
        let rig = rig.reopen_with(zero_config(zero_policy(), true, "apps"));
        let lifecycle = crate::lifecycle::InstanceLifecycle::without_incus(&rig.cfg.state_dir)
            .with_workspace(rig.cfg.clone(), rig.kernel.clone());
        fs::create_dir(&temp).unwrap();
        lifecycle.recover_workspaces();
        assert_eq!(helper.commands().len(), calls);

        fs::remove_dir(temp).unwrap();
        lifecycle.recover_workspaces();
        let id = service::entry_id(Some(TENANT_A), "workspace");
        let routes = rig.record_of(&id).workload_routes;
        assert_eq!(routes.len(), 1);
        assert_eq!(routes["prior.example.com"].port, 4000);
        assert!(!rig.kernel.lock().unwrap().desired_disk_differs());
        assert!(rig.kernel.lock().unwrap().unresolved_routes.is_empty());
        let intents: Value = serde_json::from_slice(
            &fs::read(rig.cfg.state_dir.join("route-intents.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(intents, json!({}));
        let grants = helper.commands()[calls..]
            .iter()
            .filter_map(|cmd| match cmd {
                Command::Workspace(WorkspaceCommand::Network(_, network)) => {
                    Some(network.routed_tcp_ports.clone())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(!grants.is_empty());
        assert!(grants.iter().all(|ports| ports == &[4000]));
        rig.result("instance_stop", power, &tenant);
        crate::workspace::TEST_HELPER.set(None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn standalone_workspace_route_rename_fault_restores_signed_record_and_firewall() {
        use arca_mvm_engine::helper::{Command, WorkspaceCommand};

        let (rig, power, tenant) = running_route_workspace();

        let who = doctor();
        let host = "workspace.example.com";
        let add = json!({"hostname":host,"tenant":TENANT_A,"instance":"workspace","port":4000});
        let route = rig.result("route_add", add.clone(), &who);
        let seq = rig.kernel.lock().unwrap().applied_seq();
        let intents = rig.cfg.state_dir.join("route-intents.json");
        let settled = fs::File::open(&intents).unwrap();
        assert_eq!(settled.metadata().unwrap().mode() & 0o777, 0o600);
        let calls = rig.helper.commands().len();
        assert_eq!(rig.result("route_add", add.clone(), &who), route);
        assert_eq!(rig.kernel.lock().unwrap().applied_seq(), seq);
        assert_eq!(rig.helper.commands().len(), calls);

        assert_eq!(
            fs::metadata(&intents).unwrap().ino(),
            settled.metadata().unwrap().ino()
        );

        crate::desired_store::AFTER_RENAME_FAULTS.set(1);
        let error = rig
            .call(
                "route_remove",
                json!({"hostname":host,"tenant":TENANT_A}),
                &who,
            )
            .unwrap_err();
        assert_eq!(error.refusal().unwrap().0, service_wiring::STATE_NOT_SAVED);
        assert_eq!(rig.kernel.lock().unwrap().applied_seq(), seq);
        assert!(!rig.kernel.lock().unwrap().desired_disk_differs());
        let updates: Vec<_> = rig
            .helper
            .commands()
            .into_iter()
            .skip(calls)
            .filter_map(|cmd| match cmd {
                Command::Workspace(WorkspaceCommand::Network(_, network)) => {
                    Some(network.routed_tcp_ports)
                }
                _ => None,
            })
            .collect();
        assert_eq!(updates, [vec![], vec![4000]]);

        let calls = rig.helper.commands().len();
        crate::desired_store::AFTER_RENAME_FAULTS.set(2);
        let error = rig
            .call(
                "route_remove",
                json!({"hostname":host,"tenant":TENANT_A}),
                &who,
            )
            .unwrap_err();
        assert!(error.refusal().unwrap().1.contains("unresolved"));
        let written = fs::read(&intents).unwrap();
        crate::before::reads_route_intents(&written);
        let written: Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(written[host][0]["route"]["port"], 4000);
        assert_eq!(crate::desired_store::AFTER_RENAME_FAULTS.get(), 0);
        assert!(!rig.kernel.lock().unwrap().desired_disk_differs());
        let last_ports = || {
            rig.helper
                .commands()
                .into_iter()
                .skip(calls)
                .rev()
                .find_map(|cmd| match cmd {
                    Command::Workspace(WorkspaceCommand::Network(_, network)) => {
                        Some(network.routed_tcp_ports)
                    }
                    _ => None,
                })
                .expect("network update")
        };
        assert!(last_ports().is_empty());
        assert_eq!(rig.result("route_add", add.clone(), &who), route);
        assert_eq!(last_ports(), [4000]);
        assert_eq!(rig.kernel.lock().unwrap().applied_seq(), seq);
        let calls = rig.helper.commands().len();
        assert_eq!(rig.result("route_add", add.clone(), &who), route);
        assert_eq!(rig.helper.commands().len(), calls);

        let entry = service::entry_id(Some(TENANT_A), "workspace");
        let mut changed = rig.record_of(&entry);
        changed.workload_routes.clear();
        crate::desired_store::AFTER_RENAME_FAULTS.set(1);
        let mut kernel = rig.kernel.lock().unwrap();
        assert!(put(&mut kernel, &changed, UPDATE_NOW).is_err());
        assert!(kernel.desired_disk_differs());
        drop(kernel);
        for (verb, args) in [
            ("route_remove", json!({"hostname":host,"tenant":TENANT_A})),
            ("route_add", add.clone()),
        ] {
            let error = rig.call(verb, args, &who).unwrap_err();
            assert!(error.refusal().unwrap().1.contains("unresolved"));
        }
        rig.kernel.lock().unwrap().restore_desired_disk().unwrap();
        assert_eq!(rig.result("route_add", add.clone(), &who), route);

        // Keep the running VM and its helper across a kernel reopen.
        crate::workspace::sync_network(&rig.cfg, &changed, None).unwrap();
        assert!(last_ports().is_empty());
        let helper = rig.helper.clone();
        helper.refuse_workspace_network(true);
        let rig = rig.reopen_with(zero_config(zero_policy(), true, "apps"));
        let lifecycle = crate::lifecycle::InstanceLifecycle::without_incus(&rig.cfg.state_dir)
            .with_workspace(rig.cfg.clone(), rig.kernel.clone());
        lifecycle.recover_workspaces();
        assert!(
            rig.call("route_add", add.clone(), &who)
                .unwrap_err()
                .refusal()
                .unwrap()
                .1
                .contains("unresolved")
        );
        helper.refuse_workspace_network(false);
        let calls = helper.commands().len();
        assert_eq!(rig.result("route_add", add.clone(), &who), route);
        assert!(helper.commands()[calls..].iter().any(|cmd| matches!(cmd,
            Command::Workspace(WorkspaceCommand::Network(_, net)) if net.routed_tcp_ports == [4000])));
        let calls = helper.commands().len();
        assert_eq!(rig.result("route_add", add, &who), route);
        assert_eq!(helper.commands().len(), calls);
        assert_eq!(rig.kernel.lock().unwrap().applied_seq(), seq);
        assert!(rig.kernel.lock().unwrap().unresolved_routes.is_empty());
        helper.refuse_workspace_network(true);
        lifecycle.recover_workspaces();
        assert!(!rig.kernel.lock().unwrap().unresolved_routes.is_empty());
        helper.refuse_workspace_network(false);
        lifecycle.recover_workspaces();
        assert!(rig.kernel.lock().unwrap().unresolved_routes.is_empty());
        rig.result("instance_stop", power, &tenant);
        crate::workspace::TEST_HELPER.set(None);
        let routes = rig.kernel.lock().unwrap().http_routes();
        assert_eq!(routes.port_for_test(host), Some(4000));
        assert_eq!(
            rig.result("route_list", json!({"tenant":TENANT_A}), &who)["routes"][0]["port"],
            4000
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn imported_vm_uses_the_requested_resources_and_an_agentless_writable_disk() {
        let rig = zero_rig(zero_policy(), true);
        crate::workspace::TEST_HELPER.set(Some(rig.helper.clone()));
        let dir = rig.cfg.state_dir.join("fc/store/.vm-imports");
        fs::create_dir(&dir).unwrap();
        let mut bytes = vec![0; 4096];
        bytes[1080..1082].copy_from_slice(&[0x53, 0xef]);
        fs::write(dir.join("linux.ext4"), &bytes).unwrap();
        rig.create_tenant(TENANT_A).unwrap();
        let who = tenant_caller(TENANT_A);
        let args = json!({"tenant":TENANT_A,"name":"linux","template":crate::workspace::IMPORTED,"settings":{"diskImage":"linux.ext4","vcpu":3,"memMib":1536},"start":true});
        for (key, value) in [
            ("vcpu", json!(0)),
            ("vcpu", json!(33)),
            ("vcpu", json!(1.5)),
            ("memMib", json!(511)),
            ("diskImage", json!("../linux.ext4")),
            ("diskImage", json!("missing.ext4")),
        ] {
            let mut bad = args.clone();
            bad["settings"][key] = value;
            assert!(rig.call("service_create", bad, &who).is_err());
        }
        let named = json!({"tenant":TENANT_A,"name":"linux"});
        let power = json!({"tenant":TENANT_A,"service":"linux"});
        // An import is made from no template, so it does not matter that Arca chose this node's.
        let templates = rig.cfg.state_dir.join("templates");
        fs::create_dir_all(&templates).unwrap();
        fs::write(templates.join(".offered-by-arca"), "").unwrap();
        let made = rig.result("service_create", args.clone(), &who);
        assert_eq!(made["state"], "running");
        let mut too_large = args.clone();
        too_large["name"] = json!("second");
        too_large["settings"]["vcpu"] = json!(6);
        assert!(
            rig.call("service_create", too_large, &who)
                .unwrap_err()
                .refusal()
                .unwrap()
                .1
                .contains("cap")
        );
        let list = rig.result("service_list", json!({"tenant":TENANT_A}), &who);
        let service = &list["services"][0];
        assert_eq!(service["state"], "running");
        assert_eq!(service["ipv4"], made["ipv4"]);
        assert_eq!(service["template"], crate::workspace::IMPORTED);
        let status = rig.result("service_status", named.clone(), &who);
        assert_eq!(status["settings"], args["settings"]);
        let usage = rig.result("tenant_usage", json!({"id":TENANT_A}), &who);
        assert_eq!(
            usage["instances"][0],
            json!({"name":format!("linux-{TENANT_A}"),"service":service["name"],"kind":"vm","state":"running","limitsCpu":"3","limitsMemory":"1536MiB","rootDiskSize":"0.000003814697265625GiB","provisional":false})
        );
        assert_eq!(
            rig.result("tenant_status", json!({"id":TENANT_A}), &who)["use"]["diskBytes"],
            4096
        );
        let log = rig.result(
            "service_logs",
            json!({"tenant":TENANT_A,"name":"linux","lines":1}),
            &who,
        );
        assert_eq!(log["lines"], json!(["ready"]));
        let calls = rig.helper.api_calls();
        let request = |path: &str| calls.iter().find(|c| c.path == path).unwrap().body.clone();
        assert_eq!(
            request("/machine-config"),
            json!({"vcpu_count":3,"mem_size_mib":1536,"smt":false})
        );
        assert_eq!(request("/drives/rootfs")["is_read_only"], false);
        assert_eq!(request("/drives/rootfs")["cache_type"], "Writeback");
        assert!(!calls.iter().any(|c| c.path == "/drives/data"));
        let address = made["ipv4"].as_str().unwrap();
        assert_eq!(
            request("/boot-source")["boot_args"],
            format!(
                "console=ttyS0 reboot=k panic=1 pci=off nomodule i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda rw bdev_allow_write_mounted=0 ip={address}:::255.255.255.255::eth0:off"
            )
        );
        let entry = service::entry_id(Some(TENANT_A), "linux");
        let id = rig.record_of(&entry).id.unwrap();
        let disk = rig
            .cfg
            .state_dir
            .join("fc/local-workspace-disks")
            .join(format!("ws-{id}"));
        assert_eq!(fs::read(&disk).unwrap(), bytes);
        bytes[3000] = 91;
        fs::write(&disk, &bytes).unwrap();
        assert_eq!(
            rig.result("instance_restart", power.clone(), &who)["status"],
            "Running"
        );
        let stopped = rig.result("instance_stop", power, &who);
        assert_eq!(stopped["status"], "Stopped");
        let how = stopped["message"].as_str().unwrap();
        assert!(how.ends_with(" after a clean shutdown"), "{how}");
        assert_eq!(fs::read(&disk).unwrap(), bytes);
        assert!(rig.helper.workspace_starts().is_empty());
        assert!(rig.helper.identities().is_empty());
        assert_eq!(
            rig.execute("service_remove", named).unwrap()["removed"],
            true
        );
        assert!(!disk.exists());
        assert!(dir.join("linux.ext4").exists());
        crate::workspace::TEST_HELPER.set(None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_incus_workspace_preserves_settings_address_progress_and_usage() {
        let rig = zero_rig(zero_policy(), true);
        write_workspace_template(&rig);
        let template = crate::workspace::TEMPLATE;
        let (kernel, helper) = crate::workspace::runner(&rig.cfg).unwrap();
        assert_eq!(kernel, "vmlinux");
        assert_eq!(helper, ["true"]);
        crate::workspace::TEST_HELPER.set(Some(rig.helper.clone()));
        rig.create_tenant(TENANT_A).unwrap();
        let who = tenant_caller(TENANT_A);
        let public_url = "https://workspace.example.test/launch";
        let made = rig.result(
            "service_create",
            json!({
                "tenant":TENANT_A,"name":"workspace","template":template,
                "start":false,"deploy":"first","settings":{"publicUrl":public_url}
            }),
            &who,
        );
        assert_eq!(made["state"], "stopped");
        assert_eq!(
            rig.result("tenant_status", json!({"id":TENANT_A}), &who)["instances"],
            1
        );
        let named = json!({"tenant":TENANT_A,"name":"workspace"});
        rig.result(
            "service_secret_set",
            json!({
                "tenant":TENANT_A,"name":"workspace","key":"APP_TOKEN","value":"fixture-value"
            }),
            &who,
        );
        let power = json!({"tenant":TENANT_A,"service":"workspace"});
        assert_eq!(
            rig.result("instance_start", power.clone(), &who)["status"],
            "Running"
        );
        let starts = rig.helper.workspace_starts();
        assert_eq!(starts[0].settings["publicUrl"], public_url);
        assert_eq!(starts[0].secrets["APP_TOKEN"], "fixture-value");
        use arca_mvm_engine::helper::{Command, WorkspaceCommand, WorkspaceStorage};
        assert!(rig.helper.commands().iter().any(|command| matches!(
            command,
            Command::Workspace(WorkspaceCommand::Boot { network, .. })
                if network.standalone && network.dns == std::net::Ipv4Addr::new(203, 0, 113, 53)
        )));
        let route = json!({"hostname":"workspace.example.com", "tenant":TENANT_A,
                           "instance":"workspace","port":3082});
        rig.result("route_add", route.clone(), &doctor());
        let mut changed = route;
        changed["port"] = json!(4000);
        rig.result("route_add", changed, &doctor());
        rig.result(
            "route_remove",
            json!({"hostname":"workspace.example.com", "tenant":TENANT_A}),
            &doctor(),
        );
        let port_updates: Vec<_> = rig
            .helper
            .commands()
            .into_iter()
            .filter_map(|cmd| match cmd {
                Command::Workspace(WorkspaceCommand::Network(_, net)) => Some(net.routed_tcp_ports),
                _ => None,
            })
            .collect();
        assert_eq!(port_updates, [vec![3082], vec![], vec![4000], vec![]]);

        let status = rig.result("service_status", named.clone(), &who);
        assert_eq!(status["settings"]["publicUrl"], public_url);
        let update = json!({"tenant":TENANT_A,"name":"workspace","updateNow":true});
        let queued = rig.result("service_update", update.clone(), &who);
        assert_eq!(queued["scheduled"], true);
        assert_eq!(queued["updated"], false);
        let checks = rig.helper.workspace_update_checks();
        let entry = service::entry_id(Some(TENANT_A), "workspace");
        let workspace = rig.record_of(&entry);
        assert!(matches!(
            workspace.backend,
            Some(service::ServiceBackend::Firecracker {
                storage: WorkspaceStorage::Rbd,
                ..
            })
        ));
        assert_eq!(checks, [format!("ws-{}", workspace.id.as_deref().unwrap())]);
        let error = rig
            .call(
                "service_update",
                json!({"tenant":TENANT_A,"name":"workspace","follow":true}),
                &who,
            )
            .unwrap_err();
        assert!(error.refusal().unwrap().1.contains("use updateNow"));
        let mut mixed = update.clone();
        mixed["follow"] = json!(true);
        assert!(matches!(
            rig.call("service_update", mixed, &who),
            Err(CallError::Invalid(_))
        ));
        let mut app_card = update.clone();
        app_card["workload"] = json!({"id":"fixture-app","image":"fixture-image"});
        assert!(
            rig.call("service_update", app_card, &who)
                .unwrap_err()
                .refusal()
                .unwrap()
                .1
                .contains("the card names a Firecracker app")
        );
        assert!(matches!(
            rig.call("service_update", update.clone(), &tenant_caller(TENANT_B)),
            Err(CallError::Forbidden { .. })
        ));
        let list = rig.result("service_list", json!({"tenant":TENANT_A}), &who);
        assert_eq!(list["services"][0]["state"], "running");
        assert!(
            list["services"][0]["ipv4"]
                .as_str()
                .is_some_and(|address| !address.is_empty())
        );
        let logs = rig.result("service_logs", named.clone(), &who);
        for step in ["install", "signature", "answers"] {
            assert!(logs["lines"].as_array().unwrap().contains(&json!(format!(
                "arca-automagik-workspace: progress {step} done"
            ))));
        }
        let usage = rig.result("tenant_usage", json!({"id":TENANT_A}), &who);
        assert_eq!(
            usage["instances"][0],
            json!({
                "name":format!("workspace-{TENANT_A}"),"service":"workspace","kind":"vm","state":"running",
                "limitsCpu":"2","limitsMemory":"4GiB","rootDiskSize":"20GiB",
                "provisional":true,"deploy":"first"
            })
        );
        assert_eq!(
            serde_json::to_value(&workspace.backend).unwrap()["storage"],
            "rbd"
        );
        rig.helper.set_workspace_storage(WorkspaceStorage::Local);
        assert_eq!(
            rig.result("instance_restart", power.clone(), &who)["status"],
            "Running"
        );
        assert_eq!(
            rig.result("instance_stop", power.clone(), &who)["status"],
            "Stopped"
        );
        let directory = rig.cfg.state_dir.join("secrets").join(&entry);
        let disk = rig
            .cfg
            .state_dir
            .join("fc/workspace-disks")
            .join(format!("ws-{}", workspace.id.as_deref().unwrap()));
        let secret = || {
            arca_providers::incus::read_entry_secret(
                &rig.cfg.state_dir.join("secrets"),
                &EntryId(entry.clone()),
                &workspace.secret_refs["APP_TOKEN"],
            )
            .unwrap()
        };
        let saved_disk = disk.with_extension("saved");
        fs::rename(&disk, &saved_disk).unwrap();
        fs::create_dir(&disk).unwrap(); // The fake RBD removal fails while this obstacle is in place.
        let error = rig.execute("service_remove", named.clone()).unwrap_err();
        assert!(
            error.refusal().unwrap().1.contains("Is a directory"),
            "{error:?}"
        );
        assert_eq!(secret(), "fixture-value");
        assert!(saved_disk.is_file());
        let record = rig.record_of(&entry);
        assert!(record.removing);
        assert_eq!(record.id, workspace.id);
        for (verb, args) in [
            ("instance_start", power.clone()),
            ("instance_restart", power),
            ("service_update", update),
            (
                "service_secret_set",
                json!({"tenant":TENANT_A,"name":"workspace","key":"APP_TOKEN","value":"fixture-new"}),
            ),
        ] {
            let error = rig.call(verb, args, &who).unwrap_err();
            assert!(
                error
                    .refusal()
                    .unwrap()
                    .1
                    .contains("service is being removed"),
                "{verb}: {error:?}"
            );
        }
        assert_eq!(rig.helper.workspace_update_checks(), checks);
        assert_eq!(secret(), "fixture-value");
        fs::remove_dir(&disk).unwrap();
        fs::rename(saved_disk, &disk).unwrap();
        assert_eq!(
            rig.execute("service_remove", named).unwrap()["removed"],
            true
        );
        assert!(!disk.exists() && !directory.exists());
        assert!(
            rig.helper
                .commands()
                .iter()
                .filter(|command| matches!(
                    command,
                    Command::Workspace(WorkspaceCommand::Remove(_, WorkspaceStorage::Rbd))
                ))
                .count()
                >= 2
        );
        assert!(
            !rig.kernel
                .lock()
                .unwrap()
                .entries()
                .iter()
                .any(|held| held.id.0 == entry)
        );
        crate::workspace::TEST_HELPER.set(None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_incus_node_metrics_reports_a_real_local_pool() {
        let rig = zero_rig(zero_policy(), false);
        let missing = rig.cfg.state_dir.join("missing-settings.json");
        let (mut sampler, _) = new_sampler_with_helper_store(
            &rig.cfg,
            false,
            Some(missing.clone().into_os_string()),
            |path| {
                assert_eq!(path, Path::new(SETTINGS_PATH));
                fs::read(missing)
            },
            |_| None,
        );
        let row = sampled_node_metrics(&mut sampler, UPDATE_NOW);
        let pool = &row["latest"]["pools"][0];
        let total = pool["totalBytes"].as_u64().unwrap();
        let used = pool["usedBytes"].as_u64().unwrap();
        assert!(total > 0 && used <= total);
        assert_eq!(pool["name"], "local");
    }

    fn sampled_node_metrics(sampler: &mut Sampler<UnixIncus>, at: u64) -> Value {
        let published = Published::default();
        published.publish(vec![sampler.sample(at).clone()]);
        MetricsHandler {
            published,
            node: "node".into(),
        }
        .call(json!({}), &doctor())
        .unwrap()
    }

    fn write_helper_settings(path: &Path, store: &Path) {
        fs::write(
            path,
            json!({
                "store":store,"firecracker":"firecracker","jailer":"jailer","jails":"jails",
                "images":"images","uidBase":200000,"gid":200000
            })
            .to_string(),
        )
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_incus_node_metrics_uses_effective_helper_settings_and_keeps_missing_capacity_unknown()
     {
        let rig = zero_rig(zero_policy(), false);
        let store = rig.cfg.state_dir.join("workload-store");
        fs::create_dir(&store).unwrap();
        let private_file = rig.cfg.state_dir.join("private-settings.json");
        write_helper_settings(&private_file, &store);
        let mut cfg = (*rig.cfg).clone();
        let pools = cfg.workloads.as_mut().unwrap();
        pools.function = pools.app.take();
        let function = pools.function.as_mut().unwrap();
        function.settings.helper = ["/usr/bin/env", "arca-fc-helper"]
            .map(String::from)
            .to_vec();
        cfg.kernel.tenants = None;
        crate::config::check(&cfg).unwrap();

        let private_override = || Some(private_file.clone().into_os_string());
        let engine = Some(("arca-engine", store.clone()));
        let local = Some(("local", cfg.state_dir.clone()));
        let system = Path::new(SETTINGS_PATH);
        for (reply, expected) in [
            (HelperStore::Store(store.clone()), engine.clone()),
            (HelperStore::MissingSystemSettings, local.clone()),
            (HelperStore::Unavailable, None),
        ] {
            assert_eq!(
                local_metrics_pool(
                    &cfg,
                    false,
                    private_override(),
                    |_| panic!("unexpected fallback"),
                    |cmd| {
                        assert_eq!(cmd, ["/usr/bin/env", "arca-fc-helper"]);
                        Some(reply.clone())
                    }
                ),
                expected
            );
        }

        for (contents, expected) in [
            (fs::read(&private_file), engine.clone()),
            (Err(io::ErrorKind::NotFound.into()), local),
            (Err(io::ErrorKind::PermissionDenied.into()), None),
            (Ok(b"{}".to_vec()), None),
        ] {
            assert_eq!(
                local_metrics_pool(
                    &cfg,
                    false,
                    private_override(),
                    |path| {
                        assert_eq!(path, system);
                        contents
                    },
                    |_| None
                ),
                expected
            );
        }

        let mut without_pools = cfg.clone();
        without_pools.workloads = None;
        for (root, expected_path) in [(false, private_file.as_path()), (true, system)] {
            assert_eq!(
                local_metrics_pool(
                    &without_pools,
                    root,
                    private_override(),
                    |path| {
                        assert_eq!(path, expected_path);
                        fs::read(&private_file)
                    },
                    |_| panic!("no configured helper")
                ),
                engine
            );
        }

        fs::remove_dir(&store).unwrap();
        let (mut sampler, _) = new_sampler_with_helper_store(
            &cfg,
            false,
            private_override(),
            |_| panic!("unexpected fallback"),
            |_| Some(HelperStore::Store(store.clone())),
        );
        let row = sampled_node_metrics(&mut sampler, UPDATE_NOW);
        let pool = &row["latest"]["pools"][0];
        assert_eq!(pool["name"], "arca-engine");
        assert!(pool["totalBytes"].is_null() && pool["usedBytes"].is_null());

        let pools = cfg.workloads.as_mut().unwrap();
        pools.app = pools.function.clone();
        let mut calls = 0;
        let one_store = local_metrics_pool(
            &cfg,
            false,
            None,
            |_| panic!("unexpected fallback"),
            |_| {
                calls += 1;
                Some(HelperStore::Store(store.clone()))
            },
        );
        assert_eq!((one_store, calls), (engine, 1));

        cfg.workloads
            .as_mut()
            .unwrap()
            .app
            .as_mut()
            .unwrap()
            .settings
            .helper = vec!["another-helper".into()];
        for other in [
            HelperStore::Store(cfg.state_dir.clone()),
            HelperStore::Unavailable,
        ] {
            let selected = local_metrics_pool(
                &cfg,
                false,
                None,
                |_| panic!("unexpected fallback"),
                |cmd| {
                    Some(if cmd[0] == "another-helper" {
                        other.clone()
                    } else {
                        HelperStore::Store(store.clone())
                    })
                },
            );
            assert_eq!(selected, None);
        }
    }
}
