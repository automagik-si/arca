//! Service wiring uses normal journalled config and ACL effects. Secret values live in immutable private files;
//! desired state and inverses contain references only. Instance start/restart is not a plugin capability.
use super::*;
use crate::{
    service::{self, Published, ServiceConfig, ServiceGrant, ServiceLink},
    service_exec::{ExecError, ExecTarget},
};
use arca_approval::ArcaAction;
use arca_incus::exec::{DashPort, ExecCommand, ServiceFile, TailnetNode};
use arca_kernel::desired::Entry;

pub(super) fn adopted(name: &str) -> CallError {
    CallError::Refused {
        code: "adopted".into(),
        message: format!("service {name} was adopted; this build does not write to it"),
    }
}
fn record(entries: &[Entry], name: &str) -> Result<(Entry, ServiceConfig), CallError> {
    service_entries(entries)
        .into_iter()
        .find(|(_, c)| c.name == name)
        .ok_or_else(|| service_not_found(format!("service {name}: not found")))
}
/// The record of `cfg`'s service as the kernel holds it now, found by its own entry.
fn record_in(entries: &[Entry], cfg: &ServiceConfig) -> Result<(Entry, ServiceConfig), CallError> {
    let id = cfg.entry_id();
    service_entries(entries)
        .into_iter()
        .find(|(entry, _)| entry.id.0 == id)
        .ok_or_else(|| service_not_found(format!("service {}: not found", cfg.name)))
}
fn arg_name(args: &Value, key: &str) -> Result<String, CallError> {
    args[key]
        .as_str()
        .filter(|s| service::service_name_ok(s))
        .map(str::to_owned)
        .ok_or_else(|| CallError::Invalid(format!("{key}: expected a service name")))
}
pub(super) fn change(
    config: &ServiceConfig,
) -> Result<crate::desired_store::EntryChange, CallError> {
    Ok(crate::desired_store::EntryChange::Put(service_entry(
        &config.entry_id(),
        "arca.service",
        serde_json::to_value(config).map_err(|_| internal())?,
    )))
}
/// The code of the refusal for a change the kernel could not save.
pub const STATE_NOT_SAVED: &str = "state_not_saved";

/// The refusal for a change the kernel could not save as the node's next state: in words, never "internal". The
/// caller is told the kind of fault; the kernel's own reason, which may name a file of the node, goes to the node's
/// log on one line. Neither holds an argument of the call.
pub(super) fn state_not_saved(verb: &str, error: &arca_kernel::KernelError) -> CallError {
    use arca_kernel::KernelError;
    eprintln!(
        "arca: {verb} could not save the node's state: {}",
        error.to_string().replace(['\n', '\r'], " ")
    );
    let kind = match error {
        KernelError::Io { .. } => "a file of its state could not be written",
        KernelError::Locked { .. } => "its state is held by another process",
        KernelError::Refused(_) => "its own next state document was refused",
        KernelError::Journal(_) | KernelError::Unresolved { .. } => {
            "its effect journal could not be written or holds an open intent"
        }
        _ => "its kernel could not record the change",
    };
    CallError::Refused {
        code: STATE_NOT_SAVED.into(),
        message: format!(
            "this node could not save the change: {kind}. The service's record is as it was before the call; the node's log has the reason, and the same request may be made again once it is fixed"
        ),
    }
}

pub(super) fn failed_for(outcomes: &[Outcome], entries: &[&str]) -> bool {
    outcomes.iter().any(|outcome| match outcome {
        Outcome::Failed { entry, .. } => entries.iter().any(|id| entry.0 == *id),
        Outcome::Refused(_) | Outcome::Held { .. } => true,
        _ => false,
    })
}

/// Why [`failed_for`] is true, in the words the kernel recorded: the first failed entry's reason, the document's refusal,
/// or that the document was held. A reason names a rule and never a value.
pub(crate) fn failure_reason(outcomes: &[Outcome], entries: &[&str]) -> Option<String> {
    outcomes.iter().find_map(|outcome| match outcome {
        Outcome::Failed { entry, why } if entries.iter().any(|id| entry.0 == *id) => {
            let why = why
                .strip_prefix("refused: ")
                .or_else(|| why.strip_prefix("failed: "))
                .unwrap_or(why);
            Some(why.to_string())
        }
        Outcome::Refused(refusal) => Some(format!("the desired state was refused ({refusal})")),
        Outcome::Held { stale: true } => {
            Some("the desired state changed meanwhile, so nothing was applied".to_string())
        }
        Outcome::Held { stale: false } => {
            Some("the desired state is held, so nothing was applied".to_string())
        }
        _ => None,
    })
}

/// What a failed create left on the node, from the outcomes of the removal that followed it (`None` when the removal itself
/// could not be proposed). "nothing was left behind" is said only when every step of that removal completed and no object
/// waits for an approval. Otherwise the text names what remains: the objects a delete plan holds for the owner's approval,
/// or that the cleanup did not complete and why.
pub(super) fn left_behind(removal: Option<&[Outcome]>, entry: &str) -> String {
    let Some(outcomes) = removal else {
        return "the cleanup could not be started, so objects of this service may remain"
            .to_string();
    };
    if let Some(why) = failure_reason(outcomes, &[entry]) {
        return format!(
            "the cleanup did not complete ({why}), so objects of this service may remain"
        );
    }
    let waiting: Vec<String> = outcomes
        .iter()
        .filter_map(|outcome| match outcome {
            Outcome::AwaitingApproval { plan } if plan.entry.0 == entry => Some(&plan.objects),
            _ => None,
        })
        .flatten()
        .map(|object| {
            let kind = match object.kind {
                arca_kernel::ownership::IncusKind::Volume => "data volume".to_string(),
                kind => format!("{kind:?}").to_lowercase(),
            };
            format!("{kind} {}", object.name)
        })
        .collect();
    if waiting.is_empty() {
        return "nothing was left behind".to_string();
    }
    format!(
        "its {} still {}, waiting for the owner's approval to be deleted (plan_list shows the plan)",
        waiting.join(" and its "),
        if waiting.len() == 1 {
            "exists"
        } else {
            "exist"
        }
    )
}

/// The reference to service `cfg`'s secret `key`: one `service_secret_set` stored, or the file `service_create` made.
pub(super) fn secret_reference_in(
    node: &NodeConfig,
    cfg: &ServiceConfig,
    key: &str,
) -> Option<String> {
    cfg.secret_refs.get(key).cloned().or_else(|| {
        service::secret_file(&node.state_dir.join("secrets"), &cfg.entry_id(), key)
            .filter(|f| f.is_file())
            .map(|_| service::secret_reference(&cfg.entry_id(), key))
    })
}
/// The value a secret reference names: a private regular file under the secrets directory, never a link.
pub(super) fn read_reference_in(node: &NodeConfig, reference: &str) -> Result<String, CallError> {
    let name = reference
        .strip_prefix(arca_providers::incus::SECRET_PREFIX)
        .ok_or_else(internal)?;
    if name.split('/').any(|part| {
        part.is_empty()
            || !part
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    }) {
        return Err(internal());
    }
    let path = node.state_dir.join("secrets").join(name);
    let meta =
        std::fs::symlink_metadata(&path).map_err(|_| service_refused("secret unavailable"))?;
    use std::os::unix::fs::PermissionsExt;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > 65536 {
        return Err(service_refused("secret unavailable"));
    }
    std::fs::read_to_string(path).map_err(|_| service_refused("secret unavailable"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LinkChange {
    Connect,
    Disconnect,
    Ingress(u16),
}

impl ServiceHandler {
    pub(super) fn exec_target(
        &self,
        entry: &Entry,
        cfg: &ServiceConfig,
    ) -> Result<ExecTarget, CallError> {
        let kernel = lock(&self.kernel)?;
        Ok(ExecTarget {
            entry: entry.id.clone(),
            service: cfg.clone(),
            uuid: kernel.service_uuid(&entry.id, &cfg.instance),
            retained: kernel.retained_entries().map_err(|_| internal())?,
        })
    }
    pub(super) fn put(&self, configs: &[ServiceConfig], now: u64) -> Result<(), CallError> {
        let changes = configs.iter().map(change).collect::<Result<Vec<_>, _>>()?;
        if matches!(self.verb, "service_connect" | "service_disconnect") {
            let mut workspaces = configs
                .iter()
                .filter(|config| config.backend.is_some())
                .peekable();
            if workspaces.peek().is_some() {
                let edge = crate::workspace::edge(lock(&self.kernel)?.entries());
                for config in workspaces {
                    crate::workspace::sync_network(&self.cfg, config, edge.as_ref())?;
                }
            }
        }
        let outcomes = lock(&self.kernel)?
            .propose(changes, now)
            .map_err(|error| state_not_saved(self.verb, &error))?;
        let ids = configs
            .iter()
            .map(ServiceConfig::entry_id)
            .collect::<Vec<_>>();
        let ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
        if let Some(why) = failure_reason(&outcomes, &ids) {
            let message = format!("service config or ACL update failed: {why}");
            eprintln!(
                "arca: {}: {}",
                self.verb,
                message.replace(['\n', '\r'], " ")
            );
            return Err(service_refused(message));
        }
        Ok(())
    }
    fn template(&self, cfg: &ServiceConfig) -> Result<service::Template, CallError> {
        // A function's template is its own definition: there is no file to read.
        if let Some(template) = crate::function::template(cfg) {
            return Ok(template);
        }
        service::load_template(&self.cfg.state_dir.join("templates"), &cfg.template)
            .map_err(service_template_error)
    }
    pub(super) fn live_owned(
        &self,
        entry: &Entry,
        cfg: &ServiceConfig,
    ) -> Result<arca_incus::Owned, CallError> {
        let in_place = match &cfg.tenant {
            None => cfg.project == arca_netproject::PROJECT,
            Some(tenant) => {
                arca_kernel::ownership::tenant_of_project(&cfg.project) == Some(tenant.id.as_str())
            }
        };
        if !in_place || cfg.instance != cfg.instance_name() || entry.id.0 != cfg.entry_id() {
            return Err(service_refused("service target mismatch"));
        }
        let target = self.exec_target(entry, cfg)?;
        let uuid = target
            .uuid
            .clone()
            .ok_or_else(|| service_refused("service has no journalled UUID"))?;
        let writer = self
            .exec
            .writer(&target, Duration::from_secs(10))
            .map_err(|e| e.call_error())?;
        let object = ObjectRef {
            kind: arca_kernel::ownership::IncusKind::Instance,
            project: cfg.project.clone(),
            parent: None,
            name: cfg.instance.clone(),
            uuid: Some(uuid),
        };
        let owned = writer
            .read_owned(&object)
            .map_err(|_| service_refused("service ownership or UUID changed"))?;
        if owned.tombstone().is_some() {
            return Err(service_refused("service is retiring"));
        }
        Ok(owned)
    }
    fn secret_reference(&self, cfg: &ServiceConfig, key: &str) -> Option<String> {
        secret_reference_in(&self.cfg, cfg, key)
    }
    fn read_reference(&self, reference: &str) -> Result<String, CallError> {
        read_reference_in(&self.cfg, reference)
    }
    fn values(
        &self,
        cfg: &ServiceConfig,
        t: &service::Template,
    ) -> Result<BTreeMap<String, String>, CallError> {
        let mut values = BTreeMap::new();
        for key in &t.secrets {
            if let Some(reference) = self.secret_reference(cfg, key)
                && let Ok(value) = self.read_reference(&reference)
            {
                values.insert(key.clone(), value);
            }
        }
        Ok(values)
    }
    /// Stores `value` as a file of the service whose entry is `owner`, and answers its reference.
    pub(super) fn store_value(&self, owner: &str, value: &str) -> Result<String, CallError> {
        let file = format!("v-{}", Digest::of(value.as_bytes()).to_hex());
        let path = self.cfg.state_dir.join("secrets").join(owner).join(&file);
        if !path.exists() {
            service::write_secret(&path, value).map_err(service_template_error)?;
        }
        Ok(format!(
            "{}{owner}/{file}",
            arca_providers::incus::SECRET_PREFIX
        ))
    }
    fn provided(
        &self,
        provider: &ServiceConfig,
        t: &service::Template,
        consumer: &str,
        port: u16,
    ) -> Result<BTreeMap<String, String>, CallError> {
        let values = self.values(provider, t)?;
        let mut env = BTreeMap::new();
        for (key, value) in t
            .provides
            .as_ref()
            .and_then(|v| v["env"].as_object())
            .into_iter()
            .flatten()
        {
            let value = value
                .as_str()
                .ok_or_else(|| service_refused("invalid provided variable"))?;
            let rendered = service::render(
                value,
                &provider.name,
                &provider.ipv4,
                &provider.gateway,
                Some(port),
                &values,
            )
            .ok_or_else(|| {
                service_refused("provider needs a secret: set it first with service_secret_set")
            })?;
            env.insert(key.clone(), self.store_value(consumer, &rendered)?);
        }
        Ok(env)
    }
    pub(super) fn call_wiring(
        &self,
        args: &Value,
        caller: &Caller,
        entries: &[Entry],
        now: u64,
        preapproved: bool,
    ) -> Result<Value, CallError> {
        if matches!(self.verb, "service_connect" | "service_disconnect") {
            return self.link(
                args,
                caller,
                entries,
                now,
                if self.verb == "service_disconnect" {
                    LinkChange::Disconnect
                } else {
                    LinkChange::Connect
                },
            );
        }
        let name = service_name(args)?;
        let (entry, mut cfg) = record(entries, &name)?;
        if cfg.adopted {
            if matches!(self.verb, "service_publish" | "service_unpublish") {
                self.exec
                    .audit_refusal(&caller.token_id, self.verb, &entry.id.0, &name)
                    .map_err(|e| e.call_error())?;
            }
            return Err(adopted(&name));
        }
        let sets_secret = matches!(
            self.verb,
            "service_secret_set" | "function_secret_set" | "tailscale_key_mint"
        );
        // A virtual machine takes its template's secrets on either network: they are stored here and written into its
        // guest at its next start (`crate::guest_secrets`). It is never published.
        if cfg.on_host_bridge() && !sets_secret {
            return Err(bridged_refusal(
                &name,
                "it cannot be published from here; reach it on its bridge's own network",
            ));
        }
        if cfg.vm.is_some() && !sets_secret {
            return Err(vm_refusal(
                &name,
                "a dash is published by a tailnet node inside an Arca-built container image, and no virtual-machine image carries one",
            ));
        }
        if sets_secret {
            cfg.ensure_not_removing().map_err(service_refused)?;
            let key = match args.get("key") {
                None if self.verb == "tailscale_key_mint" => crate::tailscale_handlers::DEFAULT_KEY,
                Some(Value::String(key)) => key,
                _ => return Err(CallError::Invalid("key: expected a secret name".into())),
            };
            let t = self.secret_template(&cfg, caller, key)?;
            if self.verb == "tailscale_key_mint" {
                return self.mint_tailscale_key(&entry, cfg, &t, key, now);
            }
            // What the value may hold depends on where it goes: a file in a virtual machine's guest, or an
            // environment value of a container or of a function's run ([`service::secret_value`]).
            let of = if cfg.vm.is_some() {
                service::SecretOf::Machine
            } else if cfg.function.is_some() {
                service::SecretOf::Function
            } else {
                service::SecretOf::Container
            };
            let given = args["value"]
                .as_str()
                .ok_or_else(|| CallError::Invalid("value: expected the secret, as text".into()))?;
            let value = service::secret_value(given, of).map_err(CallError::Invalid)?;
            let value = value.as_str();
            if cfg.backend.is_none() {
                self.live_owned(&entry, &cfg)?;
            }
            let owner = cfg.entry_id();
            let reference = self.store_value(&owner, value)?;
            cfg.secret_refs.insert(key.into(), reference);
            let mut values = BTreeMap::from([(key.to_owned(), value.to_owned())]);
            let affected = t
                .env
                .iter()
                .filter(|(_, pattern)| pattern.contains(&format!("{{{{secret:{key}}}}}")))
                .collect::<Vec<_>>();
            for other in &t.secrets {
                if other != key
                    && affected
                        .iter()
                        .any(|(_, pattern)| pattern.contains(&format!("{{{{secret:{other}}}}}")))
                    && let Some(reference) = self.secret_reference(&cfg, other)
                {
                    values.insert(other.clone(), self.read_reference(&reference)?);
                }
            }
            cfg.environment_patch = Some(affected.iter().map(|(env, _)| (*env).clone()).collect());
            for (env, pattern) in affected {
                if let Some(rendered) = service::render(
                    pattern,
                    &name,
                    &cfg.ipv4,
                    &cfg.gateway,
                    t.ports.first().copied(),
                    &values,
                ) {
                    cfg.environment
                        .insert(env.clone(), self.store_value(&owner, &rendered)?);
                }
            }
            self.put(std::slice::from_ref(&cfg), now)?;
            for (consumer_entry, mut consumer) in service_entries(entries) {
                // A function's link is a way to the service and nothing else: no value of the service's ever enters
                // a function's environment, which holds only what its own definition names and its owner approved.
                if consumer.adopted || consumer.function.is_some() {
                    continue;
                }
                if let Some(link) = consumer.links.iter().find(|l| l.to == name).cloned() {
                    self.live_owned(&consumer_entry, &consumer)?;
                    let env = self.provided(&cfg, &t, &consumer.entry_id(), link.port)?;
                    consumer.environment_patch = Some(env.keys().cloned().collect());
                    consumer.environment.extend(env);
                    self.put(&[consumer], now)?;
                }
            }
            return Ok(json!({"ok":true}));
        }
        self.publication(args, caller, &entry, &mut cfg, now, preapproved)
    }
    fn secret_template(
        &self,
        cfg: &ServiceConfig,
        caller: &Caller,
        key: &str,
    ) -> Result<service::Template, CallError> {
        let name = &cfg.name;
        if cfg.template == "automagik-workspace" && key == "GITHUB_TOKEN" {
            return Err(service_refused(
                "GITHUB_TOKEN is minted by the repository App and cannot be set by hand",
            ));
        }
        if caller.scope == Scope::Doctor
            && [
                "OMNI_API_KEY",
                "telegram_bot_token",
                "whatsapp_phone_number",
            ]
            .contains(&key)
        {
            return Err(service_refused(format!(
                "{key} is the owner's to set: a doctor token cannot set it. The owner sets it themselves, over cli.sock (the runbook's secret command)"
            )));
        }
        let t = self.template(cfg)?;
        if cfg.function.is_some() && !t.secrets.iter().any(|k| k == key) {
            return Err(service_refused(if t.secrets.is_empty() {
                format!("the function {name} names no secret in its definition, so none can be set")
            } else {
                format!(
                    "the function {name} does not name the secret {key} in its definition: it names {}",
                    t.secrets.join(", ")
                )
            }));
        }
        if !t.secrets.iter().any(|k| k == key) {
            return Err(service_refused(
                if cfg.vm.is_some() && t.secrets.is_empty() {
                    "template does not declare that secret: this virtual machine's template declares none"
                } else {
                    "template does not declare that secret"
                },
            ));
        }
        Ok(t)
    }

    fn mint_tailscale_key(
        &self,
        entry: &Entry,
        mut cfg: ServiceConfig,
        template: &service::Template,
        key: &str,
        now: u64,
    ) -> Result<Value, CallError> {
        let pattern = format!("{{{{secret:{key}}}}}");
        // A minted key belongs to this service alone. Its own environment can refer directly to its file.
        let exports = template
            .provides
            .as_ref()
            .and_then(|provides| provides["env"].as_object())
            .is_some_and(|env| {
                env.values()
                    .any(|value| value.as_str().is_some_and(|value| value.contains(&pattern)))
            });
        let mut environment = BTreeSet::new();
        for (name, value) in &template.env {
            if value.contains(&pattern) {
                if value != &pattern {
                    return Err(service_refused(
                        "the template must use the Tailscale key by itself",
                    ));
                }
                environment.insert(name.clone());
            }
        }
        if exports {
            return Err(service_refused(
                "the template must keep the Tailscale key in this service",
            ));
        }
        if cfg.backend.is_none() {
            self.live_owned(entry, &cfg)?;
        }
        let service_id = lock(&self.kernel)?.service_id(&entry.id, &cfg);
        let mint = crate::tailscale_handlers::Mint::request(
            &self.cfg,
            &cfg,
            self.tailscale_api.as_deref(),
        )?;
        let (reference, answer) = mint.store(&self.cfg, &cfg, service_id, key, now)?;
        for name in &environment {
            cfg.environment.insert(name.clone(), reference.clone());
        }
        cfg.environment_patch = Some(environment);
        cfg.secret_refs.insert(key.into(), reference);
        self.put(&[cfg], now)?;
        Ok(answer)
    }

    /// `service_connect` and `service_disconnect`. When the provider is an edge, its Caddyfile is written again after
    /// the link changed, so it allows the PROXY header from the services linked to it ([`crate::route::caddyfile`]).
    pub(super) fn link(
        &self,
        args: &Value,
        caller: &Caller,
        entries: &[Entry],
        now: u64,
        change: LinkChange,
    ) -> Result<Value, CallError> {
        let disconnect = change == LinkChange::Disconnect;
        let from = arg_name(args, "from")?;
        let to = arg_name(args, "to")?;
        if from == to {
            return Err(service_refused("a service cannot link to itself"));
        }
        let (ce, mut consumer) = record(entries, &from)?;
        let (pe, mut provider) = record(entries, &to)?;
        if consumer.adopted {
            return Err(adopted(&from));
        }
        if provider.adopted {
            return Err(adopted(&to));
        }
        for cfg in [&consumer, &provider] {
            if cfg.on_host_bridge() {
                return Err(bridged_refusal(
                    &cfg.name,
                    "links need the service network and its per-service firewall rules, which it does not have",
                ));
            }
        }
        // A virtual machine on the service network may be linked to: the link is a rule in its NIC ACL. It cannot be the
        // consumer, whose side of a link is container environment.
        if consumer.vm.is_some() {
            return Err(vm_refusal(
                &from,
                "a link hands its consumer the connection values as container environment, which a virtual machine's programs never read; link a container to it instead",
            ));
        }
        if !disconnect
            && provider
                .edge
                .as_ref()
                .and_then(|edge| edge.cloudflare.as_ref())
                .is_some_and(|config| config.tunnel_service == from)
            && !cloudflare_connector(&self.cfg, &consumer)
        {
            return Err(service_refused(
                "the configured tunnel service must be a cloudflared connector",
            ));
        }
        let co = self.live_owned(&ce, &consumer)?;
        let provider_uuid = if provider.backend.is_some() {
            provider.id.clone().unwrap_or_default()
        } else {
            self.live_owned(&pe, &provider)?
                .uuid()
                .unwrap_or_default()
                .to_owned()
        };
        let original_consumer = consumer.clone();
        let original_provider = provider.clone();
        let edge_linked = provider.incoming.clone();
        let to_edge = provider.edge.is_some();
        let edge = |mut answer: Value| {
            if to_edge
                && !matches!(change, LinkChange::Ingress(_))
                && let Some(view) = self.edge_relinked(&pe.id, &edge_linked, caller)
            {
                answer["edge"] = view;
            }
            answer
        };
        if disconnect {
            let names = consumer
                .links
                .iter()
                .filter(|l| l.to == to)
                .flat_map(|l| l.env.clone())
                .collect::<Vec<_>>();
            provider.incoming.retain(|g| g.consumer != from);
            provider.environment_patch = Some(BTreeSet::new());
            self.put(std::slice::from_ref(&provider), now)?;
            consumer.links.retain(|l| l.to != to);
            let template = self.template(&consumer)?;
            let values = self.values(&consumer, &template)?;
            let mut remaining = BTreeMap::new();
            // Only a name the link gave is rebuilt, from the consumer's own template where it names it too. A plain value
            // is never stored as one of the consumer's secret files: the provider hides a stored value wherever it reads
            // it back, and a value such as `true` would hide the ACL's own mark, so no later reconcile could apply.
            for (key, pattern) in template.env.iter().filter(|(key, _)| names.contains(key)) {
                if let Some(value) = service::render(
                    pattern,
                    &consumer.name,
                    &consumer.ipv4,
                    &consumer.gateway,
                    template.ports.first().copied(),
                    &values,
                ) {
                    remaining.insert(key.clone(), self.store_value(&consumer.entry_id(), &value)?);
                }
            }
            for link in &consumer.links {
                let (_, other) = record(entries, &link.to)?;
                remaining.extend(self.provided(
                    &other,
                    &self.template(&other)?,
                    &consumer.entry_id(),
                    link.port,
                )?);
            }
            consumer.environment_patch = Some(names.iter().cloned().collect());
            for key in &names {
                consumer.environment.remove(key);
                if let Some(value) = remaining.remove(key) {
                    consumer.environment.insert(key.clone(), value);
                }
            }
            self.put(&[consumer], now)?;
            return Ok(edge(json!({"env":names})));
        }
        let (port, env) = match change {
            // Cloudflare takes its origin from the remotely managed tunnel configuration. The link
            // grants only the internal listener, and provides no template environment to the connector.
            LinkChange::Ingress(port) => (port, BTreeMap::new()),
            _ => {
                let t = self.template(&provider)?;
                let port = t
                    .ports
                    .first()
                    .copied()
                    .ok_or_else(|| service_refused("provider has no port"))?;
                let env = self.provided(&provider, &t, &consumer.entry_id(), port)?;
                (port, env)
            }
        };
        let names = env.keys().cloned().collect::<Vec<_>>();
        let replaced = if matches!(change, LinkChange::Ingress(_)) {
            consumer
                .links
                .iter()
                .filter(|link| link.to == to)
                .flat_map(|link| link.env.iter().cloned())
                .collect::<BTreeSet<_>>()
        } else {
            BTreeSet::new()
        };
        consumer.links.retain(|l| l.to != to);
        consumer.links.push(ServiceLink {
            to: to.clone(),
            port,
            env: names.iter().chain(replaced.iter()).cloned().collect(),
            uuid: provider_uuid.clone(),
        });
        // The live link marker is the restoration guard. Environment is updated only after its ACL succeeds.
        consumer.environment_patch = Some(BTreeSet::new());
        self.put(std::slice::from_ref(&consumer), now)?;
        provider.environment_patch = Some(BTreeSet::new());
        provider.incoming.retain(|g| g.consumer != from);
        provider.incoming.push(ServiceGrant {
            consumer: from.clone(),
            address: consumer.ipv4.clone(),
            port,
            uuid: co.uuid().unwrap_or("").into(),
            provider_uuid,
        });
        if let Err(error) = self.put(&[provider], now) {
            let _ = self.put(&[original_provider, original_consumer], now);
            return Err(error);
        }
        consumer.links.last_mut().expect("the link just added").env = names.clone();
        consumer.environment_patch = Some(replaced.iter().chain(env.keys()).cloned().collect());
        for key in replaced {
            if !env.contains_key(&key) {
                consumer.environment.remove(&key);
            }
        }
        consumer.environment.extend(env);
        self.put(&[consumer], now)?;
        Ok(edge(json!({"env":names})))
    }
}

pub(super) fn cloudflare_connector(node: &NodeConfig, config: &ServiceConfig) -> bool {
    if config.tenant.is_some()
        || config.adopted
        || config.vm.is_some()
        || config.function.is_some()
        || config.on_host_bridge()
    {
        return false;
    }
    let template = config
        .connector
        .is_none()
        .then(|| service::load_template(&node.state_dir.join("templates"), &config.template).ok())
        .flatten();
    service::connector_kind(config, template.as_ref()) == Some("cloudflare")
}

fn json_output(bytes: &[u8]) -> Result<Value, ExecError> {
    if bytes.len() > arca_incus::exec::OUTPUT_CAP {
        return Err(ExecError::Failed("service answer exceeds 64 KiB".into()));
    }
    serde_json::from_slice(bytes)
        .map_err(|_| ExecError::Failed("untrusted service answer is not JSON".into()))
}
fn logged_out(bytes: &[u8]) -> Result<bool, ExecError> {
    let value = json_output(bytes)?;
    match value["BackendState"].as_str() {
        Some("NeedsLogin" | "NoState") => Ok(true),
        Some(state) if state.len() <= 32 => Ok(false),
        _ => Err(ExecError::Failed(
            "untrusted tailnet status has no valid BackendState".into(),
        )),
    }
}
fn serve_has_port(bytes: &[u8]) -> Result<bool, ExecError> {
    let value = json_output(bytes)?;
    match value.get("TCP") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Object(tcp)) => Ok(tcp.contains_key("8443")),
        _ => Err(ExecError::Failed(
            "untrusted serve status has invalid TCP".into(),
        )),
    }
}
fn valid_serving(value: &Value, fqdn: &str, port: u16) -> bool {
    let Some(tcp) = value["TCP"].as_object() else {
        return false;
    };
    let Some(web) = value["Web"].as_object() else {
        return false;
    };
    let address = format!("{fqdn}:8443");
    tcp.len() == 1
        && tcp.get("8443") == Some(&json!({"HTTPS":true}))
        && web.len() == 1
        && web.get(&address)
            == Some(&json!({"Handlers":{"/":{"Proxy":format!("http://127.0.0.1:{port}")}}}))
        && value
            .get("AllowFunnel")
            .is_none_or(|v| v.is_null() || v.as_object().is_some_and(|m| m.is_empty()))
        && value
            .get("Foreground")
            .is_none_or(|v| v.is_null() || v.as_object().is_some_and(|m| m.is_empty()))
}

impl ServiceHandler {
    fn publication(
        &self,
        args: &Value,
        caller: &Caller,
        entry: &Entry,
        cfg: &mut ServiceConfig,
        now: u64,
        preapproved: bool,
    ) -> Result<Value, CallError> {
        let target = self.exec_target(entry, cfg)?;
        let secrets = service_secret_values(&self.cfg.state_dir.join("secrets"));
        let run = |cmd: &ExecCommand| {
            self.exec
                .run(&target, &caller.token_id, self.verb, cmd, &secrets, None)
        };
        if self.verb == "service_unpublish" {
            self.take_off(&target, caller, None)
                .map_err(|e| e.call_error())?;
            let _write = self.writes.lock().map_err(|_| internal())?;
            let (_, mut latest) = record_in(lock(&self.kernel)?.entries(), cfg)?;
            latest.published = None;
            latest.environment_patch = Some(BTreeSet::new());
            self.put(&[latest], now)?;
            return Ok(json!({"unpublished":true}));
        }
        let preflight = (|| {
            if args["reach"] != "tailnet" {
                return Err(service_refused(
                    "reach is \"tailnet\" only: a dash is published on the owner's tailnet and nowhere else (no public, funnel or LAN reach)",
                ));
            }
            let node = TailnetNode::new(&format!("arca-{}", cfg.name))
                .map_err(|_| service_refused("invalid publication node"))?;
            let host = self
                .cfg
                .serve_host
                .as_deref()
                .ok_or_else(|| service_refused("this process's own serve name is not known yet"))?
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let tailnet = self
                .cfg
                .tailnet
                .as_deref()
                .filter(|s| {
                    !s.is_empty() && s.len() <= 190 && s.split('.').all(arca_incus::exec::node_ok)
                })
                .ok_or_else(|| service_refused("the owner's tailnet is not configured"))?;
            let suffix = format!(".{tailnet}.ts.net");
            let own = host
                .strip_suffix(&suffix)
                .filter(|s| arca_incus::exec::node_ok(s))
                .ok_or_else(|| {
                    service_refused(
                        "this process's serve name is not a name in the configured tailnet",
                    )
                })?;
            if own == node.as_str() {
                return Err(service_refused(
                    "the node would have this process's own serve name",
                ));
            }
            let t = self.template(cfg)?;
            if !t.publishable || t.kind != "system" {
                return Err(service_refused("template is not publishable"));
            }
            if cfg.published.is_some() {
                return Err(service_refused("service is already published"));
            }
            let key = self
                .secret_reference(cfg, "tailscale_authkey")
                .ok_or_else(|| service_refused("service needs its tailscale_authkey secret"))?;
            let key = self.read_reference(&key)?;
            let port = t
                .dash_port
                .filter(|p| *p != 0)
                .ok_or_else(|| service_refused("template needs a dash port"))?;
            Ok((node, tailnet.to_owned(), host, key, port))
        })();
        let (node, tailnet, host, key, port) = match preflight {
            Ok(value) => value,
            Err(error) => {
                self.exec
                    .audit_refusal(&caller.token_id, self.verb, &entry.id.0, &cfg.name)
                    .map_err(|e| e.call_error())?;
                return Err(error);
            }
        };
        // Version is a read. A stopped service and a missing timeout/tailscale binary spend no approval.
        run(&ExecCommand::TailscaleVersion).map_err(|e| e.call_error())?;
        let approval = args["approval"]
            .as_str()
            .ok_or_else(|| CallError::Invalid("approval: expected a string".into()))?;
        if !preapproved {
            lock(&self.kernel)?
                .check_approval(
                    ArcaAction::Publish,
                    &cfg.name,
                    &json!({"name":cfg.name,"reach":"tailnet"}),
                    approval,
                    now,
                )
                .map_err(|e| CallError::Refused {
                    code: "owner_approval".into(),
                    message: e.to_string(),
                })?;
        }
        let fqdn = format!("{}.{tailnet}.ts.net", node.as_str());
        let result = (|| {
            run(&ExecCommand::StartDaemon)?;
            run(&ExecCommand::ClearKeyDir)?;
            run(&ExecCommand::MakeKeyDir)?;
            let writer = self.exec.writer(&target, Duration::from_secs(10))?;
            let owned = self.exec.check(&target, &writer)?;
            writer
                .write_service_file(&owned, &ServiceFile::TailnetKey, key.as_bytes())
                .map_err(|_| ExecError::Failed("key file write failed".into()))?;
            let joined = run(&ExecCommand::Join(node.clone()));
            let cleared = run(&ExecCommand::ClearKeyDir); // Always attempted, including when Join marks the instance hung.
            joined?;
            cleared?;
            let status = json_output(&run(&ExecCommand::TailnetStatus)?)?;
            let dns = status["Self"]["DNSName"]
                .as_str()
                .filter(|s| s.len() <= 253)
                .map(|s| s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase());
            if status["BackendState"] != "Running"
                || dns.as_deref() != Some(&fqdn)
                || dns.as_deref() == Some(&host)
                || status["Self"]["Tags"] != json!(["tag:arca-svc"])
            {
                return Err(ExecError::Failed("joined node is not the requested node in the owner's tailnet with exactly tag:arca-svc".into()));
            }
            run(&ExecCommand::ServeOn(
                DashPort::new(port).map_err(|_| ExecError::Refused("port"))?,
            ))?;
            if !valid_serving(&json_output(&run(&ExecCommand::ServeStatus)?)?, &fqdn, port) {
                return Err(ExecError::Failed(
                    "untrusted serve config serves more than the requested HTTPS dash on 8443"
                        .into(),
                ));
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = run(&ExecCommand::ServeOff);
            let logout = run(&ExecCommand::Logout).is_ok();
            let _ = run(&ExecCommand::ClearKeyDir);
            let _ = run(&ExecCommand::StopDaemon);
            let detail = match error {
                ExecError::Failed(text) => text,
                ExecError::Refused(code) => code.into(),
                ExecError::Audit => "audit unavailable".into(),
            };
            return Err(service_refused(format!(
                "{}; the approval is spent; logout completed: {logout}; may still be in the tailnet: service_unpublish takes it off",
                crate::service_exec::failure_text(&detail, &[key])
            )));
        }
        cfg.published = Some(Published {
            node: node.as_str().into(),
            port: 8443,
            reach: "tailnet".into(),
        });
        let _write = self.writes.lock().map_err(|_| internal())?;
        let (_, mut latest) = record_in(lock(&self.kernel)?.entries(), cfg)?;
        latest.published = cfg.published.clone();
        latest.environment_patch = Some(BTreeSet::new());
        let recorded = self.put(&[latest], now);
        drop(_write);
        if recorded.is_err() {
            for cmd in [
                ExecCommand::ServeOff,
                ExecCommand::Logout,
                ExecCommand::ClearKeyDir,
                ExecCommand::StopDaemon,
            ] {
                let _ = run(&cmd);
            }
            return Err(service_refused(
                "publication record failed; the approval is spent; service_unpublish takes it off",
            ));
        }
        Ok(json!({"node":node.as_str(),"url":format!("https://{fqdn}:8443/")}))
    }
    fn take_off(
        &self,
        target: &ExecTarget,
        caller: &Caller,
        until: Option<Instant>,
    ) -> Result<(), ExecError> {
        let secrets = service_secret_values(&self.cfg.state_dir.join("secrets"));
        let run = |cmd: &ExecCommand| {
            self.exec
                .run(target, &caller.token_id, self.verb, cmd, &secrets, until)
        };
        run(&ExecCommand::StartDaemon)?;
        if serve_has_port(&run(&ExecCommand::ServeStatus)?)? {
            run(&ExecCommand::ServeOff)?;
        }
        if !logged_out(&run(&ExecCommand::TailnetStatus)?)? {
            run(&ExecCommand::Logout)
                .map_err(|_| ExecError::Failed("logout failed; node is still published".into()))?;
        }
        if !logged_out(&run(&ExecCommand::TailnetStatus)?)? {
            return Err(ExecError::Failed(
                "node is still published after logout".into(),
            ));
        }
        for cmd in [ExecCommand::ClearKeyDir, ExecCommand::StopDaemon] {
            if run(&cmd).is_err() {
                eprintln!("arca: service logout cleanup failed");
            }
        }
        Ok(())
    }
    pub(super) fn logout_before_remove(&self, entry: &Entry, cfg: &ServiceConfig, caller: &Caller) {
        if cfg.adopted || cfg.source["protocol"] == "oci" {
            return;
        }
        if cfg.published.is_none() && !self.template(cfg).is_ok_and(|t| t.publishable) {
            return;
        }
        let Ok(target) = self.exec_target(entry, cfg) else {
            return;
        };
        let until = Instant::now() + Duration::from_secs(60);
        if self.take_off(&target, caller, Some(until)).is_err() {
            eprintln!("arca: service logout before removal failed; deletion continues");
        }
    }
}
