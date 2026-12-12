//! Routes and the embedded Tailscale listener on the node's edge ([`crate::route`]).
//!
//! A route is kept in the desired-state record of the edge, so an add or a remove is a change of that record like any
//! other: the reconciler writes the edge's NIC rules from it (each route's target opened on its port). Then the kernel
//! renders the whole Caddyfile from the record, writes it into the edge through the Incus files API, and, when the edge
//! runs, reloads Caddy in it. A reload Caddy refuses leaves the old config serving; the route stays recorded and the
//! answer says the reload failed, so the next change, or the same add again, writes it once more.
//!
//! Route writes take a doctor token or run from a proposal the owner approved (`action_propose`).
//! Configuring the tailnet listener takes a doctor token. `route_list` is a read.
use super::*;
use crate::desired_store::EntryChange;
use crate::kernel::{PendingRoute, RouteBeforeChange, RouteRecovery};
use crate::route::{self, CloudflareIngress, EdgeRecord, Reach, Route, TailnetEdge};
use crate::service::{ServiceConfig, ServiceGrant};
use arca_incus::exec::{ExecCommand, ServiceFile};
use arca_kernel::desired::Entry;

/// The fields each route verb takes.
pub(super) fn allowed(verb: &str) -> &'static [&'static str] {
    match verb {
        "route_add" => &[
            "hostname",
            "instance",
            "project",
            "port",
            "reach",
            "adopt_unmanaged_dns",
            "pathPrefix",
        ],
        "route_remove" => &["hostname"],
        "edge_tailnet_configure" => &["nodeName", "clear"],
        "edge_cloudflare_configure" => &[
            "clear",
            "accountId",
            "tunnelId",
            "tunnelService",
            "tunnelPort",
        ],
        _ => &[],
    }
}

impl ServiceHandler {
    /// Standalone routes live on the stable service record. A tenant can move a hostname between
    /// its services in one transaction, and removing a service removes its routes with it.
    pub(super) fn standalone_routes(
        &self,
        args: &Value,
        caller: &Caller,
    ) -> Result<Value, CallError> {
        if caller.limits.tenant.is_some() {
            return Err(CallError::Forbidden {
                verb: self.verb.into(),
            });
        }
        super::workload_handlers::caller_allowed(self.verb, args, caller)?;
        let listing = self.verb == "route_list";
        let _write = if listing {
            None
        } else {
            Some(self.writes.lock().map_err(|_| internal())?)
        };
        let (entries, workloads) = {
            let kernel = lock(&self.kernel)?;
            (kernel.entries().to_vec(), kernel.workloads.clone())
        };
        let tenant = tenants::tenant_arg(&self.cfg, args, &entries)?;
        let mut records = service_entries(&entries);
        if listing {
            let mut routes = Vec::new();
            for (_, config) in &records {
                if let Some(owner) = &config.tenant {
                    if !config.removing && tenant.as_ref().is_none_or(|scope| scope.id == owner.id)
                    {
                        routes.extend(config.workload_routes.iter().map(|(host, route)| {
                            standalone_row(host, config, route.port, workloads.as_deref())
                        }));
                    }
                } else if tenant.is_none() {
                    routes.extend(
                        config
                            .edge
                            .iter()
                            .flat_map(|edge| &edge.routes)
                            .map(Route::view),
                    );
                }
            }
            let mut edge = Value::Null;
            if tenant.is_none()
                && let Some(node) = &workloads
            {
                edge = super::workload_handlers::edge_row(node);
                routes.extend(super::workload_handlers::workload_route_rows(
                    node, &records,
                ));
            }
            routes.sort_by(|a, b| a["hostname"].as_str().cmp(&b["hostname"].as_str()));
            let link_routes = routes
                .iter()
                .filter(|row| row["tenant"].is_string())
                .count();
            return Ok(json!({"edge":edge, "routes":routes, "linkRoutes":link_routes}));
        }

        let tenant = tenant
            .ok_or_else(|| CallError::Invalid("tenant is required for standalone routes".into()))?;
        let host = hostname_arg(args)?;
        let target = |cfg: &ServiceConfig| {
            cfg.tenant
                .as_ref()
                .is_some_and(|owner| owner.id == tenant.id)
                && cfg.project == tenant.project
                && args["instance"]
                    .as_str()
                    .is_some_and(|name| cfg.name == name || cfg.instance == name)
                && crate::http_ingress::eligible(cfg)
        };
        let affected = records
            .iter()
            .filter(|(_, cfg)| cfg.workload_routes.contains_key(&host) || target(cfg))
            .map(|(_, cfg)| cfg.entry_id())
            .collect::<Vec<_>>();
        if recover_standalone_routes(
            &self.cfg,
            &self.kernel,
            Some(&host),
            &affected,
            (self.clock)(),
        )? {
            records = service_entries(lock(&self.kernel)?.entries());
        }
        let collision =
            || service_refused("the hostname is already owned by another tenant or a node route");
        if records.iter().any(|(_, cfg)| {
            cfg.edge
                .as_ref()
                .is_some_and(|edge| edge.find(&host).is_some())
        }) {
            return Err(collision());
        }
        let mut previous = None;
        for (_, cfg) in records
            .iter()
            .filter(|(_, cfg)| cfg.workload_routes.contains_key(&host))
        {
            if cfg.project != tenant.project
                || cfg
                    .tenant
                    .as_ref()
                    .is_none_or(|owner| owner.id != tenant.id)
                || previous.is_some()
            {
                return Err(collision());
            }
            previous = Some(cfg);
        }

        let mut updates = Vec::new();
        let mut reply = if self.verb == "route_remove" {
            if let Some(before) = previous {
                let mut after = before.clone();
                after.workload_routes.remove(&host);
                updates.push((before, after));
            }
            json!({"hostname":host, "url":format!("http://{host}/"), "removed":previous.is_some()})
        } else {
            if args.get("reach").is_some_and(|reach| reach != "private")
                || route::adopt_unmanaged_dns(args).map_err(CallError::Invalid)?
            {
                return Err(service_refused(
                    "standalone routes require private reach without DNS adoption; use the arca/http/1 link",
                ));
            }
            if args.get("project").is_some() || args.get("pathPrefix").is_some() {
                return Err(CallError::Invalid(
                    "standalone routes take tenant and instance, and serve the whole hostname"
                        .into(),
                ));
            }
            let mut matching = records.iter().filter(|(_, cfg)| target(cfg));
            let (_, before) = matching.next().ok_or_else(|| {
                service_not_found("no routable Firecracker instance in this tenant")
            })?;
            if matching.next().is_some() {
                return Err(service_refused(
                    "the service name is ambiguous in this tenant",
                ));
            }
            before.ensure_not_removing().map_err(service_refused)?;
            let port = args["port"]
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0)
                .ok_or_else(|| CallError::Invalid("invalid route port".into()))?;
            if before.backend.is_none() {
                super::workload_handlers::require_app_route_port(before, port)?;
            }
            if let Some(old) = previous.filter(|old| old.entry_id() != before.entry_id()) {
                let mut after = old.clone();
                after.workload_routes.remove(&host);
                updates.push((old, after));
            }
            let route = crate::route::WorkloadRoute {
                port,
                path_prefix: "/".into(),
                reach: Reach::Private,
            };
            if before.workload_routes.get(&host) != Some(&route) {
                let mut after = before.clone();
                after.workload_routes.insert(host.clone(), route);
                updates.push((before, after));
            }
            standalone_row(&host, before, port, workloads.as_deref())
        };
        self.save_standalone_routes(&host, updates)?;
        reply["edge"] = json!({"name":"arca-link", "address":crate::http_ingress::ALPN});
        reply["applied"] = json!(true);
        reply["reloaded"] = json!(true);
        Ok(reply)
    }

    fn save_standalone_routes(
        &self,
        host: &str,
        updates: Vec<(&ServiceConfig, ServiceConfig)>,
    ) -> Result<(), CallError> {
        if updates.is_empty() {
            return Ok(());
        }
        let changes = updates
            .iter()
            .map(|(_, cfg)| service_wiring::change(cfg))
            .collect::<Result<_, _>>()?;
        // Serialize with boot and stop. Before publishing, keep only ports allowed by
        // both versions. Open any new ports after confirming the signed document.
        let workspaces = updates
            .iter()
            .filter(|(_, cfg)| cfg.backend.is_some())
            .collect::<Vec<_>>();
        let _starts = workspaces
            .iter()
            .map(|(cfg, _)| crate::workspace::start_lock(&self.cfg, cfg))
            .collect::<Result<Vec<_>, _>>()?;
        let ids = updates
            .iter()
            .map(|(_, cfg)| cfg.entry_id())
            .collect::<Vec<_>>();
        let record_ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
        let key = PendingRoute::Host(host.into());
        let prior = {
            let mut kernel = lock(&self.kernel)?;
            if kernel.desired_disk_differs() {
                kernel.unresolved_routes.insert(
                    PendingRoute::Host(host.into()),
                    RouteRecovery {
                        services: ids,
                        rollback: None,
                    },
                );
                return Err(standalone_unresolved());
            }
            let prior: Vec<_> = updates
                .iter()
                .map(|(old, _)| {
                    let entry = EntryId(old.entry_id());
                    RouteBeforeChange {
                        service_id: kernel.service_id(&entry, old),
                        entry_id: entry.0,
                        route: old.workload_routes.get(host).cloned(),
                    }
                })
                .collect();
            kernel
                .unresolved_routes
                .insert(key.clone(), RouteRecovery::inverse(prior.clone()));
            kernel
                .persist_route_intents(&[])
                .map_err(|_| standalone_unresolved())?;
            prior
        };
        let ports = |config: &ServiceConfig| {
            config
                .workload_routes
                .values()
                .map(|route| route.port)
                .collect::<std::collections::BTreeSet<_>>()
        };
        let result = (|| {
            for (old, new) in &workspaces {
                let new_ports = ports(new);
                if !ports(old).is_subset(&new_ports) {
                    let mut restricted = (*old).clone();
                    restricted
                        .workload_routes
                        .retain(|_, route| new_ports.contains(&route.port));
                    crate::workspace::sync_network(&self.cfg, &restricted, None)?;
                }
            }
            {
                let mut kernel = lock(&self.kernel)?;
                let outcomes = kernel
                    .propose(changes, (self.clock)())
                    .map_err(|error| service_wiring::state_not_saved(self.verb, &error))?;
                if kernel.desired_disk_differs()
                    || service_wiring::failed_for(&outcomes, &record_ids)
                {
                    return Err(service_refused(
                        "the standalone route record did not reconcile",
                    ));
                }
            }
            for (old, new) in &workspaces {
                if !ports(new).is_subset(&ports(old)) {
                    crate::workspace::sync_network(&self.cfg, new, None)?;
                }
            }
            lock(&self.kernel)?
                .settle_routes(std::slice::from_ref(&key))
                .map_err(|_| standalone_unresolved())
        })();
        if let Err(error) = result {
            let confirmed = restore_route(
                &mut *lock(&self.kernel)?,
                host,
                &prior,
                false,
                (self.clock)(),
            );
            let mut network_restored = true;
            for (old, _) in workspaces {
                let mut restored = (*old).clone();
                if !confirmed {
                    restored.workload_routes.clear();
                }
                network_restored &=
                    crate::workspace::sync_network(&self.cfg, &restored, None).is_ok();
            }
            if confirmed && network_restored {
                lock(&self.kernel)?
                    .settle_routes(&[key])
                    .map_err(|_| standalone_unresolved())?;
                return Err(error);
            }
            return Err(standalone_unresolved());
        }
        Ok(())
    }
}

/// Called under the node write gate, before taking any individual workspace start lock.
pub(crate) fn recover_standalone_routes(
    node: &NodeConfig,
    kernel_mutex: &Mutex<Kernel>,
    host: Option<&str>,
    affected: &[String],
    now: u64,
) -> Result<bool, CallError> {
    let pending = {
        let kernel = lock(kernel_mutex)?;
        let mut services: std::collections::BTreeSet<_> = affected.iter().cloned().collect();
        // Divergent moves can link earlier observations for different hostnames.
        loop {
            let pending = kernel
                .unresolved_routes
                .iter()
                .filter(|(key, recovery)| {
                    matches!(key, PendingRoute::Host(name) if Some(name.as_str()) == host)
                        || recovery.services.iter().any(|id| services.contains(id))
                })
                .map(|(key, recovery)| (key.clone(), recovery.clone()))
                .collect::<Vec<_>>();
            let before = services.len();
            services.extend(
                pending
                    .iter()
                    .flat_map(|(_, recovery)| recovery.services.iter().cloned()),
            );
            if before == services.len() {
                break pending;
            }
        }
    };
    if pending.is_empty()
        || (host.is_none()
            && !pending
                .iter()
                .any(|(_, recovery)| recovery.rollback.is_some()))
    {
        return Ok(false);
    }
    let affected_workspace = |cfg: &ServiceConfig| {
        cfg.backend.is_some()
            && pending
                .iter()
                .any(|(_, recovery)| recovery.services.contains(&cfg.entry_id()))
    };
    let mut records = service_entries(lock(kernel_mutex)?.entries());
    let _starts = records
        .iter()
        .filter(|(_, cfg)| affected_workspace(cfg))
        .map(|(_, cfg)| crate::workspace::start_lock(node, cfg))
        .collect::<Result<Vec<_>, _>>()?;
    {
        let mut kernel = lock(kernel_mutex)?;
        if !recover_route_inverses(&mut kernel, &pending, now) {
            if let Some(host) = host {
                let mut ids = affected.to_vec();
                ids.extend(
                    pending
                        .iter()
                        .flat_map(|(_, recovery)| recovery.services.iter().cloned()),
                );
                ids.sort_unstable();
                ids.dedup();
                kernel
                    .unresolved_routes
                    .entry(PendingRoute::Host(host.into()))
                    .or_default()
                    .services = ids;
            }
            return Err(standalone_unresolved());
        }
        records = service_entries(kernel.entries());
    }
    for (_, cfg) in records.iter().filter(|(_, cfg)| affected_workspace(cfg)) {
        crate::workspace::sync_network(node, cfg, None).map_err(|_| standalone_unresolved())?;
    }
    let mut kernel = lock(kernel_mutex)?;
    let keys = pending.into_iter().map(|(key, _)| key).collect::<Vec<_>>();
    kernel
        .settle_routes(&keys)
        .map_err(|_| standalone_unresolved())?;
    Ok(true)
}

fn recover_route_inverses(
    kernel: &mut Kernel,
    pending: &[(PendingRoute, RouteRecovery)],
    now: u64,
) -> bool {
    let mut inverses = pending.iter().filter_map(|(key, recovery)| match key {
        PendingRoute::Host(host) => Some((host, recovery.rollback.as_deref()?)),
        PendingRoute::Workspace(_) => None,
    });
    let mut adopted = None;
    if kernel.desired_disk_differs() {
        // Until an inverse accounts for the entire signed successor, leave the file intact.
        for (host, prior) in inverses.clone() {
            let Ok(changes) = route_inverse(kernel, host, prior) else {
                return false;
            };
            if changes.is_empty() {
                continue;
            }
            match kernel.adopt_renamed_inverse(changes, now) {
                Ok(None) => continue,
                Ok(Some(outcomes)) if route_restored(kernel, prior, &outcomes) => {
                    adopted = Some(host);
                    break;
                }
                _ => return false,
            }
        }
        if adopted.is_none() {
            return false;
        }
    }
    inverses
        .all(|(host, prior)| Some(host) == adopted || restore_route(kernel, host, prior, true, now))
}

fn restore_route(
    kernel: &mut Kernel,
    host: &str,
    prior: &[RouteBeforeChange],
    confirm_write: bool,
    now: u64,
) -> bool {
    let Ok(changes) = route_inverse(kernel, host, prior) else {
        return false;
    };
    if changes.is_empty() {
        return (!confirm_write && !kernel.desired_disk_differs())
            || kernel.restore_desired_disk().is_ok();
    }
    kernel
        .propose(changes, now)
        .is_ok_and(|outcomes| route_restored(kernel, prior, &outcomes))
}

fn route_restored(kernel: &Kernel, prior: &[RouteBeforeChange], outcomes: &[Outcome]) -> bool {
    let ids = prior
        .iter()
        .map(|old| old.entry_id.as_str())
        .collect::<Vec<_>>();
    !service_wiring::failed_for(outcomes, &ids) && !kernel.desired_disk_differs()
}

fn route_inverse(
    kernel: &Kernel,
    host: &str,
    prior: &[RouteBeforeChange],
) -> Result<Vec<EntryChange>, CallError> {
    let mut changes = Vec::new();
    for (entry, mut cfg) in service_entries(kernel.entries()) {
        let Some(old) = prior.iter().find(|old| {
            old.entry_id == entry.id.0 && old.service_id == kernel.service_id(&entry.id, &cfg)
        }) else {
            continue;
        };
        if cfg.workload_routes.get(host) == old.route.as_ref() {
            continue;
        }
        if let Some(route) = &old.route {
            cfg.workload_routes.insert(host.into(), route.clone());
        } else {
            cfg.workload_routes.remove(host);
        }
        changes.push(service_wiring::change(&cfg)?);
    }
    Ok(changes)
}

fn standalone_unresolved() -> CallError {
    service_refused(
        "the standalone route change is unresolved; inspect the desired state and workspace firewall before retrying",
    )
}

fn standalone_row(
    host: &str,
    config: &ServiceConfig,
    port: u16,
    workloads: Option<&crate::workloads::Workloads>,
) -> Value {
    let address = if config.backend.is_some() {
        config.ipv4.clone()
    } else {
        workloads
            .and_then(|node| node.app_address(&config.entry_id()))
            .map_or_else(String::new, |ip| ip.to_string())
    };
    json!({
        "hostname":host, "url":format!("http://{host}/"), "instance":config.instance,
        "project":config.project, "tenant":config.tenant.as_ref().map(|tenant| &tenant.id),
        "service_id":config.id, "address":address, "port":port, "reach":"private",
        "runtime":"firecracker",
    })
}

fn hostname_arg(args: &Value) -> Result<String, CallError> {
    args["hostname"]
        .as_str()
        .map(str::to_ascii_lowercase)
        .filter(|name| route::hostname_ok(name))
        .ok_or_else(|| {
            CallError::Invalid(
                "hostname: expected a DNS name such as app.example.com (letters, digits and -, at least two labels, no wildcard)"
                    .into(),
            )
        })
}

pub(super) fn edge_of(entries: &[Entry]) -> Option<(Entry, ServiceConfig)> {
    node_edge(&service_entries(entries)).cloned()
}

pub(super) fn tailnet_arg(args: &Value) -> Result<Option<TailnetEdge>, CallError> {
    match (args.get("nodeName"), args.get("clear")) {
        (Some(name), None) => name.as_str().and_then(TailnetEdge::new).map(Some).ok_or_else(|| {
            CallError::Invalid(
                "nodeName must be one lowercase DNS label, 1 to 63 letters, digits or hyphens, with no leading or trailing hyphen"
                    .into(),
            )
        }),
        (None, Some(clear)) if clear == true => Ok(None),
        _ => Err(CallError::Invalid(
            "provide either nodeName or clear: true".into(),
        )),
    }
}

/// Parse the settings shared by both Cloudflare configuration entry points.
pub(super) fn cloudflare_arg(
    args: &Value,
    edge_name: &str,
    node_tag: String,
) -> Result<CloudflareIngress, CallError> {
    let account_id = args["accountId"]
        .as_str()
        .filter(|id| route::cloudflare_id_ok(id))
        .ok_or_else(|| CallError::Invalid("accountId: expected 32 hex digits".into()))?;
    let tunnel_id = args["tunnelId"]
        .as_str()
        .filter(|id| route::tunnel_id_ok(id))
        .ok_or_else(|| CallError::Invalid("tunnelId: expected a hyphenated UUID".into()))?;
    let tunnel_service = args["tunnelService"]
        .as_str()
        .filter(|name| crate::service::service_name_ok(name))
        .filter(|name| *name != edge_name)
        .ok_or_else(|| {
            CallError::Invalid(
                "tunnelService: expected a separate Cloudflare connector service".into(),
            )
        })?;
    let tunnel_port = match args.get("tunnelPort") {
        None => route::DEFAULT_TUNNEL_PORT,
        Some(port) => port.as_u64().and_then(|port| u16::try_from(port).ok())
            .filter(|port| CloudflareIngress::port_ok(*port))
            .ok_or_else(|| CallError::Invalid("tunnelPort: expected a TCP port from 1 to 65535, outside Caddy's HTTP, HTTPS and admin ports".into()))?,
    };
    Ok(CloudflareIngress {
        account_id: account_id.to_ascii_lowercase(),
        tunnel_id: tunnel_id.to_ascii_lowercase(),
        tunnel_service: tunnel_service.into(),
        tunnel_port,
        node_tag,
    })
}

pub(super) fn validate_cloudflare_port(
    edge: &ServiceConfig,
    config: &CloudflareIngress,
) -> Result<(), CallError> {
    if edge.edge.as_ref().is_some_and(|record| {
        record.group_tunnels.iter().any(|tunnel| {
            tunnel.tunnel_port == config.tunnel_port
                || tunnel.tunnel_service == config.tunnel_service
                || tunnel.tunnel_id.eq_ignore_ascii_case(&config.tunnel_id)
        })
    }) {
        return Err(service_refused(
            "the node tunnel conflicts with a group tunnel",
        ));
    }
    validate_tunnel_port(edge, config.tunnel_port, &config.tunnel_service)
}

pub(super) fn validate_tunnel_port(
    edge: &ServiceConfig,
    port: u16,
    connector: &str,
) -> Result<(), CallError> {
    if edge.on_host_bridge()
        || edge.ports.first() == Some(&port)
        || edge.droidd_port == Some(port)
        || edge
            .kernel_access
            .as_ref()
            .is_some_and(|link| link.port == port)
        || edge
            .published
            .as_ref()
            .is_some_and(|host| host.port == port)
        || edge
            .incoming
            .iter()
            .any(|grant| grant.port == port && grant.consumer != connector)
        || edge
            .health
            .as_ref()
            .is_some_and(|health| health.port == port)
        || edge
            .private_port
            .as_ref()
            .is_some_and(|host| host.port == port)
        || edge.lan.as_ref().is_some_and(|host| host.port == port)
    {
        return Err(service_refused(
            "the tunnel needs a separate internal port on the managed service network",
        ));
    }
    Ok(())
}

pub(super) fn clear_dns_removals_on_tunnel_change(before: &EdgeRecord, record: &mut EdgeRecord) {
    let identity =
        |config: &CloudflareIngress| (config.account_id.clone(), config.tunnel_id.clone());
    if before.cloudflare.as_ref().map(identity) != record.cloudflare.as_ref().map(identity) {
        record.cloudflare_removals.clear();
    }
}

/// What a refusal says, in words, for an answer's note.
pub(super) fn words(error: &CallError) -> String {
    match error {
        CallError::Refused { message, .. }
        | CallError::UntrustedRefused { message, .. }
        | CallError::RefusedWith { message, .. } => message.clone(),
        CallError::Invalid(message) => message.clone(),
        _ => "this node could not reach the edge".into(),
    }
}

pub(super) fn no_edge() -> CallError {
    service_refused(
        "this node has no edge yet: create one from the arca-edge template (service_create), set its CLOUDFLARE_API_TOKEN secret and start it, then add the route",
    )
}

/// Where a person reaches the edge: its host port's address, or its own address when it has none.
fn edge_address(cfg: &ServiceConfig) -> String {
    match (&cfg.private_port, &cfg.lan) {
        (Some(private), _) => format!("{}:{}", private.address, private.port),
        (None, Some(lan)) => format!("every address of this node, port {}", lan.port),
        (None, None) => cfg.ipv4.clone(),
    }
}

/// What a route's approval card says of the edge, as the node holds it when the proposal is made.
pub(super) fn edge_fact(entries: &[Entry]) -> String {
    match edge_of(entries) {
        Some((_, edge)) => format!(
            "the service {}, reached at {}",
            edge.name,
            edge_address(&edge)
        ),
        None => {
            "none yet: this node has no edge, so the route cannot be served until one is created"
                .into()
        }
    }
}

/// What writing an edge's config did: Caddy took it (or the edge does not run, so it reads it when it starts), and
/// whether the copy on the edge's data volume ([`ServiceFile::EdgeConfigKept`]) was written too.
pub(super) struct Applied {
    pub(super) reloaded: bool,
    pub(super) kept: bool,
}

#[derive(Default)]
pub(super) struct EdgeApply<'a> {
    pub(super) force: bool,
    pub(super) workload_update: Option<&'a ServiceConfig>,
    pub(super) workspaces: &'a [&'a ServiceConfig],
}

/// Ingress results never relay diagnostics produced in the edge, which may contain a sign-in URL.
pub(super) fn apply_note(applied: &Result<Applied, String>) -> Option<&'static str> {
    match applied {
        Ok(Applied {
            reloaded: true,
            kept: true,
        }) => None,
        Ok(Applied {
            reloaded: true,
            kept: false,
        }) => Some(
            "Caddy reloaded, but its data volume copy could not be saved. Retry with ingress_sync.",
        ),
        Ok(Applied {
            reloaded: false, ..
        }) => Some("The edge reads the new configuration when it starts."),
        Err(_) => Some(
            "The ingress configuration could not be applied. Check the edge and any routed workspaces, then retry with ingress_sync.",
        ),
    }
}

/// Both records are written in the same desired-state transaction.
pub(super) struct WorkloadRouteChange<'a> {
    pub(super) config: &'a ServiceConfig,
    pub(super) upstream: Option<Route>,
}

fn cloudflare_answer(answer: &mut Value, result: Result<(), String>) {
    answer["cloudflareSynced"] = json!(result.is_ok());
    if let Err(note) = result {
        answer["cloudflareNote"] = json!(note);
    }
}

impl ServiceHandler {
    pub(super) fn call_routes(
        &self,
        args: &Value,
        caller: &Caller,
        entries: &[Entry],
        now: u64,
        workload: Option<WorkloadRouteChange<'_>>,
    ) -> Result<Value, CallError> {
        if self.verb == "route_list" {
            let mut answer = self.route_list(entries);
            let node = lock(&self.kernel)?.workloads.clone();
            if let Some(node) = node
                && let Some(routes) = answer["routes"].as_array_mut()
            {
                let workload_routes =
                    super::workload_handlers::workload_route_rows(&node, &service_entries(entries));
                routes.extend(workload_routes);
                routes.sort_by(|a, b| a["hostname"].as_str().cmp(&b["hostname"].as_str()));
            }
            return Ok(answer);
        }
        if workload.is_none() && args.get("pathPrefix").is_some() {
            return Err(CallError::Invalid(
                "pathPrefix requires a Firecracker workload".into(),
            ));
        }
        if self.verb == "edge_cloudflare_configure" {
            return self.configure_cloudflare(args, caller, entries, now);
        }
        let configuring = self.verb == "edge_tailnet_configure";
        let hostname = (!configuring).then(|| hostname_arg(args)).transpose()?;
        let adopt = route::adopt_unmanaged_dns(args).map_err(CallError::Invalid)?;
        if workload.is_none()
            && hostname.as_ref().is_some_and(|hostname| {
                service_entries(entries)
                    .iter()
                    .any(|(_, cfg)| cfg.workload_routes.contains_key(hostname))
            })
        {
            return Err(service_refused(
                "the hostname belongs to a Firecracker route",
            ));
        }
        let (edge_entry, mut edge) = edge_of(entries).ok_or_else(no_edge)?;
        let before = edge.edge.clone().unwrap_or_default();
        if workload.is_none()
            && self.verb == "route_add"
            && hostname
                .as_deref()
                .and_then(|host| before.find(host))
                .is_some_and(|route| route.workload_id.is_some())
        {
            return Err(service_refused(
                "the hostname belongs to a Firecracker route",
            ));
        }
        let mut record = before.clone();
        if adopt && record.cloudflare.is_none() {
            return Err(CallError::Invalid(
                "adopt_unmanaged_dns: requires a configured Cloudflare tunnel".into(),
            ));
        }
        let removing = self.verb == "route_remove"
            || workload
                .as_ref()
                .is_some_and(|change| change.upstream.is_none());
        let mut answer = match hostname.as_deref() {
            None => {
                let tailnet = tailnet_arg(args)?;
                if tailnet.is_none()
                    && record
                        .routes
                        .iter()
                        .any(|route| route.reach == Reach::Tailnet)
                {
                    return Err(service_refused(
                        "remove the tailnet routes with route_remove before clearing the embedded tailnet",
                    ));
                }
                record.tailnet = tailnet;
                json!({ "tailnet": record.tailnet })
            }
            Some(hostname) if removing => match record.remove(hostname) {
                Some(removed) => {
                    let mut view = removed.view();
                    view["removed"] = json!(true);
                    view
                }
                // A remove of a name that has no route still writes the config from the routes the record holds, and
                // reloads: a remove whose write or reload failed is then retried by removing again.
                None => json!({
                    "hostname": hostname,
                    "url": format!("https://{hostname}"),
                    "removed": false,
                }),
            },
            Some(hostname) => {
                let mut route = if let Some(change) = &workload {
                    change.upstream.clone().expect("workload route to add")
                } else {
                    self.route_from(args, hostname, &edge, entries)?
                };
                if workload.is_none()
                    && let Some(prior) = before.find(hostname)
                    && (route.project.as_str(), route.instance.as_str())
                        == (prior.project.as_str(), prior.instance.as_str())
                {
                    route.group.clone_from(&prior.group);
                    route.peer_upstreams.clone_from(&prior.peer_upstreams);
                }
                if workload.is_none() && !record.group_tunnels.is_empty() {
                    self.assign_group_routes(entries, &record, std::slice::from_mut(&mut route))?;
                }
                let view = route.view();
                record.put(route);
                view
            }
        };
        let mut sync = false;
        if let Some(hostname) = hostname.as_ref() {
            let old_public = before
                .find(hostname)
                .filter(|route| route.reach == Reach::Public);
            let new_public = record
                .find(hostname)
                .filter(|route| route.reach == Reach::Public);
            let old_group = old_public.and_then(|route| before.group_tunnel(route));
            let new_group = new_public.and_then(|route| record.group_tunnel(route));
            if let (Some(old), Some(_)) = (old_group, new_public)
                && new_group != Some(old)
            {
                return Err(service_refused(
                    "remove the group route and synchronize its DNS before moving the hostname",
                ));
            }
            let is_public = new_public.is_some();
            let new_group = new_group.map(|tunnel| (tunnel.group.clone(), tunnel.owner));
            if let Some(group) = old_group.filter(|group| group.owner)
                && !is_public
            {
                record
                    .group_cloudflare_removals
                    .entry(group.group.clone())
                    .or_default()
                    .insert(hostname.clone());
                sync = true;
            }
            if let Some((group, owner)) = new_group {
                record.cloudflare_removals.remove(hostname);
                if let std::collections::btree_map::Entry::Occupied(mut entry) =
                    record.group_cloudflare_removals.entry(group)
                {
                    let removals = entry.get_mut();
                    removals.remove(hostname);
                    if removals.is_empty() {
                        entry.remove();
                    }
                }
                sync |= owner;
            } else if record.cloudflare.is_some() {
                if is_public {
                    record.cloudflare_removals.remove(hostname);
                } else if old_public.is_some() && old_group.is_none() {
                    record.cloudflare_removals.insert(hostname.clone());
                }
                sync |= (old_public.is_some() && old_group.is_none())
                    || is_public
                    || !record.cloudflare_removals.is_empty();
            }
            sync |= removing
                && record
                    .group_cloudflare_removals
                    .values()
                    .any(|removals| !removals.is_empty());
        }
        let old_route = hostname.as_deref().and_then(|name| before.find(name));
        let new_route = hostname.as_deref().and_then(|name| record.find(name));
        // Close obsolete grants first so a helper failure leaves the route available to retry.
        if let Some(old) = old_route.filter(|route| route.workspace_id.is_some())
            && let Some(workspace) = crate::workspace::record(entries, &old.project, &old.instance)
                .filter(|workspace| old.targets_workspace(workspace))
            && !before
                .workspace_ports(&workspace)
                .is_subset(&record.workspace_ports(&workspace))
        {
            let mut revoked = edge.clone();
            let mut retained = before.clone();
            retained.remove(&old.hostname);
            revoked.edge = Some(retained);
            crate::workspace::sync_network(&self.cfg, &workspace, Some(&revoked)).map_err(|_| {
                service_refused("The workspace firewall could not revoke the old route. Retry the route change")
            })?;
        }
        let workspace = new_route
            .filter(|route| route.workspace_id.is_some())
            .and_then(|route| {
                crate::workspace::record(entries, &route.project, &route.instance)
                    .filter(|workspace| route.targets_workspace(workspace))
            });
        let applied = self.apply_edge_record(
            &edge_entry,
            &mut edge,
            &record,
            caller,
            now,
            EdgeApply {
                force: sync,
                workload_update: workload.as_ref().map(|change| change.config),
                workspaces: workspace.as_ref().as_slice(),
            },
        )?;
        if sync {
            let adopt = hostname.into_iter().filter(|_| adopt).collect();
            let result =
                self.reconcile_cloudflare(&edge_entry, &edge, &mut record, &applied, now, &adopt);
            cloudflare_answer(&mut answer, result);
        }
        answer["edge"] = json!({
            "name": edge.name,
            "address": edge_address(&edge),
        });
        let gone = answer["removed"] == true;
        let none = answer["removed"] == false;
        let note = match &applied {
            Ok(Applied { reloaded: true, kept: true }) if none => Some(
                "this node had no route of that name; the edge's config was written again from the routes it has, and Caddy took it"
                    .to_string(),
            ),
            Ok(Applied { reloaded: true, kept: true }) => None,
            Ok(Applied { reloaded: true, kept: false }) => Some(
                "Caddy took the new config, but its copy on the edge's data volume could not be written: an update of the edge would serve the routes as they were before this change until the next route change"
                    .to_string(),
            ),
            Ok(Applied { reloaded: false, .. }) => Some(
                "the edge is not running: its new config is written and Caddy reads it when the edge starts".to_string(),
            ),
            Err(why) if gone => Some(format!(
                "the route is no longer recorded, but the edge did not take its new config: {why}. Until it does, the edge may still serve this name. Remove it again once the edge runs, which writes the config again"
            )),
            Err(why) if none => Some(format!(
                "this node had no route of that name, and the edge did not take its config: {why}. Remove it again once the edge runs"
            )),
            Err(why) if configuring => Some(format!(
                "the tailnet configuration is recorded, but the edge did not take it: {why}. Call edge_tailnet_configure again to retry"
            )),
            Err(why) => Some(format!(
                "the route is recorded, but the edge did not take its new config: {why}. Add the route again once the edge runs"
            )),
        };
        answer["applied"] = json!(applied.is_ok());
        answer["reloaded"] = json!(matches!(applied, Ok(Applied { reloaded: true, .. })));
        if let Some(note) = note {
            answer["note"] = json!(note);
        }
        Ok(answer)
    }

    fn configure_cloudflare(
        &self,
        args: &Value,
        caller: &Caller,
        entries: &[Entry],
        now: u64,
    ) -> Result<Value, CallError> {
        let (entry, mut edge) = edge_of(entries).ok_or_else(no_edge)?;
        let before = edge.edge.clone().unwrap_or_default();
        let mut record = before.clone();
        if args.get("clear").is_some() {
            if args["clear"] != true || args.as_object().is_none_or(|args| args.len() != 1) {
                return Err(CallError::Invalid(
                    "clear: use true by itself to clear Cloudflare ingress settings".into(),
                ));
            }
            record.cloudflare = None;
        } else {
            let config = cloudflare_arg(args, &edge.name, lock(&self.kernel)?.node_id().to_hex())?;
            validate_cloudflare_port(&edge, &config)?;
            if let Some((_, connector)) = service_entries(entries)
                .into_iter()
                .find(|(_, cfg)| cfg.tenant.is_none() && cfg.name == config.tunnel_service)
                && !super::service_wiring::cloudflare_connector(&self.cfg, &connector)
            {
                return Err(service_refused(
                    "tunnelService must name a cloudflared service on this node's service network",
                ));
            }
            record.cloudflare = Some(config);
        }
        clear_dns_removals_on_tunnel_change(&before, &mut record);
        let sync = record.cloudflare.is_some()
            && (record
                .routes
                .iter()
                .any(|route| route.reach == Reach::Public)
                || !record.cloudflare_removals.is_empty());
        let applied = self.apply_edge_record(
            &entry,
            &mut edge,
            &record,
            caller,
            now,
            EdgeApply {
                force: sync,
                ..EdgeApply::default()
            },
        )?;
        let mut answer = json!({
            "cloudflare": record.cloudflare,
            "applied": applied.is_ok(),
            "reloaded": matches!(applied, Ok(Applied { reloaded: true, .. })),
        });
        if let Err(why) = &applied {
            answer["note"] = json!(why);
        }
        if sync {
            let result = self.reconcile_cloudflare(
                &entry,
                &edge,
                &mut record,
                &applied,
                now,
                &BTreeSet::new(),
            );
            cloudflare_answer(&mut answer, result);
        }
        Ok(answer)
    }

    pub(super) fn apply_edge_record(
        &self,
        entry: &Entry,
        edge: &mut ServiceConfig,
        record: &EdgeRecord,
        caller: &Caller,
        now: u64,
        apply: EdgeApply<'_>,
    ) -> Result<Result<Applied, String>, CallError> {
        let before = edge.edge.clone().unwrap_or_default();
        if *record != before
            || apply.force
            || apply.workload_update.is_some()
            || self.verb == "edge_cloudflare_configure"
        {
            edge.edge = Some(record.clone());
            edge.environment_patch = Some(BTreeSet::new());
            let configs = if let Some(workload) = apply.workload_update {
                vec![edge.clone(), workload.clone()]
            } else {
                vec![edge.clone()]
            };
            if let Err(error) = self.put(&configs, now) {
                let saved = apply.force
                    && lock(&self.kernel)?.entries().iter().any(|held| {
                        held.id == entry.id
                            && held
                                .config
                                .get("edge")
                                .and_then(|value| {
                                    serde_json::from_value::<EdgeRecord>(value.clone()).ok()
                                })
                                .as_ref()
                                == Some(record)
                    });
                if saved {
                    return Ok(Err(words(&error)));
                }
                return Err(error);
            }
        }
        if apply.workload_update.is_some() {
            let node = lock(&self.kernel)?.workloads.clone();
            if let Some(node) = node {
                node.sync();
            }
        }
        // Caddy and Cloudflare only switch traffic after the workspace firewall is ready.
        let mut workspace_result = Ok(());
        for workspace in apply.workspaces {
            let result = crate::workspace::sync_network(&self.cfg, workspace, Some(edge));
            workspace_result = workspace_result.and(result);
        }
        if workspace_result.is_err() {
            return Ok(Err(
                "The workspace firewall could not be applied. Retry with ingress_sync".into(),
            ));
        }
        Ok(self.write_edge(
            entry,
            edge,
            &route::service_caddyfile(record, &edge.incoming, &edge.ipv4),
            &route::service_caddyfile(&before, &edge.incoming, &edge.ipv4),
            caller,
        ))
    }

    pub(super) fn reconcile_cloudflare(
        &self,
        entry: &Entry,
        edge: &ServiceConfig,
        record: &mut EdgeRecord,
        applied: &Result<Applied, String>,
        now: u64,
        adopt: &BTreeSet<String>,
    ) -> Result<(), String> {
        if applied.is_err() {
            return Err("Cloudflare synchronization is waiting for the edge config and firewall. Retry the same change".into());
        }
        if let Some(config) = &record.cloudflare
            && record
                .routes
                .iter()
                .any(|route| route.reach == Reach::Public && record.group_tunnel(route).is_none())
            && config.connector_address(&edge.incoming).is_none()
        {
            return Err("Link the configured Cloudflare connector to the edge with service_connect, then retry the route change".into());
        }
        if record.valid_group_tunnels().any(|tunnel| {
            tunnel.owner
                && tunnel.connector_address(&edge.incoming).is_none()
                && record.routes.iter().any(|route| {
                    route.reach == Reach::Public && record.group_tunnel(route) == Some(tunnel)
                })
        }) {
            return Err("Link the group Cloudflare connector to its edge listener, then retry with ingress_sync".into());
        }
        if record.cloudflare.is_none() && !record.valid_group_tunnels().any(|tunnel| tunnel.owner) {
            return Ok(());
        }
        let address = edge
            .ipv4
            .parse()
            .map_err(|_| "The edge has no usable service IPv4 address")?;
        let token = crate::cloudflare_api::token(
            &self.cfg.state_dir.join("secrets"),
            &entry.id,
            &edge.secret_refs,
        )
        .map_err(|error| error.to_string())?;
        let node_tag = lock(&self.kernel)
            .map_err(|error| words(&error))?
            .node_id()
            .to_hex();
        let node_tag = record
            .cloudflare
            .as_ref()
            .map_or(node_tag.as_str(), |config| &config.node_tag);
        crate::cloudflare_api::sync(record, address, token, adopt, node_tag)
            .map_err(|error| error.to_string())?;
        if !record.cloudflare_removals.is_empty() || !record.group_cloudflare_removals.is_empty() {
            let owners: BTreeSet<_> = record
                .valid_group_tunnels()
                .filter(|tunnel| tunnel.owner)
                .map(|tunnel| tunnel.group.clone())
                .collect();
            let mut cleared = record.clone();
            cleared.cloudflare_removals.clear();
            cleared
                .group_cloudflare_removals
                .retain(|group, _| !owners.contains(group));
            let mut edge = edge.clone();
            edge.edge = Some(cleared.clone());
            self.put(&[edge], now).map_err(|_| {
                    "Cloudflare took the change, but the node could not confirm the DNS cleanup in desired state. Retry the route change"
                })?;
            *record = cleared;
        }
        Ok(())
    }

    /// Resolve the target in desired state for a workspace, or through Incus for other backends.
    fn route_from(
        &self,
        args: &Value,
        hostname: &str,
        edge: &ServiceConfig,
        entries: &[Entry],
    ) -> Result<Route, CallError> {
        let instance = args["instance"]
            .as_str()
            .filter(|name| arca_incus::exec::node_ok(name))
            .ok_or_else(|| CallError::Invalid("instance: expected an instance name".into()))?
            .to_string();
        let project = match args.get("project") {
            None => arca_netproject::PROJECT.to_string(),
            Some(value) => value
                .as_str()
                .filter(|name| route::project_ok(name))
                .ok_or_else(|| {
                    CallError::Invalid("project: expected an Incus project name".into())
                })?
                .to_string(),
        };
        let port = args["port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
            .ok_or_else(|| {
                CallError::Invalid("port: expected a tcp port from 1 to 65535".into())
            })?;
        let reach = match args.get("reach") {
            None => Reach::Private,
            Some(value) => value.as_str().and_then(Reach::parse).ok_or_else(|| {
                CallError::Invalid("reach: expected public, tailnet, lan or private".into())
            })?,
        };
        if reach == Reach::Tailnet
            && edge
                .edge
                .as_ref()
                .and_then(route::EdgeRecord::tailnet)
                .is_none()
        {
            return Err(service_refused(
                "configure the edge's embedded tailnet with edge_tailnet_configure before adding a tailnet route",
            ));
        }
        if instance == edge.instance && project == edge.project {
            return Err(service_refused("a route cannot point at the edge itself"));
        }
        if let Some(workspace) = crate::workspace::record(entries, &project, &instance) {
            let workspace_id = workspace
                .id
                .ok_or_else(|| service_refused("the Firecracker workspace has no service ID"))?;
            let address = workspace.ipv4.parse().map_err(|_| {
                service_refused("the Firecracker workspace has no usable IPv4 address")
            })?;
            if Some(port) == workspace.droidd_port {
                return Err(service_refused(
                    "a route cannot expose the workspace's management port",
                ));
            }
            return Ok(Route {
                hostname: hostname.into(),
                instance,
                project,
                workspace_id: Some(workspace_id),
                workload_id: None,
                group: None,
                peer_upstreams: Vec::new(),
                address,
                port,
                reach,
            });
        }
        let read = UnixIncus::new(crate::handlers::incus_socket(&self.cfg, "route_add")?);
        let full = read
            .get(&format!(
                "/1.0/instances/{instance}?project={project}&recursion=1"
            ))
            .map_err(|_| {
                service_not_found(format!(
                    "instance {instance} in project {project}: this node's Incus has no such instance, or did not answer. Nothing was changed"
                ))
            })?;
        let address = route::instance_address(&full).ok_or_else(|| {
            service_refused(format!(
                "instance {instance} has no IPv4 address this node can read: give its NIC a fixed ipv4.address, or start it, then add the route again. Nothing was changed"
            ))
        })?;
        // An Arca service of this node is reached through a link from the edge, which opens its first port.
        if project == arca_netproject::PROJECT
            && let Some((_, target)) = service_entries(entries)
                .into_iter()
                .find(|(_, cfg)| cfg.tenant.is_none() && cfg.instance == instance)
        {
            let linked = edge.links.iter().find(|link| link.to == target.name);
            match linked {
                Some(link) if link.port == port => {}
                Some(link) => {
                    return Err(service_refused(format!(
                        "the edge is linked to the service {} on port {}, not {port}: a route to an Arca service uses the port its link opens",
                        target.name, link.port
                    )));
                }
                None => {
                    return Err(service_refused(format!(
                        "the edge is not linked to the service {}: connect them first (service_connect from {} to {}), then add the route",
                        target.name, edge.name, target.name
                    )));
                }
            }
        }
        Ok(Route {
            hostname: hostname.to_string(),
            instance,
            project,
            workspace_id: None,
            workload_id: None,
            group: None,
            peer_upstreams: Vec::new(),
            address,
            port,
            reach,
        })
    }

    /// Writes the Caddyfile of the edge's own record onto its root, nothing else: what a rebuilt root gets before the
    /// edge starts, so a route change made while the edge was stopped is what it serves after an update too (the copy on
    /// the data volume may be older, and the entrypoint puts it back only over a root file that is not Arca's).
    pub(super) fn write_edge_root(
        &self,
        entry: &Entry,
        edge: &ServiceConfig,
    ) -> Result<(), String> {
        let record = edge.edge.as_ref().ok_or("the service is not an edge")?;
        let owned = self
            .live_owned(entry, edge)
            .map_err(|error| words(&error))?;
        let target = self
            .exec_target(entry, edge)
            .map_err(|error| words(&error))?;
        self.exec
            .writer(&target, Duration::from_secs(10))
            .map_err(|_| "this node could not reach Incus".to_string())?
            .write_service_file(
                &owned,
                &ServiceFile::EdgeConfig,
                route::service_caddyfile(record, &edge.incoming, &edge.ipv4).as_bytes(),
            )
            .map_err(|_| "Incus did not take the edge's config file".to_string())
    }

    /// After the services linked to the edge of the entry `id` changed (a connect to it, a disconnect from it, or the removal of a
    /// service linked to it): writes its Caddyfile again from its record as the kernel holds it now, and reloads Caddy
    /// when it runs, as a route change does. `before` is the linked addresses the edge had, whose render goes back on a
    /// reload Caddy refuses. What it did, for the answer: `None` when the entry is not an edge. The link itself is made or
    /// gone either way; a write the edge did not take is said, and the next change on the edge writes the file again.
    pub(super) fn edge_relinked(
        &self,
        id: &arca_kernel::desired::EntryId,
        before: &[ServiceGrant],
        caller: &Caller,
    ) -> Option<Value> {
        let held = lock(&self.kernel).ok().and_then(|kernel| {
            service_entries(kernel.entries())
                .into_iter()
                .find(|(entry, cfg)| entry.id == *id && cfg.edge.is_some())
        })?;
        let (entry, edge) = held;
        let record = edge.edge.clone().unwrap_or_default();
        let applied = self.write_edge(
            &entry,
            &edge,
            &route::service_caddyfile(&record, &edge.incoming, &edge.ipv4),
            &route::service_caddyfile(&record, before, &edge.ipv4),
            caller,
        );
        let mut view = json!({
            "name": edge.name,
            "applied": applied.is_ok(),
            "reloaded": matches!(applied, Ok(Applied { reloaded: true, .. })),
        });
        let note = match applied {
            Ok(Applied { reloaded: true, kept: true }) => None,
            Ok(Applied { reloaded: true, kept: false }) => Some(
                "Caddy took the edge's new config, but its copy on the edge's data volume could not be written: an update of the edge would allow the PROXY header from the linked services as before this change until the next change on the edge"
                    .to_string(),
            ),
            Ok(Applied { reloaded: false, .. }) => Some(
                "the edge is not running: its new config is written and Caddy reads it when the edge starts".to_string(),
            ),
            Err(why) => Some(format!(
                "the edge did not take its new config: {why}. The next route_add, route_remove, service_connect or service_disconnect on the edge writes it again"
            )),
        };
        if let Some(note) = note {
            view["note"] = json!(note);
        }
        Some(view)
    }

    /// Writes the Caddyfile `rendered` into the edge, and reloads Caddy when the edge runs. Once Caddy took it, the copy
    /// on the data volume is written too, so the volume only ever keeps a config Caddy accepted. A reload Caddy refuses
    /// puts `before` back on the root, so the edge still starts on the config it serves. `reloaded` is false
    /// when the edge does not run: the file is there for its next start.
    fn write_edge(
        &self,
        entry: &Entry,
        edge: &ServiceConfig,
        rendered: &str,
        before: &str,
        caller: &Caller,
    ) -> Result<Applied, String> {
        let owned = self
            .live_owned(entry, edge)
            .map_err(|error| words(&error))?;
        let target = self
            .exec_target(entry, edge)
            .map_err(|error| words(&error))?;
        let writer = self
            .exec
            .writer(&target, Duration::from_secs(10))
            .map_err(|_| "this node could not reach Incus".to_string())?;
        writer
            .write_service_file(&owned, &ServiceFile::EdgeConfig, rendered.as_bytes())
            .map_err(|_| "Incus did not take the edge's config file".to_string())?;
        let (state, _) = writer
            .get_etag(owned.target())
            .map_err(|_| "this node could not read the edge's state".to_string())?;
        if state["status"] != "Running" {
            return Ok(Applied {
                reloaded: false,
                kept: false,
            });
        }
        let secrets = service_secret_values(&self.cfg.state_dir.join("secrets"));
        let reload = self.exec.run(
            &target,
            &caller.token_id,
            self.verb,
            &ExecCommand::EdgeReload,
            &secrets,
            None,
        );
        if let Err(error) = reload {
            let restored = writer
                .write_service_file(&owned, &ServiceFile::EdgeConfig, before.as_bytes())
                .is_ok();
            return Err(match error {
                crate::service_exec::ExecError::Failed(why) if restored => {
                    format!(
                        "Caddy refused the reload ({why}); the old config still serves, and is back in its file"
                    )
                }
                crate::service_exec::ExecError::Failed(why) => format!(
                    "Caddy refused the reload ({why}); the old config still serves, but the refused one stays in its file until the next change"
                ),
                other => words(&other.call_error()),
            });
        }
        let kept = writer
            .write_service_file(&owned, &ServiceFile::EdgeConfigKept, rendered.as_bytes())
            .is_ok();
        Ok(Applied {
            reloaded: true,
            kept,
        })
    }

    fn route_list(&self, entries: &[Entry]) -> Value {
        let Some((_, edge)) = edge_of(entries) else {
            return json!({ "edge": null, "routes": [] });
        };
        let routes = edge
            .edge
            .as_ref()
            .map(|record| {
                record
                    .routes
                    .iter()
                    .filter(|route| route.workload_id.is_none())
                    .map(Route::view)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut answer = json!({
            "edge": {
                "name": edge.name,
                "address": edge_address(&edge),
                "ipv4": edge.ipv4,
            },
            "routes": routes,
        });
        if let Some(config) = edge
            .edge
            .as_ref()
            .and_then(|record| record.cloudflare.as_ref())
        {
            answer["edge"]["cloudflare"] = json!(config);
        }
        answer
    }
}
