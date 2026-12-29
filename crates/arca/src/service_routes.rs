//! Routes and the embedded Tailscale listener on the node's edge ([`crate::route`]).
//!
//! A route is kept in the desired-state record of the edge, so an add or a remove is a change of that record like any
//! other: the reconciler writes the edge's NIC rules from it (each route's target opened on its port). Then the kernel
//! renders the whole Caddyfile from the record, writes it into the edge through the Incus files API, and, when the edge
//! runs, has Caddy load it from beside the file the edge starts from. Only a config Caddy took becomes that file. One it
//! refuses leaves the old config serving and saved; the route stays recorded and the answer says the reload failed, so
//! the next change, or the same add again, writes it once more.
//!
//! Route writes take a doctor token or run from a proposal the owner approved (`action_propose`).
//! Configuring the tailnet listener takes a doctor token. `route_list` is a read.
use super::*;
use crate::desired_store::EntryChange;
use crate::edge_config::{EdgeConfig, Start};
use crate::kernel::{PendingRoute, RouteBeforeChange, RouteRecovery};
use crate::own_domain::{self, Asked};
use crate::route::{
    self, CloudflareIngress, EdgeRecord, PortCertificate, Reach, Route, TailnetEdge,
};
use crate::service::{ServiceConfig, ServiceGrant};
use arca_incus::exec::{ExecCommand, ServiceFile};
use arca_kernel::desired::Entry;
use arca_kernel::ownership::tenant_of_project;
use service_wiring::secret_reference_in;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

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
            "certificate",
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
        let host = hostname_arg(self.verb, args)?;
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
            if args.get("project").is_some()
                || args.get("pathPrefix").is_some()
                || args.get("certificate").is_some()
            {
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

fn hostname_arg(verb: &str, args: &Value) -> Result<String, CallError> {
    let name = args["hostname"]
        .as_str()
        .map(str::to_ascii_lowercase)
        .filter(|name| route::hostname_ok(name))
        .ok_or_else(|| {
            CallError::Invalid(
                "hostname: expected a DNS name such as app.example.com (letters, digits and -, at least two labels, no wildcard)"
                    .into(),
            )
        })?;
    readable_punycode(verb, &name)?;
    Ok(name)
}

/// A route recorded before this check can still be removed.
pub(super) fn readable_punycode(verb: &str, name: &str) -> Result<(), CallError> {
    if verb == "route_remove" || route::punycode_ok(name) {
        return Ok(());
    }
    Err(CallError::Invalid(format!(
        "hostname: {name} has a label that begins with xn-- and is no punycode, which the edge cannot read"
    )))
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

/// Where this node itself reaches the edge's HTTPS port, as [`edge_address`] says it to a person.
pub(super) fn edge_socket(cfg: &ServiceConfig) -> Option<SocketAddr> {
    let (address, port): (IpAddr, u16) = match (&cfg.private_port, &cfg.lan) {
        (Some(private), _) => (private.address.parse().ok()?, private.port),
        (None, Some(lan)) => (Ipv4Addr::LOCALHOST.into(), lan.port),
        (None, None) => (cfg.ipv4.parse().ok()?, 443),
    };
    Some(SocketAddr::new(address, port))
}

/// Before each write of the edge's config, which always loads it ([`ExecCommand::EdgeReload`]).
/// All requested names share one time limit so a silent edge cannot multiply the wait under the write gate.
fn count_load(edge: &ServiceConfig, record: &mut EdgeRecord) {
    let address = edge_socket(edge);
    let end = Instant::now() + own_domain::LOAD_CHECK;
    record.count_load(|host| {
        own_domain::issued_within(
            host,
            address?,
            end.saturating_duration_since(Instant::now()),
        )
    });
}

const NOT_SAVED: &str = "Caddy runs the edge's config, but it could not be saved in the edge, which would start from an older one. The node tries again in a minute";

/// Saves a config that Caddy took: first where the edge starts from, then the copy on its data volume. A stop between
/// the two leaves the right one to start from, and the start copies it over the other.
fn save_config(
    writer: &arca_incus::UnixIncusWriter,
    owned: &arca_incus::Owned,
    rendered: &str,
) -> bool {
    [ServiceFile::EdgeConfig, ServiceFile::EdgeConfigKept]
        .iter()
        .all(|file| {
            writer
                .write_service_file(owned, file, rendered.as_bytes())
                .is_ok()
        })
}

/// Why the edge did not take a config, and whether its Caddy may have loaded it all the same.
struct NotApplied {
    why: String,
    maybe_loaded: bool,
}

impl From<String> for NotApplied {
    fn from(why: String) -> Self {
        Self {
            why,
            maybe_loaded: false,
        }
    }
}

/// A node without Incus has no edge, so nothing there can get or serve a route's own certificate.
pub(super) fn no_edge_without_incus() -> CallError {
    CallError::Refused {
        code: SUBSTRATE_ABSENT.into(),
        message: format!(
            "certificate {}: this node has no Incus, so it has no edge. The edge (Caddy) gets and serves a route's certificate on port 443, and Arca runs it in an Incus container only. Serve this name from a node that has an edge. Nothing was changed",
            route::TLS_ALPN
        ),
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

/// What a `route_add` approval card says of the edge and, when switching an existing route to `tls-alpn`, of what
/// happens to the live site during the switch.
pub(super) fn route_add_fact(entries: &[Entry], args: &Value) -> String {
    let edge = edge_fact(entries);
    if args["certificate"].as_str() != Some(route::TLS_ALPN) {
        return edge;
    }
    let Some(host) = args["hostname"].as_str().map(str::to_ascii_lowercase) else {
        return edge;
    };
    let Some((_, cfg)) = edge_of(entries) else {
        return edge;
    };
    let Some(record) = cfg.edge.as_ref() else {
        return edge;
    };
    let Some(existing) = record
        .find(&host)
        .filter(|route| route.certificate.is_none() && route.workload_id.is_none())
    else {
        return edge;
    };
    let group_tunnel = existing
        .cloudflare_public()
        .then(|| record.group_tunnel(existing))
        .flatten();
    let tunneled =
        existing.cloudflare_public() && (group_tunnel.is_some() || record.cloudflare.is_some());
    let note = if tunneled {
        if group_tunnel.is_some_and(|tunnel| !tunnel.owner) {
            "This name is served through a group Cloudflare tunnel now. Switching to tls-alpn takes it off this node's tunnel and serves an untrusted certificate on port 443 until its DNS points at this node and the new certificate arrives."
        } else {
            "This name is served through the Cloudflare tunnel now. Switching to tls-alpn takes it off the tunnel and deletes Arca's CNAME in Cloudflare DNS, so the site is unreachable until its owner sets the new DNS record pointing at this node and the new certificate arrives."
        }
    } else {
        "This name is served directly by this edge now. Switching to tls-alpn makes the edge serve an untrusted certificate of its own until the name reaches port 443 here and the new certificate arrives."
    };
    format!("{edge}\n{note}")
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
        let hostname = (!configuring)
            .then(|| hostname_arg(self.verb, args))
            .transpose()?;
        let adopt = route::adopt_unmanaged_dns(args).map_err(CallError::Invalid)?;
        let own_certificate = route::certificate_arg(args).map_err(CallError::Invalid)?;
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
                let prior = before.find(hostname);
                // The certificate is the name's, not the instance's: a route that moves keeps it, and one that is added
                // again without the argument stays what it is.
                let held = prior.and_then(Route::port_certificate);
                route.certificate = match (own_certificate, held) {
                    (Some(false), _) | (None, None) => None,
                    (_, Some(held)) => Some(own_domain::again(held, now)),
                    // The authority still counts what an earlier route of the name asked for.
                    (Some(true), None) => Some(
                        Asked::read(&self.cfg.state_dir, now)
                            .map_err(service_refused)?
                            .resume(hostname, now),
                    ),
                };
                if route.certificate.is_some() {
                    if route.reach != Reach::Public {
                        return Err(service_refused(format!(
                            "{hostname} has a {} certificate, which goes with public reach only: say reach public, or certificate {}",
                            route::TLS_ALPN,
                            route::CLOUDFLARE
                        )));
                    }
                    // A group shares a Cloudflare tunnel, which this route does not use.
                    route.group = None;
                    route.peer_upstreams.clear();
                }
                // Whoever holds the name holds its certificate, so it never passes from one tenant to another in one call.
                if let Some(prior) = prior
                    && (prior.certificate.is_some() || route.certificate.is_some())
                    && tenant_of_project(&prior.project) != tenant_of_project(&route.project)
                {
                    return Err(service_refused(format!(
                        "{hostname} is held by a route of another tenant or of the node itself, so its certificate is not asked for or handed over here. Remove that route first with route_remove. Nothing was changed"
                    )));
                }
                if workload.is_none() && !record.group_tunnels.is_empty() {
                    self.assign_group_routes(entries, &record, std::slice::from_mut(&mut route))?;
                }
                if record.by_dns(&route) && !self.dns_token(&edge) {
                    return Err(service_refused(format!(
                        "{hostname} would get its certificate by the Cloudflare DNS challenge, and the edge has no {}: set it with service_secret_set, or give a public route certificate {}. Nothing was changed",
                        route::ACME_TOKEN,
                        route::TLS_ALPN
                    )));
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
                .filter(|route| route.cloudflare_public());
            let new_public = record
                .find(hostname)
                .filter(|route| route.cloudflare_public());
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
            &mut record,
            caller,
            now,
            EdgeApply {
                force: sync,
                workload_update: workload.as_ref().map(|change| change.config),
                workspaces: workspace.as_ref().as_slice(),
            },
        )?;
        if let Some(route) = hostname
            .as_deref()
            .and_then(|host| record.find(host))
            .filter(|route| route.port_certificate().is_some())
        {
            route.show_certificate(&mut answer);
            // What the name still needs is looked up later ([`Self::note_certificate`]), without the write gate.
            if !applied.as_ref().is_ok_and(|applied| applied.reloaded) {
                answer["certificateNote"] = json!(
                    "Nothing was asked of the certificate authority for this change: the edge does not serve the route as it is now."
                );
            }
        }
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
                "Caddy took the new config, but it could not be saved in the edge: after a restart or an update the edge would serve the routes as they were before this change. The node tries to save it every minute"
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

    /// Adds to the answer of a `route_add` what the name still needs for its certificate. The look at the name waits for
    /// somebody else's DNS and servers, so the write gate is not held.
    pub(super) fn note_certificate(&self, answer: &mut Value) {
        if !answer["certificateState"].is_string() || !answer["certificateNote"].is_null() {
            return;
        }
        let Ok(entries) = lock(&self.kernel).map(|kernel| kernel.entries().to_vec()) else {
            return;
        };
        let note = edge_of(&entries).and_then(|(_, edge)| {
            let host = answer["hostname"].as_str()?;
            let held = edge.edge.as_ref()?.find(host)?.port_certificate()?;
            own_domain::note(held, host, edge_socket(&edge)?, (self.clock)())
        });
        if let Some(note) = note {
            answer["certificateNote"] = json!(note);
        }
    }

    /// The look this node takes by itself, every minute ([`spawn_certificate_watch`]): a name whose DNS record was
    /// changed gets its certificate with nobody at the node, and a request that comes to nothing ends. `issued` looks at
    /// the certificates that are there too; one that the last look did not see is looked at each time. The network is
    /// read without the write gate.
    pub(super) fn look_at_certificates(&self, issued: bool) -> Result<(), CallError> {
        let entries = lock(&self.kernel)?.entries().to_vec();
        let Some((_, edge)) = edge_of(&entries) else {
            return Ok(());
        };
        let Some((address, record)) = edge_socket(&edge).zip(edge.edge.as_ref()) else {
            return Ok(());
        };
        let open = EdgeConfig::read(&self.cfg.state_dir).start != Start::Saved;
        // An edge that restarted before its config was saved shows it now, not at the end of the hour.
        let issued = issued || open;
        let mut moved = Vec::new();
        let mut old = false;
        for route in &record.routes {
            let Some(held) = route.port_certificate() else {
                continue;
            };
            if matches!(held, PortCertificate::Issued { unseen: false, .. }) && !issued {
                continue;
            }
            let next = own_domain::step(held, &route.hostname, address, (self.clock)());
            old |= matches!(next, PortCertificate::Issued { unseen: true, .. })
                && own_domain::runs_old_config(&route.hostname, address);
            if next != held {
                moved.push((route.hostname.clone(), held, next));
            }
        }
        if moved.is_empty() && !open && !old {
            return Ok(());
        }
        let _write = self.writes.lock().map_err(|_| internal())?;
        let entries = lock(&self.kernel)?.entries().to_vec();
        let Some((entry, mut edge)) = edge_of(&entries) else {
            return Ok(());
        };
        let mut record = edge.edge.clone().unwrap_or_default();
        let loaded = self.caddyfile(&edge, &record, &edge.incoming);
        let now = (self.clock)();
        let asked = Asked::read(&self.cfg.state_dir, now);
        let mut begun = 0;
        for (host, held, mut next) in moved {
            if let PortCertificate::Requested { since, .. } = &mut next {
                match &asked {
                    Ok(asked) if asked.room(begun) => {}
                    Ok(_) => continue,
                    Err(why) => {
                        eprintln!("arca: {host} waits: {why}");
                        continue;
                    }
                }
                begun += 1;
                // The looks at the other names took their time.
                *since = now;
            }
            // The certificate may have come while this waited for the write gate.
            if matches!(next, PortCertificate::Failed { .. })
                && own_domain::issued(&host, address) != Some(false)
            {
                continue;
            }
            // A route that changed meanwhile is looked at again in a minute.
            if let Some(route) = record
                .routes
                .iter_mut()
                .find(|route| route.hostname == host && route.port_certificate() == Some(held))
            {
                route.certificate = Some(next);
            }
        }
        if self.caddyfile(&edge, &record, &edge.incoming) == loaded {
            // Issued: Caddy does the same as before, and a load would be one more order for every name still asked for.
            if edge.edge.as_ref() != Some(&record) {
                Asked::keep(&self.cfg.state_dir, &record, now).map_err(service_refused)?;
                edge.edge = Some(record.clone());
                edge.environment_patch = Some(BTreeSet::new());
                self.put(std::slice::from_ref(&edge), now)?;
            }
            if !self.config_to_load(&entry, &edge, old, now)? {
                return Ok(());
            }
        }
        let caller = Caller {
            token_id: "edge-certificates".into(),
            scope: Scope::Doctor,
            tools: None,
            limits: Default::default(),
        };
        let applied = self
            .apply_edge_record(
                &entry,
                &mut edge,
                &mut record,
                &caller,
                now,
                EdgeApply::default(),
            )?
            .map_err(service_refused)?;
        if applied.reloaded && !applied.kept {
            return Err(service_refused(NOT_SAVED));
        }
        Ok(())
    }

    /// Finishes what an earlier write of the edge's config left open ([`EdgeConfig`]). One that Caddy took is saved
    /// here, without a load. True when it has to be loaded: nobody knows whether Caddy took it, or the edge started from
    /// an `old` one. That happens a few times an hour at most.
    fn config_to_load(
        &self,
        entry: &Entry,
        edge: &ServiceConfig,
        old: bool,
        now: u64,
    ) -> Result<bool, CallError> {
        let mut config = EdgeConfig::read(&self.cfg.state_dir);
        if config.start == Start::Saved && !old {
            return Ok(false);
        }
        let (owned, target) = (
            self.live_owned(entry, edge)?,
            self.exec_target(entry, edge)?,
        );
        let writer = self
            .exec
            .writer(&target, Duration::from_secs(10))
            .map_err(|_| service_refused("this node could not reach Incus"))?;
        let (state, _) = writer
            .get_etag(owned.target())
            .map_err(|_| service_refused("this node could not read the edge's state"))?;
        if state["status"] != "Running" {
            return Ok(false);
        }
        let same_start =
            config.loaded_at.is_some() && config.loaded_at == crate::service::started_at(&state);
        if config.start == Start::Loaded && same_start && !old {
            let rendered = edge
                .edge
                .as_ref()
                .map(|record| self.caddyfile(edge, record, &edge.incoming))
                .unwrap_or_default();
            if !save_config(&writer, &owned, &rendered) {
                return Err(service_refused(NOT_SAVED));
            }
            config.start = Start::Saved;
            config.loaded_at = None;
            config.keep(&self.cfg.state_dir).map_err(service_refused)?;
            return Ok(false);
        }
        if !config.load_again(now) {
            return Ok(false);
        }
        // Not counted is not bounded, so then there is no load.
        config.keep(&self.cfg.state_dir).map_err(service_refused)?;
        Ok(true)
    }

    fn keep_config(&self, config: &EdgeConfig) {
        if let Err(why) = config.keep(&self.cfg.state_dir) {
            eprintln!("arca: whether the edge's config is saved was not written down: {why}");
        }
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
            && (record.routes.iter().any(|route| route.cloudflare_public())
                || !record.cloudflare_removals.is_empty());
        let applied = self.apply_edge_record(
            &entry,
            &mut edge,
            &mut record,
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
        record: &mut EdgeRecord,
        caller: &Caller,
        now: u64,
        apply: EdgeApply<'_>,
    ) -> Result<Result<Applied, String>, CallError> {
        let before = edge.edge.clone().unwrap_or_default();
        let uncounted = record.clone();
        count_load(edge, record);
        Asked::keep(&self.cfg.state_dir, record, now).map_err(service_refused)?;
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
                                == Some(&*record)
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
            self.uncount_load(edge, record, &uncounted, now);
            return Ok(Err(
                "The workspace firewall could not be applied. Retry with ingress_sync".into(),
            ));
        }
        Ok(self.load_edge(entry, edge, record, &uncounted, caller, now))
    }

    /// Writes the config of `record` into the edge ([`Self::write_edge`]). `uncounted` is the record before
    /// [`count_load`]: when Caddy did not load the config, nothing was asked of the authority, and it says so again.
    fn load_edge(
        &self,
        entry: &Entry,
        edge: &mut ServiceConfig,
        record: &mut EdgeRecord,
        uncounted: &EdgeRecord,
        caller: &Caller,
        now: u64,
    ) -> Result<Applied, String> {
        let rendered = self.caddyfile(edge, record, &edge.incoming);
        self.write_edge(entry, edge, &rendered, caller)
            .map_err(|failed| {
                if !failed.maybe_loaded {
                    self.uncount_load(edge, record, uncounted, now);
                }
                failed.why
            })
    }

    fn uncount_load(
        &self,
        edge: &mut ServiceConfig,
        record: &mut EdgeRecord,
        uncounted: &EdgeRecord,
        now: u64,
    ) {
        record.uncount_load(uncounted);
        if edge.edge.as_ref() == Some(&*record) {
            return;
        }
        edge.edge = Some(record.clone());
        edge.environment_patch = Some(BTreeSet::new());
        // The record goes first: a name that waits is not in the file, and one in the file is not asked for early.
        let saved = self
            .put(std::slice::from_ref(edge), now)
            .map_err(|error| words(&error))
            .and_then(|()| Asked::keep(&self.cfg.state_dir, record, now));
        if let Err(why) = saved {
            eprintln!("arca: a load the edge refused still counts for its certificates: {why}");
        }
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
                .any(|route| route.cloudflare_public() && record.group_tunnel(route).is_none())
            && config.connector_address(&edge.incoming).is_none()
        {
            return Err("Link the configured Cloudflare connector to the edge with service_connect, then retry the route change".into());
        }
        if record.valid_group_tunnels().any(|tunnel| {
            tunnel.owner
                && tunnel.connector_address(&edge.incoming).is_none()
                && record.routes.iter().any(|route| {
                    route.cloudflare_public() && record.group_tunnel(route) == Some(tunnel)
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
                certificate: None,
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
            certificate: None,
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
                self.caddyfile(edge, record, &edge.incoming).as_bytes(),
            )
            .map_err(|_| "Incus did not take the edge's config file".to_string())?;
        // The new image's Caddy has not seen it.
        let mut config = EdgeConfig::read(&self.cfg.state_dir);
        config.start = Start::Untried;
        config.loaded_at = None;
        self.keep_config(&config);
        Ok(())
    }

    /// After the services linked to the edge of the entry `id` changed (a connect to it, a disconnect from it, or the removal of a
    /// service linked to it): writes its Caddyfile again from its record as the kernel holds it now, and reloads Caddy
    /// when it runs, as a route change does. What it did, for the answer: `None` when the entry is not an edge. The link
    /// itself is made or gone either way; a write the edge did not take is said, and the next change on the edge writes
    /// the file again.
    pub(super) fn edge_relinked(
        &self,
        id: &arca_kernel::desired::EntryId,
        caller: &Caller,
    ) -> Option<Value> {
        let held = lock(&self.kernel).ok().and_then(|kernel| {
            service_entries(kernel.entries())
                .into_iter()
                .find(|(entry, cfg)| entry.id == *id && cfg.edge.is_some())
        })?;
        let (entry, mut edge) = held;
        let now = (self.clock)();
        let uncounted = edge.edge.clone().unwrap_or_default();
        let mut record = uncounted.clone();
        count_load(&edge, &mut record);
        if edge.edge.as_ref() != Some(&record) {
            edge.edge = Some(record.clone());
            edge.environment_patch = Some(BTreeSet::new());
            let counted = Asked::keep(&self.cfg.state_dir, &record, now).and_then(|()| {
                self.put(&[edge.clone()], now)
                    .map_err(|error| words(&error))
            });
            if let Err(why) = counted {
                eprintln!("arca: a load of the edge's config was not counted: {why}");
            }
        }
        let applied = self.load_edge(&entry, &mut edge, &mut record, &uncounted, caller, now);
        let mut view = json!({
            "name": edge.name,
            "applied": applied.is_ok(),
            "reloaded": matches!(applied, Ok(Applied { reloaded: true, .. })),
        });
        let note = match applied {
            Ok(Applied { reloaded: true, kept: true }) => None,
            Ok(Applied { reloaded: true, kept: false }) => Some(
                "Caddy took the edge's new config, but it could not be saved in the edge: after a restart or an update the edge would allow the PROXY header from the linked services as before this change. The node tries to save it every minute"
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

    /// Has the edge take the Caddyfile `rendered`. A running Caddy loads it from [`ServiceFile::EdgeConfigNext`], and only
    /// once it took it does the file the edge starts from get it, and the copy on the data volume: what Caddy refuses is
    /// in neither. `reloaded` is false when the edge does not run: the file is there for its next start, and the
    /// template's entrypoint has Caddy check it then.
    fn write_edge(
        &self,
        entry: &Entry,
        edge: &ServiceConfig,
        rendered: &str,
        caller: &Caller,
    ) -> Result<Applied, NotApplied> {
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
        let (state, _) = writer
            .get_etag(owned.target())
            .map_err(|_| "this node could not read the edge's state".to_string())?;
        let write = |file| writer.write_service_file(&owned, &file, rendered.as_bytes());
        let not_written = |_| "Incus did not take the edge's config file".to_string();
        let mut config = EdgeConfig::read(&self.cfg.state_dir);
        let before = std::mem::replace(&mut config.start, Start::Untried);
        config.loaded_at = None;
        if state["status"] != "Running" {
            write(ServiceFile::EdgeConfig).map_err(not_written)?;
            config.refused = None;
            self.keep_config(&config);
            return Ok(Applied {
                reloaded: false,
                kept: false,
            });
        }
        write(ServiceFile::EdgeConfigNext).map_err(not_written)?;
        // Said before the load, so that it is known when Arca stops during it.
        self.keep_config(&config);
        let secrets = service_secret_values(&self.cfg.state_dir.join("secrets"));
        self.exec
            .run(
                &target,
                &caller.token_id,
                self.verb,
                &ExecCommand::EdgeReload,
                &secrets,
                None,
            )
            .map_err(|error| match error {
                // Caddy's own exit. Any other end says nothing about what Caddy did.
                crate::service_exec::ExecError::Failed(why)
                    if why.split(';').next() == Some("edge_reload exited 1") =>
                {
                    // What was saved before still is what Caddy runs.
                    if before == Start::Saved {
                        config.start = Start::Saved;
                    }
                    config.refused = Some(why.clone());
                    self.keep_config(&config);
                    NotApplied::from(format!(
                        "Caddy refused the reload ({why}); the old config still serves, and the edge starts with it"
                    ))
                }
                crate::service_exec::ExecError::Failed(why) => NotApplied {
                    why: format!(
                        "the reload did not end as it should ({why}), so Caddy may serve the old config or the new one; the edge starts with the old one until the node, which tries again within a minute, knows"
                    ),
                    maybe_loaded: true,
                },
                other => NotApplied {
                    why: words(&other.call_error()),
                    maybe_loaded: true,
                },
            })?;
        let kept = save_config(&writer, &owned, rendered);
        if kept {
            config.start = Start::Saved;
            config.loaded_at = None;
        } else {
            config.start = Start::Loaded;
            config.loaded_at = crate::service::started_at(&state);
        }
        config.refused = None;
        self.keep_config(&config);
        Ok(Applied {
            reloaded: true,
            kept,
        })
    }

    /// The Caddyfile of `edge` for `record`, with the services in `incoming` linked to it.
    fn caddyfile(
        &self,
        edge: &ServiceConfig,
        record: &EdgeRecord,
        incoming: &[ServiceGrant],
    ) -> String {
        route::service_caddyfile(record, incoming, &edge.ipv4, self.dns_token(edge))
    }

    /// Whether the edge has the token of the Cloudflare DNS challenge.
    fn dns_token(&self, edge: &ServiceConfig) -> bool {
        secret_reference_in(&self.cfg, edge, route::ACME_TOKEN).is_some()
            || edge.environment.contains_key(route::ACME_TOKEN)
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
        if let Some(why) = EdgeConfig::read(&self.cfg.state_dir).refused {
            answer["edge"]["configNote"] = json!(format!(
                "Caddy refused the newest config of this edge ({why}), so the edge serves the last one it took and some of these routes may not be served. Correct or remove the route that was changed last"
            ));
        }
        answer
    }
}

pub(super) fn certificate_watcher(handlers: &ServiceHandlers) -> ServiceHandler {
    ServiceHandler {
        verb: "ingress_sync",
        ..handlers.create.0.as_ref().clone()
    }
}

/// Looks at the certificates of the edge's [`route::TLS_ALPN`] routes on a thread of its own, every minute, for as long
/// as the process runs. Those that are issued are looked at every hour. The same look finishes a write of the edge's
/// config that was left open. It does nothing while there is neither.
pub fn spawn_certificate_watch(handlers: &ServiceHandlers) -> io::Result<()> {
    let handler = certificate_watcher(handlers);
    std::thread::Builder::new()
        .name("arca-edge-certificates".into())
        .spawn(move || {
            for minute in (1..=60).cycle() {
                std::thread::sleep(Duration::from_secs(60));
                if let Err(error) = handler.look_at_certificates(minute == 60) {
                    eprintln!("arca: the edge's certificates: {}", words(&error));
                }
            }
        })
        .map(|_| ())
}
