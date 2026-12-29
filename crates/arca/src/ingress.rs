//! The node's edge, its connectors and the routes they serve.
use super::*;
use crate::route::{
    self, ACME_TOKEN, CloudflareIngress, EdgeRecord, INGRESS_TOKEN, Reach, TailnetEdge,
};
use crate::service::{self, ServiceConfig, TemplateContent};
use arca_kernel::desired::Entry;
use service_routes::{
    Applied, EdgeApply, apply_note, clear_dns_removals_on_tunnel_change, cloudflare_arg, edge_of,
    no_edge, tailnet_arg, validate_cloudflare_port, validate_tunnel_port,
};
use service_wiring::{LinkChange, cloudflare_connector, secret_reference_in};
use std::net::Ipv4Addr;

const EDGE_TEMPLATE: &str = "arca-edge";
const TUNNEL_TEMPLATE: &str = "cloudflare-tunnel";
pub(crate) const EDGE_CREATE: &str = "edge_create";
const TS_AUTHKEY: &str = "TS_AUTHKEY";
const TUNNEL_TOKEN: &str = "TUNNEL_TOKEN";

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EdgeCreate {
    private_port: service::PrivateListen,
    image: String,
    template_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registry: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    destinations: Vec<arca_netproject::destination::Destination>,
}

pub(crate) struct Setup<'a> {
    edge_name: Option<&'a str>,
    tailnet: Option<TailnetEdge>,
    cloudflare: Option<&'a Value>,
}

impl<'a> Setup<'a> {
    /// Called after the public schema has checked types and unknown fields, including nested ones.
    pub(crate) fn from_validated(args: &'a Value) -> Result<Self, CallError> {
        let hostname = match (args.get("tailnet_hostname"), args.get("tailnet")) {
            (Some(_), Some(_)) => {
                return Err(CallError::Invalid(
                    "provide only one of tailnet_hostname and tailnet.hostname".into(),
                ));
            }
            (Some(hostname), None) => Some(hostname),
            (None, Some(tailnet)) => Some(&tailnet["hostname"]),
            (None, None) => None,
        };
        let edge_name = args["edge_name"].as_str();
        let tailnet = hostname
            .map(|name| tailnet_arg(&json!({"nodeName":name})))
            .transpose()?
            .flatten();
        let cloudflare = args.get("cloudflare");
        if [
            edge_name,
            hostname.and_then(Value::as_str),
            cloudflare.and_then(|cf| cf["connector_name"].as_str()),
        ]
        .into_iter()
        .flatten()
        .any(|name| name.starts_with("tskey-"))
        {
            return Err(CallError::Invalid(
                "set Tailscale credentials with service_secret_set".into(),
            ));
        }
        if let Some(name) = edge_name
            && cloudflare.is_some_and(|cf| cf["connector_name"] == name)
        {
            return Err(CallError::Invalid(
                "cloudflare/connector_name must differ from edge_name".into(),
            ));
        }
        Ok(Self {
            edge_name,
            tailnet,
            cloudflare,
        })
    }

    fn selected_edge<'b>(
        &'b self,
        records: &'b [(Entry, ServiceConfig)],
    ) -> Result<(&'b str, Option<&'b ServiceConfig>), CallError> {
        let edge = node_edge(records).map(|(_, edge)| edge);
        let name = edge.map_or(self.edge_name.unwrap_or("edge"), |edge| edge.name.as_str());
        if let Some(requested) = self.edge_name
            && requested != name
        {
            return Err(service_refused(format!(
                "this node already has edge {name}. Omit edge_name or name that edge"
            )));
        }
        if edge.is_none() && named(records, name).is_some() {
            return Err(service_refused(format!(
                "service {name} is not an arca-edge service. Choose a different edge_name"
            )));
        }
        Ok((name, edge))
    }

    fn cloudflare_settings(
        &self,
        node: &NodeConfig,
        edge_name: &str,
        edge: Option<&ServiceConfig>,
        records: &[(Entry, ServiceConfig)],
        node_tag: String,
    ) -> Result<Option<CloudflareIngress>, CallError> {
        let Some(cf) = self.cloudflare else {
            return Ok(None);
        };
        let mut connector = cf["connector_name"].as_str();
        if connector.is_none() {
            let mut linked = records
                .iter()
                .filter(|(_, candidate)| {
                    cloudflare_connector(node, candidate)
                        && candidate.links.iter().any(|link| link.to == edge_name)
                })
                .map(|(_, candidate)| candidate.name.as_str());
            connector = linked.next();
            if linked.next().is_some() {
                let configured = edge
                    .and_then(|edge| edge.edge.as_ref())
                    .and_then(|record| record.cloudflare.as_ref());
                connector = configured
                    .map(|config| config.tunnel_service.as_str())
                    .filter(|name| {
                        records.iter().any(|(_, candidate)| {
                            candidate.name == *name
                                && cloudflare_connector(node, candidate)
                                && candidate.links.iter().any(|link| link.to == edge_name)
                        })
                    });
                if connector.is_none() {
                    return Err(service_refused(
                        "more than one Cloudflare connector is linked to the edge. Choose one with cloudflare.connector_name",
                    ));
                }
            }
        }
        let mut legacy = json!({
            "accountId":cf["account_id"],
            "tunnelId":cf["tunnel_id"],
            "tunnelService":connector.unwrap_or("tunnel"),
        });
        if let Some(port) = cf.get("internal_port") {
            legacy["tunnelPort"] = port.clone();
        }
        cloudflare_arg(&legacy, edge_name, node_tag).map(Some)
    }
}

pub(crate) fn argument_words(error: &CallError) -> String {
    service_routes::words(error)
}

pub(super) fn enrich_setup_proposal(
    cfg: &NodeConfig,
    kernel: &Mutex<Kernel>,
    mut args: Value,
) -> Result<Value, CallError> {
    let setup = Setup::from_validated(&args)?;
    let (entries, node_tag) = {
        let kernel = lock(kernel)?;
        (
            tenants::scoped_entries(kernel.entries(), None),
            kernel.node_id().to_hex(),
        )
    };
    let records = node_services(&entries);
    let (name, edge) = setup.selected_edge(&records)?;
    setup.cloudflare_settings(cfg, name, edge, &records, node_tag)?;
    if edge.is_none() {
        let content = ingress_template(cfg, EDGE_TEMPLATE)?;
        let read = UnixIncus::new(crate::handlers::incus_socket(cfg, "ingress_setup")?);
        let hosts = host_observation(&read).ok();
        let private = private_port_for(cfg, &content.template, false, None, hosts.as_ref(), None)?
            .ok_or_else(internal)?;
        let registry = crate::registry::server_of(&content.template.image)
            .filter(|server| crate::registry::credential_set(cfg, server));
        let destinations = destinations_for(cfg, name, false, None)?;
        if let Some(hosts) = &hosts
            && let Some(why) = own_address_refusal(name, &destinations, hosts)
        {
            return Err(service_refused(why));
        }
        args["edge_name"] = json!(name);
        args[EDGE_CREATE] = json!(EdgeCreate {
            private_port: private,
            image: service::template_image(&content.template),
            template_digest: content.bound().map_err(service_template_error)?.to_string(),
            registry,
            destinations,
        });
    }
    Ok(args)
}

fn setup_not_approved() -> CallError {
    CallError::Refused {
        code: "NotApproved".into(),
        message: "Creating the edge on this node's HTTPS port requires owner approval. Use action_propose with action \"ingress_setup\" and approve its card.".into(),
    }
}

impl ServiceHandler {
    pub(super) fn call_ingress(
        &self,
        mut args: Value,
        caller: &Caller,
    ) -> Result<Value, CallError> {
        let api = arca_api::verb(self.verb).expect("registered ingress verb");
        if caller.scope < api.min_scope {
            return Err(CallError::Forbidden {
                verb: self.verb.into(),
            });
        }
        let grant = if self.verb == "ingress_setup" {
            args.as_object_mut()
                .and_then(|args| args.remove("approval"))
        } else {
            None
        };
        // The proposal supplies these facts. Validate the public settings separately and spend the grant on both.
        let edge_create = if grant.is_some() {
            args.as_object_mut()
                .and_then(|args| args.remove(EDGE_CREATE))
        } else {
            None
        };
        arca_api::conforms(&(api.params)(), &args).map_err(CallError::Invalid)?;
        let read = UnixIncus::new(crate::handlers::incus_socket(&self.cfg, self.verb)?);
        if self.verb == "ingress_status" {
            let entries = self.ingress_entries()?;
            return Ok(self.ingress_status(&read, &entries));
        }
        if node_only_looks(&self.cfg) {
            return Err(only_looks());
        }
        let (cidr, gateway) = service_project(&self.cfg)?;
        let held = self.writes.lock().map_err(|_| internal())?;
        let approved = grant.is_some();
        if let Some(grant) = grant {
            let grant = grant.as_str().ok_or_else(setup_not_approved)?;
            let mut bound = args.clone();
            if let Some(edge_create) = &edge_create {
                bound[EDGE_CREATE] = edge_create.clone();
            }
            if !lock(&self.kernel)?.consume_action_grant("ingress_setup", &bound, grant) {
                return Err(setup_not_approved());
            }
        }
        let edge_create = edge_create
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| internal())?;
        let now = (self.clock)();
        let rows = service_listing(
            &read,
            None,
            "the node's ingress",
            nothing_changed(self.verb, approved),
        )?;
        let rows = tenants::scoped_rows(&rows, None);
        adopt_services(&self.kernel, &self.cfg, &rows, &cidr, &gateway, now)?;
        match self.verb {
            "ingress_setup" => self.ingress_setup(
                Setup::from_validated(&args)?,
                caller,
                &held,
                &read,
                edge_create,
                now,
            ),
            "ingress_sync" => {
                let entries = lock(&self.kernel)?.entries().to_vec();
                self.ingress_sync(caller, &read, &entries, &args, now)
            }
            _ => unreachable!("registered ingress verb"),
        }
    }

    fn ingress_entries(&self) -> Result<Vec<Entry>, CallError> {
        Ok(tenants::scoped_entries(lock(&self.kernel)?.entries(), None))
    }
}

fn ingress_template(cfg: &NodeConfig, name: &str) -> Result<TemplateContent, CallError> {
    let content = service::load_template_content(&cfg.state_dir.join("templates"), name)
        .map_err(service_template_error)?;
    let t = &content.template;
    let suitable = if name == EDGE_TEMPLATE {
        t.edge
            && t.ports.first() == Some(&443)
            && t.private_port.as_ref().is_some_and(|port| port.port == 443)
    } else {
        !t.edge && t.connector.as_deref() == Some("cloudflare") && t.private_port.is_none()
    };
    if !suitable
        || t.kind != "oci"
        || t.lan.is_some()
        || t.publishable
        || t.kernel_access.is_some()
        || needs_low_level(t)
    {
        return Err(service_refused(format!(
            "install the shipped {name} template before running ingress_setup"
        )));
    }
    Ok(content)
}

impl ServiceHandler {
    fn create_ingress_service(
        &self,
        name: &str,
        content: TemplateContent,
        edge_create: Option<EdgeCreate>,
        caller: &Caller,
        held: &std::sync::MutexGuard<'_, ()>,
    ) -> Result<(), CallError> {
        let create = Self {
            verb: "service_create",
            ..self.clone()
        };
        let approved = edge_create.is_some();
        let mut args = json!({"name":name, "template":content.template.name, "start":false});
        if let Some(edge_create) = edge_create {
            args["privatePort"] = private_port_arg(&edge_create.private_port);
            args["image"] = json!(edge_create.image);
            args["templateDigest"] = json!(edge_create.template_digest);
            if let Some(registry) = edge_create.registry {
                args["registry"] = json!(registry);
            }
            if !edge_create.destinations.is_empty() {
                args["destinations"] = json!(edge_create.destinations);
            }
        }
        if let Some(refusal) = service_external::recorded_refusal(&self.cfg, create.verb, &args) {
            return Err(refusal);
        }
        create.call_service(
            ServiceCall::IngressCreate {
                args,
                content: Box::new(content),
                held,
                approved,
            },
            caller,
            create.verb,
        )?;
        Ok(())
    }

    fn ingress_setup(
        &self,
        setup: Setup<'_>,
        caller: &Caller,
        held: &std::sync::MutexGuard<'_, ()>,
        read: &UnixIncus,
        edge_create: Option<EdgeCreate>,
        now: u64,
    ) -> Result<Value, CallError> {
        let mut entries = self.ingress_entries()?;
        let records = node_services(&entries);
        let (name, edge) = setup.selected_edge(&records)?;
        let node_tag = lock(&self.kernel)?.node_id().to_hex();
        let cf = setup.cloudflare_settings(&self.cfg, name, edge, &records, node_tag)?;
        let edge_created = edge.is_none();
        let edge_template = if edge_created {
            if edge_create.is_none() {
                return Err(setup_not_approved());
            }
            Some(ingress_template(&self.cfg, EDGE_TEMPLATE)?)
        } else {
            None
        };
        let mut connector_template = None;
        if let Some(cf) = &cf {
            if let Some(edge) = edge {
                validate_cloudflare_port(edge, cf)?;
            }
            if let Some(connector) = named(&records, &cf.tunnel_service) {
                if !cloudflare_connector(&self.cfg, connector) {
                    return Err(service_refused(format!(
                        "service {} is not a cloudflared connector on the service network. Choose a different cloudflare.connector_name",
                        cf.tunnel_service
                    )));
                }
                if connector.links.iter().any(|link| link.to != name) {
                    return Err(service_refused(format!(
                        "connector {} has links outside the edge. Disconnect those links or choose a dedicated cloudflare.connector_name",
                        cf.tunnel_service
                    )));
                }
            } else {
                connector_template = Some(ingress_template(&self.cfg, TUNNEL_TEMPLATE)?);
            }
        }
        let connector_created = connector_template.is_some();
        if let Some(content) = edge_template {
            self.create_ingress_service(name, content, edge_create, caller, held)?;
            entries = self.ingress_entries()?;
        }
        let mut linked = false;
        if let Some(cf) = &cf {
            let (_, edge) = edge_of(&entries).ok_or_else(no_edge)?;
            validate_cloudflare_port(&edge, cf)?;
            if let Some(content) = connector_template {
                self.create_ingress_service(&cf.tunnel_service, content, None, caller, held)?;
                entries = self.ingress_entries()?;
            }
            let records = node_services(&entries);
            let connector = named(&records, &cf.tunnel_service).ok_or_else(internal)?;
            if !linked_to_edge(connector, &edge, cf.tunnel_port) {
                self.link(
                    &json!({"from":cf.tunnel_service, "to":name}),
                    caller,
                    &entries,
                    now,
                    LinkChange::Ingress(cf.tunnel_port),
                )?;
                entries = self.ingress_entries()?;
                linked = true;
            }
        }
        let (entry, mut edge) = edge_of(&entries).ok_or_else(no_edge)?;
        let before = edge.edge.clone().unwrap_or_default();
        let mut record = before.clone();
        if let Some(tailnet) = setup.tailnet {
            record.tailnet = Some(tailnet);
        }
        let cf_requested = cf.is_some();
        if let Some(cf) = cf {
            record.cloudflare = Some(cf);
            clear_dns_removals_on_tunnel_change(&before, &mut record);
        }
        let applied = (edge_created || linked || record != before)
            .then(|| {
                self.apply_edge_record(
                    &entry,
                    &mut edge,
                    &mut record,
                    caller,
                    now,
                    EdgeApply::default(),
                )
            })
            .transpose()?;
        let cloudflare_note = applied
            .as_ref()
            .filter(|_| {
                cf_requested
                    && (record.routes.iter().any(|route| route.cloudflare_public())
                        || !record.cloudflare_removals.is_empty())
            })
            .and_then(|applied| {
                self.reconcile_cloudflare(
                    &entry,
                    &edge,
                    &mut record,
                    applied,
                    now,
                    &BTreeSet::new(),
                )
                .err()
            });
        let records = node_services(&entries);
        let state = service_state(read, &edge);
        let cloudflare = cloudflare_view(&self.cfg, read, Some(&edge), &record, &records);
        let mut answer = json!({
            "edge":{"name":edge.name, "state":state, "created":edge_created},
            "tailnet":tailnet_view(&record, state),
            "cloudflare":cloudflare,
            "caddy_reloaded":applied.as_ref().is_some_and(reloaded),
            "missing_secrets":missing_secrets(&self.cfg, &edge, &record, &records),
        });
        answer["cloudflare"]["connector_created"] = json!(connector_created);
        if let Some(note) = applied.as_ref().and_then(apply_note) {
            answer["note"] = json!(note);
        }
        if let Some(note) = cloudflare_note {
            answer["cloudflare_note"] = json!(note);
        }
        Ok(answer)
    }

    fn ingress_status(&self, read: &UnixIncus, entries: &[Entry]) -> Value {
        let records = node_services(entries);
        let edge = node_edge(&records).map(|(_, edge)| edge);
        let record = edge
            .and_then(|edge| edge.edge.as_ref())
            .cloned()
            .unwrap_or_default();
        let state = edge.map_or("unconfigured", |edge| service_state(read, edge));
        let edge_view = edge.map(|edge| {
            let lan_addresses = if let Some(private) = &edge.private_port {
                vec![private.address.clone()]
            } else if edge.lan.is_some() {
                vec!["0.0.0.0".to_string()]
            } else {
                Vec::new()
            };
            let update = service_update(&self.cfg, &mut BTreeMap::new(), edge);
            json!({
                "name":edge.name, "state":state, "lan_addresses":lan_addresses,
                "ports":edge.ports, "image":service::created_pin(edge, None).filter(|pin| service::image_by_digest(pin)).unwrap_or_else(|| "unknown".into()),
                "version_differs":update.is_some_and(|update| update["state"] == "differs"),
            })
        });
        let routes = [Reach::Public, Reach::Tailnet, Reach::Lan, Reach::Private]
            .into_iter()
            .map(|reach| {
                let rows = record
                    .routes
                    .iter()
                    .filter(|route| route.reach == reach)
                    .map(route::Route::view)
                    .collect::<Vec<_>>();
                (
                    reach.as_str().into(),
                    json!({"count":rows.len(), "routes":rows}),
                )
            })
            .collect::<serde_json::Map<String, Value>>();
        json!({
            "configured":edge.is_some(),
            "edge":edge_view,
            "tailnet":tailnet_view(&record, state),
            "cloudflare":cloudflare_view(&self.cfg, read, edge, &record, &records),
            "routes":routes,
            "legacy_warnings":legacy_warnings(&self.cfg, &records),
        })
    }

    fn ingress_sync(
        &self,
        caller: &Caller,
        read: &UnixIncus,
        entries: &[Entry],
        args: &Value,
        now: u64,
    ) -> Result<Value, CallError> {
        let (mut entry, mut edge) = edge_of(entries).ok_or_else(no_edge)?;
        let mut record = edge.edge.clone().unwrap_or_default();
        record
            .group_cloudflare_removals
            .retain(|_, removals| !removals.is_empty());
        if let Some(configured) = &self.cfg.group_tunnels {
            let node = lock(&self.kernel)?.node_id();
            let mut tunnels = configured.clone();
            for tunnel in &mut tunnels {
                let member = ingress_group_member(entries, node, &tunnel.group)?;
                if tunnel.owner && member.coordinator != node {
                    return Err(service_refused(
                        "only the group coordinator can own its Cloudflare tunnel",
                    ));
                }
                tunnel.group = member.id;
            }
            for prior in &record.group_tunnels {
                if !tunnels.iter().any(|tunnel| {
                    prior.group == tunnel.group
                        && prior.account_id.eq_ignore_ascii_case(&tunnel.account_id)
                        && prior.tunnel_id.eq_ignore_ascii_case(&tunnel.tunnel_id)
                        && (!prior.owner || tunnel.owner)
                }) && (record.routes.iter().any(|route| {
                    route.cloudflare_public()
                        && route.group.as_deref() == Some(prior.group.as_str())
                }) || record.group_cloudflare_removals.contains_key(&prior.group))
                {
                    return Err(service_refused(
                        "remove the group routes and synchronize their DNS before replacing the tunnel or transferring ownership",
                    ));
                }
            }
            record.group_tunnels = tunnels;
        }
        if record.valid_group_tunnels().count() != record.group_tunnels.len() {
            return Err(CallError::Invalid(
                "groupTunnels contains invalid or conflicting tunnel settings".into(),
            ));
        }
        let adopt = adoption_hostnames(args, &record)?;
        let checked = record.routes.len();
        let mut updated = 0;
        let mut targets = BTreeMap::new();
        let workspaces: BTreeMap<_, _> = service_entries(entries)
            .into_iter()
            .filter(|(_, workspace)| workspace.backend.is_some())
            .map(|(_, workspace)| {
                (
                    (workspace.project.clone(), workspace.instance.clone()),
                    workspace,
                )
            })
            .collect();
        for route in &mut record.routes {
            if route.workload_id.is_some() {
                continue;
            }
            let key = (route.project.clone(), route.instance.clone());
            let target = targets
                .entry((key.clone(), route.workspace_id.clone()))
                .or_insert_with(|| self.live_route(read, route, workspaces.get(&key)));
            if let Ok((address, workspace_id)) = target {
                if route.address != *address {
                    route.address = *address;
                    updated += 1;
                }
                route.workspace_id.clone_from(workspace_id);
            }
        }
        let mut routes = std::mem::take(&mut record.routes);
        self.assign_group_routes(entries, &record, &mut routes)?;
        record.routes = routes;
        let records = node_services(entries);
        let missing_links = record
            .valid_group_tunnels()
            .filter_map(|tunnel| {
                let result =
                    validate_tunnel_port(&edge, tunnel.tunnel_port, &tunnel.tunnel_service)
                        .and_then(|()| {
                            named(&records, &tunnel.tunnel_service)
                                .filter(|connector| {
                                    cloudflare_connector(&self.cfg, connector)
                                        && connector.links.iter().all(|link| link.to == edge.name)
                                })
                                .ok_or_else(|| {
                                    service_refused(format!(
                                        "group {} needs a dedicated cloudflared service named {}",
                                        tunnel.group, tunnel.tunnel_service
                                    ))
                                })
                        })
                        .map(|connector| {
                            (!linked_to_edge(connector, &edge, tunnel.tunnel_port))
                                .then_some(tunnel)
                        });
                result.transpose()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut current = entries.to_vec();
        for tunnel in missing_links {
            self.link(
                &json!({"from": tunnel.tunnel_service, "to": edge.name}),
                caller,
                &current,
                now,
                LinkChange::Ingress(tunnel.tunnel_port),
            )?;
            current = lock(&self.kernel)?.entries().to_vec();
            (entry, edge) = edge_of(&current).ok_or_else(no_edge)?;
        }
        let skipped = targets
            .into_iter()
            .filter_map(|(((project, instance), _), result)| {
                result
                    .err()
                    .map(|reason| json!({"project":project, "instance":instance, "reason":reason}))
            })
            .collect::<Vec<_>>();

        let workspaces = workspaces
            .values()
            .filter(|workspace| {
                record
                    .routes
                    .iter()
                    .any(|route| route.targets_workspace(workspace))
            })
            .collect::<Vec<_>>();
        let applied = self.apply_edge_record(
            &entry,
            &mut edge,
            &mut record,
            caller,
            now,
            EdgeApply {
                force: true,
                workspaces: &workspaces,
                ..EdgeApply::default()
            },
        )?;
        let cf_result = (record.cloudflare.is_some() || !record.group_tunnels.is_empty())
            .then(|| self.reconcile_cloudflare(&entry, &edge, &mut record, &applied, now, &adopt));
        let mut answer = json!({
            "edge": {"name":edge.name, "state":service_state(read, &edge)},
            "routes_checked":checked,
            "routes_updated":updated,
            "routes_skipped":skipped,
            "caddy_reloaded":reloaded(&applied),
            "cloudflare_synced":cf_result.as_ref().is_some_and(Result::is_ok),
            "pending_dns_removals":pending_dns_removals(&record),
        });
        if let Some(note) = apply_note(&applied) {
            answer["note"] = json!(note);
        }
        if let Some(Err(note)) = cf_result {
            answer["cloudflare_note"] = json!(note);
        }
        Ok(answer)
    }

    pub(super) fn assign_group_routes(
        &self,
        entries: &[Entry],
        record: &EdgeRecord,
        routes: &mut [route::Route],
    ) -> Result<(), CallError> {
        if record.group_tunnels.is_empty() {
            return Ok(());
        }
        let node = lock(&self.kernel)?.node_id();
        let groups = record
            .valid_group_tunnels()
            .map(|tunnel| {
                ingress_group_member(entries, node, &tunnel.group).map(|member| (tunnel, member))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mesh = self
            .cfg
            .fabric
            .as_ref()
            .map(crate::fabric::FabricConfig::mesh_peer_ipv4);
        for route in routes {
            if route.workload_id.is_some() {
                continue;
            }
            let mut matching = groups.iter().filter(|(tunnel, member)| {
                route.cloudflare_public()
                    && route.project == member.service.project
                    && route.instance == member.service.instance
                    && route
                        .group
                        .as_ref()
                        .is_none_or(|name| name == &tunnel.group)
            });
            if let Some((tunnel, member)) = matching.next() {
                if matching.next().is_some() {
                    return Err(service_refused(
                        "a public route matches more than one group tunnel",
                    ));
                }
                route.group = Some(tunnel.group.clone());
                route.peer_upstreams = mesh
                    .as_ref()
                    .into_iter()
                    .flat_map(|mesh| {
                        member
                            .peers
                            .iter()
                            .filter_map(|peer| mesh.get(&peer.to_hex()))
                    })
                    .flatten()
                    .map(|&address| route::PeerUpstream {
                        address,
                        port: route.port,
                    })
                    .collect();
            } else if route.group.is_some() {
                if route.cloudflare_public() {
                    return Err(service_refused(
                        "the public route's target is not a local member of its ingress group",
                    ));
                }
                route.group = None;
                route.peer_upstreams.clear();
            }
            if route.peer_upstreams.iter().any(|peer| !peer.ok()) {
                return Err(CallError::Invalid(
                    "route has an invalid peer upstream".into(),
                ));
            }
            route.normalize_peers();
        }
        Ok(())
    }
    fn live_route(
        &self,
        read: &UnixIncus,
        route: &route::Route,
        workspace: Option<&ServiceConfig>,
    ) -> Result<(Ipv4Addr, Option<String>), &'static str> {
        if !route.ok() {
            return Err("unavailable");
        }
        match workspace {
            Some(workspace)
                if route.workspace_id.is_none() || route.targets_workspace(workspace) =>
            {
                let id = workspace.id.clone().ok_or("unavailable")?;
                if !crate::workspace::running(&self.cfg, workspace).map_err(|_| "unavailable")? {
                    return Err("stopped");
                }
                let address = workspace.ipv4.parse().map_err(|_| "no_ipv4")?;
                Ok((address, Some(id)))
            }
            _ if route.workspace_id.is_some() => Err("unavailable"),
            _ => live_address(read, route).map(|address| (address, None)),
        }
    }
}

fn ingress_group_member(
    entries: &[Entry],
    node: arca_kernel::identity::NodeId,
    group: &str,
) -> Result<crate::group::IngressMember, CallError> {
    crate::group::ingress_member(entries, node, group).ok_or_else(|| {
        service_refused(format!(
            "group {group} needs an unambiguous local membership"
        ))
    })
}

fn adoption_hostnames(args: &Value, record: &EdgeRecord) -> Result<BTreeSet<String>, CallError> {
    if record.cloudflare.is_none()
        && args["adopt_hostnames"]
            .as_array()
            .is_some_and(|names| !names.is_empty())
    {
        return Err(CallError::Invalid(
            "adopt_hostnames: requires a configured Cloudflare tunnel".into(),
        ));
    }
    args["adopt_hostnames"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|value| {
            value
                .as_str()
                .map(str::to_ascii_lowercase)
                .filter(|hostname| {
                    route::hostname_ok(hostname)
                        && record
                            .find(hostname)
                            .is_some_and(|route| route.cloudflare_public())
                })
                .ok_or_else(|| {
                    CallError::Invalid(
                        "adopt_hostnames: each hostname must name a current public route".into(),
                    )
                })
        })
        .collect()
}

fn node_services(entries: &[Entry]) -> Vec<(Entry, ServiceConfig)> {
    service_entries(entries)
        .into_iter()
        .filter(|(_, cfg)| cfg.tenant.is_none())
        .collect()
}

fn named<'a>(records: &'a [(Entry, ServiceConfig)], name: &str) -> Option<&'a ServiceConfig> {
    records
        .iter()
        .find(|(_, cfg)| cfg.name == name)
        .map(|(_, cfg)| cfg)
}

fn linked_to_edge(connector: &ServiceConfig, edge: &ServiceConfig, port: u16) -> bool {
    connector.links.len() == 1
        && connector
            .links
            .iter()
            .any(|link| link.to == edge.name && link.port == port && link.env.is_empty())
        && edge.incoming.iter().any(|grant| {
            grant.consumer == connector.name
                && grant.port == port
                && grant.address == connector.ipv4
        })
}

fn service_state(read: &UnixIncus, service: &ServiceConfig) -> &'static str {
    let path = format!(
        "/1.0/instances/{}?project={}",
        service.instance, service.project
    );
    match read.get(&path) {
        Ok(row) if row["status"] == "Running" => "running",
        Ok(row) if row["status"] == "Stopped" => "stopped",
        Ok(row) if row["status"] == "Frozen" => "frozen",
        Err(arca_incus::IncusError::Status { code: 404, .. }) => "missing",
        _ => "unknown",
    }
}

fn live_address(read: &UnixIncus, route: &route::Route) -> Result<Ipv4Addr, &'static str> {
    let path = format!(
        "/1.0/instances/{}?project={}&recursion=1",
        route.instance, route.project
    );
    let row = read.get(&path).map_err(|_| "unavailable")?;
    if row["status"] != "Running" {
        return Err("stopped");
    }
    route::instance_address(&row).ok_or("no_ipv4")
}

fn tailnet_view(record: &EdgeRecord, state: &str) -> Value {
    match record.tailnet() {
        Some(tailnet) => json!({
            "configured":true, "hostname":tailnet.node_name, "binding":tailnet.binding(), "state":state,
        }),
        None => json!({"configured":false, "state":"unconfigured"}),
    }
}

fn cloudflare_view(
    node: &NodeConfig,
    read: &UnixIncus,
    edge: Option<&ServiceConfig>,
    record: &EdgeRecord,
    records: &[(Entry, ServiceConfig)],
) -> Value {
    let cf = record.cloudflare.as_ref();
    let connector = cf
        .and_then(|cf| named(records, &cf.tunnel_service))
        .filter(|connector| cloudflare_connector(node, connector));
    let mut answer = json!({
        "configured":cf.is_some(),
        "linked":edge.zip(connector).zip(cf).is_some_and(|((edge, connector), cf)| {
            linked_to_edge(connector, edge, cf.tunnel_port)
                || (connector.links.iter().any(|link| link.to == edge.name)
                    && cf.connector_address(&edge.incoming).is_some())
        }),
        "ingress_token_set":edge.is_some_and(|edge| secret_reference_in(node, edge, INGRESS_TOKEN).is_some()),
        "api_token_set":edge.is_some_and(|edge| secret_reference_in(node, edge, ACME_TOKEN).is_some()),
        "tunnel_token_set":connector.is_some_and(|connector| secret_reference_in(node, connector, TUNNEL_TOKEN).is_some()),
        "pending_dns_removals":pending_dns_removals(record),
    });
    if let Some(cf) = cf {
        answer["account_id"] = json!(cf.account_id);
        answer["tunnel_id"] = json!(cf.tunnel_id);
        answer["connector"] = json!(cf.tunnel_service);
        answer["internal_port"] = json!(cf.tunnel_port);
        answer["connector_state"] =
            json!(connector.map_or("missing", |connector| service_state(read, connector)));
    }
    answer
}

fn pending_dns_removals(record: &EdgeRecord) -> BTreeSet<&str> {
    record
        .cloudflare_removals
        .iter()
        .chain(record.group_cloudflare_removals.values().flatten())
        .map(String::as_str)
        .collect()
}

fn missing_secrets(
    node: &NodeConfig,
    edge: &ServiceConfig,
    record: &EdgeRecord,
    records: &[(Entry, ServiceConfig)],
) -> Vec<Value> {
    let mut missing = Vec::new();
    let mut need = |service: &ServiceConfig, env: &str| {
        if secret_reference_in(node, service, env).is_none() {
            missing.push(json!({"service":service.name, "env":env}));
        }
    };
    let routes = &record.routes;
    if routes.iter().all(|route| route.certificate.is_none())
        || routes.iter().any(|route| record.by_dns(route))
    {
        need(edge, ACME_TOKEN);
    }
    if record.tailnet().is_some() {
        need(edge, TS_AUTHKEY);
    }
    if let Some(cf) = &record.cloudflare {
        if secret_reference_in(node, edge, ACME_TOKEN).is_none() {
            need(edge, INGRESS_TOKEN);
        }
        if let Some(connector) = named(records, &cf.tunnel_service) {
            need(connector, TUNNEL_TOKEN);
        }
    }
    missing
}

fn legacy_warnings(node: &NodeConfig, records: &[(Entry, ServiceConfig)]) -> Vec<Value> {
    let mut warnings = Vec::new();
    for (_, service) in records {
        match crate::reach::kind(node, service).as_deref() {
            Some("tailscale") => {
                warnings.push(json!({"code":"standalone_tailscale", "service":service.name}))
            }
            Some("cloudflare") => {
                for link in &service.links {
                    if named(records, &link.to).is_some_and(|target| target.edge.is_none()) {
                        warnings.push(json!({"code":"direct_tunnel_link", "service":service.name, "target":link.to}));
                    }
                }
            }
            _ => {}
        }
    }
    warnings
}

fn reloaded(applied: &Result<Applied, String>) -> bool {
    applied.as_ref().is_ok_and(|applied| applied.reloaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloudflare_api::tests::{TEST_SECRET, ok, run_against_mock};
    use arca_approval::{ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier, SshSigVerifier};
    use arca_incus::{FakeIncus, FakeState, exec::ExecCommand, fake::ExecScript};
    use arca_kernel::identity::NodeKey;
    use arca_netproject::PROJECT;
    use arca_providers::incus::{Family, IncusProvider};
    use arca_reconcile::PluginSet;
    use reqwest::{Method, StatusCode};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::{fs, os::unix::fs::PermissionsExt};

    const ACCOUNT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TUNNEL: &str = "01234567-89ab-cdef-0123-456789abcdef";
    const ZONE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const DNS: &str = "cccccccccccccccccccccccccccccccc";
    const NOW: u64 = 1_793_361_600_000;

    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Rig {
        fake: FakeIncus,
        kernel: Arc<Mutex<Kernel>>,
        handlers: BTreeMap<&'static str, Arc<dyn ToolHandler>>,
        watcher: ServiceHandler,
        clock: Arc<AtomicU64>,
        dir: Scratch,
    }

    fn rig() -> Rig {
        rig_with(json!({}))
    }

    fn rig_with(extra: Value) -> Rig {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "arca-ingress-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let scratch = Scratch(dir.clone());
        let state = FakeState {
            server: json!({}),
            projects: vec![],
            instances: vec![json!({
                "name":"backend", "project":"other", "type":"container", "status":"Running", "config":{},
                "devices":{"eth0":{"type":"nic", "network":"br1", "ipv4.address":"203.0.113.18"}},
            })],
            networks: vec![],
            pools: vec![(
                "pool1".into(),
                json!({"name":"pool1", "driver":"dir", "config":{}}),
            )],
        };
        let fake = FakeIncus::start(&dir, state).unwrap();
        fake.add_profile("default", json!({
            "name":"default", "config":{}, "devices":{"root":{"type":"disk","pool":"pool1","path":"/"}}
        }));
        let mut settings = json!({
            "stateDir":dir,
            "incus":{"socket":fake.socket()},
            "listen":{"unix":dir.join("arca.sock")},
            "tokens":{"hashDir":dir.join("tokens")},
            "kernel":{
                "projects":[PROJECT], "droiddProjects":["other"], "serviceCidr":"192.0.2.0/24",
            },
            "runners": {"pools": [{
                "name":"workspaces", "binding":"test", "launcher":"firecracker",
                "budget":{"cpu":2,"memory":"2GiB"},
                "classes":[{"labels":["test"],"cpu":2,"memory":"2GiB","max":1}],
                "firecracker":{"kernel":"vmlinux","rootfs":"runner.ext4","subnet":"192.0.2.0/28",
                    "helper":["sh","-c",r#"
                            case "$2 $3" in
                                'workspace inspect')
                                    running=true
                                    if [ -e "$1/stopped-$4" ]; then running=false; fi
                                    printf '{"root":"/fake","running":%s}' "$running";;
                                'workspace network')
                                    [ ! -e "$1/refuse-network" ] || exit 1
                                    printf '%s\n' "$5" >> "$1/network-$4";;
                                *) exit 1;;
                            esac
                        "#,"helper",dir]
                }
            }]},
        });
        settings
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let node = Arc::new(serde_json::from_value::<NodeConfig>(settings).unwrap());
        let templates = dir.join("templates");
        fs::create_dir(&templates).unwrap();
        for (name, content) in [
            (
                "arca-edge.sh",
                include_str!("../../../templates/arca-edge.sh"),
            ),
            (
                "cloudflare-tunnel.json",
                include_str!("../../../templates/cloudflare-tunnel.json"),
            ),
        ] {
            fs::write(templates.join(name), content).unwrap();
        }
        // Seed an edge without a host binding. This test exercises the Cloudflare reconciliation of an existing edge.
        let mut edge: Value =
            serde_json::from_str(include_str!("../../../templates/arca-edge.json")).unwrap();
        edge.as_object_mut().unwrap().remove("privatePort");
        fs::write(templates.join("arca-edge.json"), edge.to_string()).unwrap();
        let mut plugins = PluginSet::new();
        plugins.add::<arca_netproject::NetProject>().unwrap();
        plugins.add::<service::Service>().unwrap();
        plugins.add::<crate::group::Group>().unwrap();
        let verifier = ApprovalVerifier::new(
            "node".into(),
            OwnerKeys::new(
                SshSigVerifier::new(vec![]),
                PasskeyVerifier::refusing(arca_approval::ApprovalRefusal::NoVerifier),
            ),
            FileNonces::open(&dir.join("nonces")).unwrap(),
        );
        let socket = fake.socket().to_path_buf();
        let secrets = dir.join("secrets");
        let kernel = Kernel::open(
            &dir,
            NodeKey::load_or_create(&dir.join("key")).unwrap(),
            plugins,
            verifier,
            "node".into(),
            None,
            move |retained| {
                Ok(Box::new(
                    IncusProvider::new(
                        socket,
                        Family {
                            projects: vec![PROJECT.into()],
                            scratch: false,
                            droidd_projects: vec!["other".into()],
                            reserved_cidrs: vec![],
                        },
                        secrets,
                        retained,
                    )
                    .unwrap(),
                ))
            },
            NOW,
        )
        .unwrap();
        let kernel = Arc::new(Mutex::new(kernel));
        let clock = Arc::new(AtomicU64::new(NOW));
        let functions = Arc::new(
            crate::function_run::FunctionRunner::new(kernel.clone(), node.clone(), {
                let time = clock.clone();
                Arc::new(move || time.load(Ordering::Relaxed))
            })
            .unwrap(),
        );
        let service_list = service_handlers_with(
            kernel.clone(),
            {
                let time = clock.clone();
                Arc::new(move || time.load(Ordering::Relaxed))
            },
            node.clone(),
            Some(functions),
        );
        let watcher = service_routes::certificate_watcher(&service_list);
        let plan_list = plan_handlers_served(
            kernel.clone(),
            {
                let time = clock.clone();
                Arc::new(move || time.load(Ordering::Relaxed))
            },
            None,
            None,
            None,
            None,
            ActionSlot::default(),
            Some(node),
        );
        Rig {
            fake,
            kernel,
            handlers: service_list.into_iter().chain(plan_list).collect(),
            watcher,
            clock,
            dir: scratch,
        }
    }

    impl Rig {
        fn call(&self, verb: &str, args: Value) -> Value {
            let caller = Caller {
                token_id: "doctor".into(),
                scope: Scope::Doctor,
                tools: None,
                limits: Default::default(),
            };
            self.handlers[verb].call(args, &caller).unwrap()
        }

        fn propose(
            &self,
            action: &str,
            args: Value,
        ) -> (String, u64, Value, Vec<(String, String)>) {
            let caller = Caller {
                token_id: "viewer".into(),
                scope: Scope::Viewer,
                tools: None,
                limits: Default::default(),
            };
            let proposed = self.handlers["action_propose"]
                .call(json!({ "action": action, "args": args }), &caller)
                .unwrap();
            let id = proposed["id"].as_str().unwrap().to_string();
            let kernel = self.kernel.lock().unwrap();
            let record = kernel
                .action_proposals()
                .iter()
                .find(|proposal| proposal.id == id)
                .unwrap();
            let rows = record
                .details
                .iter()
                .map(|row| (row.label.clone(), row.value.clone()))
                .collect();
            (id, record.created_ms, record.args.clone(), rows)
        }

        fn approve_args(&self, action: &str, args: Value) -> Value {
            let (id, created_ms, mut prepared, _) = self.propose(action, args);
            let now = self.clock.load(Ordering::Relaxed);
            let approved = self
                .kernel
                .lock()
                .unwrap()
                .approve_action_in_terminal(&id, "admin", created_ms, now)
                .unwrap();
            prepared["approval"] = json!(approved.grant);
            prepared
        }

        fn tag(&self) -> String {
            self.kernel.lock().unwrap().node_id().to_hex()
        }

        fn configure(&self) {
            self.call(
                "service_create",
                json!({"name":"edge","template":"arca-edge","start":false}),
            );
            let setup = self.call(
                "ingress_setup",
                json!({
                    "tailnet_hostname":"edge","cloudflare":{"account_id":ACCOUNT,"tunnel_id":TUNNEL}
                }),
            );
            assert_eq!(setup["cloudflare"]["linked"], true);
        }

        /// Gives the edge of this rig the token of the DNS challenge, which Caddy needs for every site that gets its
        /// certificate that way. As a plain value it never stands in for the ingress token.
        fn with_dns_token(self) -> Self {
            let path = self.dir.0.join("templates/arca-edge.json");
            let mut edge: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            edge["env"][ACME_TOKEN] = json!("synthetic-credential");
            edge["secrets"]
                .as_array_mut()
                .unwrap()
                .retain(|key| key != ACME_TOKEN);
            fs::write(path, edge.to_string()).unwrap();
            self
        }

        fn set_token(&self) {
            self.call(
                "service_secret_set",
                json!({"name":"edge","key":INGRESS_TOKEN,"value":TEST_SECRET}),
            );
        }

        fn reload(&self) {
            self.fake
                .script_exec(ExecScript::new(ExecCommand::EdgeReload.argv(), 0, ""));
        }

        fn caddyfile(&self) -> String {
            self.fake
                .service_files()
                .values()
                .filter_map(|bytes| std::str::from_utf8(bytes).ok())
                .find(|text| text.starts_with("# Written by Arca from this node's routes"))
                .unwrap()
                .to_owned()
        }

        fn seed_group(&self, group: &str, coordinator: &str, peer: &str) -> Value {
            let mut app: Value =
                serde_json::from_str(include_str!("../../../templates/cloudflare-tunnel.json"))
                    .unwrap();
            app["name"] = json!("group-app");
            app["ports"] = json!([8080]);
            for field in ["connector", "env", "secrets"] {
                app.as_object_mut().unwrap().remove(field);
            }
            fs::write(self.dir.0.join("templates/group-app.json"), app.to_string()).unwrap();
            self.call(
                "service_create",
                json!({"name":"edge","template":"arca-edge","start":false}),
            );
            self.call(
                "service_create",
                json!({"name":"app","template":"group-app","start":false}),
            );
            self.call(
                "service_create",
                json!({"name":"group-tunnel","template":"cloudflare-tunnel","start":false}),
            );
            self.call("service_connect", json!({"from":"edge","to":"app"}));
            let node = self.tag();
            self.kernel
                .lock()
                .unwrap()
                .propose(
                    vec![crate::desired_store::EntryChange::Put(service_entry(
                        "group-blue",
                        "arca.group",
                        json!({
                            "id":group,"name":"blue","mode":"active","coordinator":coordinator,"generation":1,
                            "members":[{"node":node,"service":"app"},{"node":peer,"service":"app"}],
                            "rollout":{"order":[node,peer],"settleSeconds":1}
                        }),
                    ))],
                    NOW,
                )
                .unwrap();
            let args = json!({"hostname":"group.example.com","project":PROJECT,
                "instance":"app","port":8080,"reach":"public"});
            self.call("route_add", args.clone());
            args
        }
    }

    #[tokio::test]
    async fn ingress_sync_links_a_group_replica_and_selects_only_member_mesh_addresses() {
        let peer = "a".repeat(64);
        let other = "b".repeat(64);
        let group = format!("grp_{}", "c".repeat(32));
        let rig = rig_with(json!({
            "groupTunnels":[{"group":"blue","accountId":ACCOUNT,"tunnelId":TUNNEL,
                "tunnelService":"group-tunnel","tunnelPort":9080,"owner":false,"originHost":"edge"}],
            "fabric":{
                "storage":{"address":"203.0.113.1/32","privateKeyFile":std::env::temp_dir().join("arca-fabric-storage.key")},
                "mesh":{"address":"192.0.2.230/32","privateKeyFile":std::env::temp_dir().join("arca-fabric-mesh.key"),"peers":[
                    {"name":peer,"publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                        "endpoint":"203.0.113.2:51821","allowedIps":["198.51.100.84/32"]},
                    {"name":other,"publicKey":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                        "endpoint":"203.0.113.3:51821","allowedIps":["198.51.100.85/32"]}
                ]}
            }
        }))
        .with_dns_token();
        let requests = run_against_mock([], move || {
            rig.seed_group(&group, &peer, &peer);
            let synced = rig.call("ingress_sync", json!({}));
            assert_eq!(synced["cloudflare_synced"], true, "{synced}");
            let (_, edge) = edge_of(rig.kernel.lock().unwrap().entries()).unwrap();
            let record = edge.edge.unwrap();
            assert_eq!(record.group_tunnels[0].group, group);
            let app = record.find("group.example.com").unwrap();
            assert_eq!(app.group.as_deref(), Some(group.as_str()));
            assert_eq!(
                app.peer_upstreams,
                [route::PeerUpstream {
                    address: "198.51.100.84".parse().unwrap(),
                    port: 8080
                }]
            );
            assert!(
                record.group_tunnels[0]
                    .connector_address(&edge.incoming)
                    .is_some()
            );
        })
        .await;
        assert!(requests.is_empty());
    }

    #[tokio::test]
    async fn group_dns_removals_are_reported_and_retried_without_a_node_tunnel() {
        const HOST: &str = "group.example.com";
        let peer = "a".repeat(64);
        let group = format!("grp_{}", "c".repeat(32));
        let rig = rig_with(json!({
            "groupTunnels":[{"group":"blue","accountId":ACCOUNT,"tunnelId":TUNNEL,
                "tunnelService":"group-tunnel","tunnelPort":9080,"owner":true,"originHost":"edge"}]
        }))
        .with_dns_token();
        let fail = || (StatusCode::SERVICE_UNAVAILABLE, json!({}), Duration::ZERO);
        let responses = [fail(), fail(), fail(), fail()]
            .into_iter()
            .chain(dns_exchange(json!([{
                "id":DNS,"name":HOST,"type":"CNAME","comment":format!("arca-managed:group:{group}")
            }])))
            .chain([ok(json!({}))]);
        let requests = run_against_mock(responses, move || {
            let args = rig.seed_group(&group, &rig.tag(), &peer);
            let initial = rig.call("ingress_sync", json!({}));
            assert_eq!(initial["cloudflare_synced"], false, "{initial}");
            rig.set_token();

            let remove = || rig.call("route_remove", json!({"hostname":HOST}));
            let status = || rig.call("ingress_status", json!({}));
            let removed = remove();
            assert_eq!(removed["removed"], true, "{removed}");
            assert_eq!(removed["cloudflareSynced"], false, "{removed}");
            assert_eq!(
                status()["cloudflare"]["pending_dns_removals"],
                json!([HOST])
            );
            let failed_sync = rig.call("ingress_sync", json!({}));
            assert_eq!(failed_sync["cloudflare_synced"], false, "{failed_sync}");
            assert_eq!(failed_sync["pending_dns_removals"], json!([HOST]));

            let added = rig.call("route_add", args);
            assert_eq!(added["cloudflareSynced"], false, "{added}");
            let (_, edge) = edge_of(rig.kernel.lock().unwrap().entries()).unwrap();
            let record = edge.edge.unwrap();
            assert!(record.cloudflare.is_none());
            assert!(!record.group_cloudflare_removals.contains_key(&group));

            assert_eq!(remove()["cloudflareSynced"], false);
            let retried = remove();
            assert_eq!(retried["removed"], false, "{retried}");
            assert_eq!(retried["cloudflareSynced"], true, "{retried}");
            assert_eq!(status()["cloudflare"]["pending_dns_removals"], json!([]));
        })
        .await;
        assert_eq!(requests[8].0, Method::DELETE);
        assert_eq!(requests[8].1, format!("/zones/{ZONE}/dns_records/{DNS}"));
    }

    #[tokio::test]
    async fn sync_retries_managed_dns_and_reconciles_only_public_routes() {
        let rig = rig().with_dns_token();
        let tag = rig.tag();
        let responses = [
            (StatusCode::SERVICE_UNAVAILABLE, json!({}), Duration::ZERO),
            ok(json!({})), // replace tunnel ingress on retry
            ok(json!([])), // no zone called retired.example.com
            ok(json!([{"name":"example.com","id":ZONE}])),
            ok(
                json!([{"id":DNS,"name":"retired.example.com","type":"CNAME","comment":format!("arca-managed:{tag}")}]),
            ),
            ok(json!({})), // delete retired DNS
            ok(json!([])), // no zone called public.example.com
            ok(json!([])), // no DNS record for public.example.com
            ok(json!({})), // create public DNS
        ];
        let received = run_against_mock(responses, move || {
            let call = |verb, args| rig.call(verb, args);
            rig.configure();
            for (hostname, reach) in [
                ("public.example.com", "public"), ("retired.example.com", "public"),
                ("tailnet.example.com", "tailnet"), ("lan.example.com", "lan"),
                ("private.example.com", "private"),
            ] {
                call("route_add", json!({
                    "hostname":hostname, "reach":reach, "instance":"backend", "project":"other", "port":8000
                }));
            }
            let removed = call("route_remove", json!({"hostname":"retired.example.com"}));
            assert_eq!(removed["cloudflareSynced"], false);
            rig.set_token();

            rig.fake.set_instance_status(PROJECT, "edge", "Running");
            rig.fake.set_instance_device("other", "backend", "eth0", json!({
                "type":"nic","network":"br1","ipv4.address":"203.0.113.46",
            }));
            let sync = || {
                rig.reload();
                call("ingress_sync", json!({}))
            };
            let failed = sync();
            assert_eq!(failed["routes_updated"], 4);
            assert_eq!(failed["caddy_reloaded"], true);
            assert_eq!(failed["cloudflare_synced"], false);
            assert_eq!(failed["pending_dns_removals"], json!(["retired.example.com"]));
            let retried = sync();
            assert_eq!(retried["routes_updated"], 0);
            assert_eq!(retried["caddy_reloaded"], true);
            assert_eq!(retried["cloudflare_synced"], true);
            assert_eq!(retried["pending_dns_removals"], json!([]));
            let status = call("ingress_status", json!({}));
            assert_eq!(status["cloudflare"]["pending_dns_removals"], json!([]));
            assert_eq!(status["routes"]["public"]["routes"][0]["address"], "203.0.113.46");
            let file = &rig.fake.service_files()[&format!("{PROJECT}/edge:/data/Caddyfile")];
            let caddy = std::str::from_utf8(file).unwrap();
            assert_eq!(caddy.matches("reverse_proxy 203.0.113.46:8000").count(), 4);
        }).await;

        assert_eq!(received[0], received[1]);
        assert_eq!(received[1].0, Method::PUT);
        let ingress = received[1].2["config"]["ingress"].as_array().unwrap();
        assert_eq!(ingress.len(), 2);
        assert_eq!(ingress[0]["hostname"], "public.example.com");
        assert!(ingress[0]["service"].as_str().unwrap().ends_with(":8080"));
        assert_eq!(ingress[1]["service"], "http_status:404");
        assert_eq!(received[5].0, Method::DELETE);
        assert!(received[5].1.ends_with(DNS));
        assert_eq!(received[8].0, Method::POST);
        assert_eq!(received[8].2["name"], "public.example.com");
        for (_, path, body) in received {
            for ignored in [
                "tailnet.example.com",
                "lan.example.com",
                "private.example.com",
            ] {
                assert!(!path.contains(ignored) && !body.to_string().contains(ignored));
            }
        }
    }
    fn dns_exchange(records: Value) -> [crate::cloudflare_api::tests::Response; 4] {
        [
            ok(json!({})),
            ok(json!([])),
            ok(json!([{"name":"example.com","id":ZONE}])),
            ok(records),
        ]
    }

    fn public_route(hostname: &str) -> Value {
        json!({
            "hostname":hostname,"reach":"public","instance":"backend","project":"other","port":8080
        })
    }

    #[tokio::test]
    async fn public_apex_route_creates_keeps_and_removes_its_cname_without_adopting() {
        const APEX: &str = "example.com";
        let rig = rig();
        let managed = json!({
            "type":"CNAME", "name":APEX, "content":format!("{TUNNEL}.cfargotunnel.com"),
            "proxied":true, "ttl":1, "comment":format!("arca-managed:{}", rig.tag()),
        });
        let mut held = managed.clone();
        held["id"] = json!(DNS);
        let mut unmanaged = held.clone();
        unmanaged.as_object_mut().unwrap().remove("comment");
        let exchange = |records| {
            [
                ok(json!({})),
                ok(json!([{"name":APEX,"id":ZONE}])),
                ok(records),
            ]
        };
        let responses = exchange(json!([]))
            .into_iter()
            .chain([ok(json!({}))])
            .chain(exchange(json!([held])))
            .chain(exchange(json!([held])))
            .chain([ok(json!({}))])
            .chain(exchange(json!([unmanaged])));
        let received = run_against_mock(responses, move || {
            rig.configure();
            rig.set_token();
            let mut args = public_route(APEX);
            let created = rig.call("route_add", args.clone());
            assert_eq!(created["cloudflareSynced"], true, "{created}");
            let kept = rig.call("route_add", args.clone());
            assert_eq!(kept["cloudflareSynced"], true, "{kept}");
            let removed = rig.call("route_remove", json!({"hostname":APEX}));
            assert_eq!(removed["removed"], true);
            assert_eq!(removed["cloudflareSynced"], true, "{removed}");
            let status = rig.call("ingress_status", json!({}));
            assert_eq!(status["cloudflare"]["pending_dns_removals"], json!([]));

            args["adopt_unmanaged_dns"] = json!(true);
            let refused = rig.call("route_add", args);
            assert_eq!(refused["cloudflareSynced"], false);
            assert!(
                refused["cloudflareNote"]
                    .as_str()
                    .unwrap()
                    .contains("unmanaged_dns_record")
            );
        })
        .await;
        let dns_mutations: Vec<_> = received
            .into_iter()
            .filter(|(method, path, _)| *method != Method::GET && path.contains("/dns_records"))
            .collect();
        assert_eq!(
            dns_mutations,
            [
                (Method::POST, format!("/zones/{ZONE}/dns_records"), managed),
                (
                    Method::DELETE,
                    format!("/zones/{ZONE}/dns_records/{DNS}"),
                    Value::Null,
                ),
            ]
        );
    }

    #[tokio::test]
    async fn route_add_requires_opt_in_to_adopt_an_exact_cname() {
        const HOST: &str = "app.example.com";
        let rig = rig();
        let tag = rig.tag();
        let target = format!("{TUNNEL}.cfargotunnel.com");
        let records = json!([
            {"id":DNS,"name":HOST,"type":"CNAME","content":target,"proxied":true,"ttl":1},
            {"id":"d".repeat(32),"name":"unrelated.example.com","type":"CNAME"}
        ]);
        let responses = dns_exchange(records.clone())
            .into_iter()
            .chain(dns_exchange(records))
            .chain([ok(json!({}))])
            .chain(["A", "MX", "TXT"].into_iter().flat_map(|record_type| {
                dns_exchange(json!([{"id":DNS,"name":HOST,"type":record_type}]))
            }));
        let received = run_against_mock(responses, move || {
            rig.configure();
            rig.set_token();
            let mut args = public_route(HOST);
            let refused = rig.call("route_add", args.clone());
            assert_eq!(refused["cloudflareSynced"], false);
            assert!(
                refused["cloudflareNote"]
                    .as_str()
                    .unwrap()
                    .contains("unmanaged_dns_record")
            );
            args["adopt_unmanaged_dns"] = json!(true);
            let adopted = rig.call("route_add", args.clone());
            assert_eq!(adopted["cloudflareSynced"], true);
            for _ in ["A", "MX", "TXT"] {
                let refused = rig.call("route_add", args.clone());
                assert_eq!(refused["cloudflareSynced"], false);
                assert!(
                    refused["cloudflareNote"]
                        .as_str()
                        .unwrap()
                        .contains("unmanaged_dns_record")
                );
            }
            let kernel = rig.kernel.lock().unwrap();
            let (_, edge) = edge_of(kernel.entries()).unwrap();
            assert!(!json!(edge.edge).to_string().contains("adopt"));
        })
        .await;
        let mutations: Vec<_> = received
            .iter()
            .filter(|(_, path, _)| path.contains("/dns_records/"))
            .collect();
        assert_eq!(
            mutations,
            [&(
                Method::PUT,
                format!("/zones/{ZONE}/dns_records/{DNS}"),
                json!({"type":"CNAME","name":HOST,"content":target,"proxied":true,"ttl":1,
                   "comment":format!("arca-managed:{tag}")}),
            )]
        );
    }

    #[tokio::test]
    async fn ingress_sync_adopts_only_listed_public_routes_and_does_not_keep_the_opt_in() {
        const FIRST: &str = "first.example.com";
        const LAST: &str = "last.example.com";
        let rig = rig().with_dns_token();
        let tag = rig.tag();
        let first = json!([{"id":DNS,"name":FIRST,"type":"CNAME"}]);
        let last = json!([{"id":"d".repeat(32),"name":LAST,"type":"CNAME"}]);
        let responses = dns_exchange(first.clone())
            .into_iter()
            .chain([ok(json!({})), ok(json!([])), ok(last.clone())])
            // Simulate the ownership comment being removed again after the first sync.
            .chain(dns_exchange(first))
            .chain([ok(json!([])), ok(last)]);
        let received = run_against_mock(responses, move || {
            rig.configure();
            for hostname in [FIRST, LAST] {
                rig.call("route_add", public_route(hostname));
            }
            let mut private = public_route("private.example.com");
            private["reach"] = json!("private");
            rig.call("route_add", private.clone());
            rig.set_token();
            let caller = Caller {
                token_id: "doctor".into(),
                scope: Scope::Doctor,
                tools: None,
                limits: Default::default(),
            };
            for host in [
                "private.example.com",
                "missing.example.com",
                "*.example.com",
            ] {
                assert!(matches!(
                    rig.handlers["ingress_sync"].call(json!({"adopt_hostnames":[host]}), &caller),
                    Err(CallError::Invalid(_))
                ));
            }
            private["adopt_unmanaged_dns"] = json!(true);
            assert!(matches!(
                rig.handlers["route_add"].call(private, &caller),
                Err(CallError::Invalid(_))
            ));

            let sync = rig.call(
                "ingress_sync",
                json!({"adopt_hostnames":[FIRST.to_ascii_uppercase()]}),
            );
            assert_eq!(sync["cloudflare_synced"], false);
            assert!(sync["cloudflare_note"].as_str().unwrap().contains(LAST));
            let retry = rig.call("ingress_sync", json!({}));
            assert_eq!(retry["cloudflare_synced"], false);
            assert!(
                retry["cloudflare_note"]
                    .as_str()
                    .unwrap()
                    .contains("unmanaged_dns_record")
            );
        })
        .await;
        let mutations: Vec<_> = received
            .iter()
            .filter(|(method, path, _)| *method != Method::GET && path.contains("/dns_records"))
            .collect();
        assert_eq!(mutations.len(), 1);
        assert_eq!(mutations[0].1, format!("/zones/{ZONE}/dns_records/{DNS}"));
        assert_eq!(mutations[0].2["name"], FIRST);
        assert_eq!(mutations[0].2["comment"], format!("arca-managed:{tag}"));
    }

    fn seed_workit(rig: &Rig, name: &str, digit: &str, port: u16) -> service::Template {
        let templates = rig.dir.0.join("templates");
        fs::write(
            templates.join("workit.json"),
            include_str!("../../../templates/workit.json"),
        )
        .unwrap();
        let content = service::load_template_content(&templates, "workit").unwrap();
        let app = content.workload_app(&content.template).unwrap();
        let id = service::entry_id(None, name);
        let record = json!({
            "id":format!("svc_{}", digit.repeat(32)),"name":name,"instance":name,"template":"workit",
            "project":PROJECT,"runtime":"firecracker","start":true,"ipv4":"","pool":"",
            "created":NOW,"source":null,"ports":[port],"bridge":"","gateway":"",
            "health":content.template.health,"data":content.template.data,"workloadApp":app
        });
        let outcomes = rig
            .kernel
            .lock()
            .unwrap()
            .propose(
                vec![crate::desired_store::EntryChange::Put(service_entry(
                    &id,
                    "arca.service",
                    record,
                ))],
                NOW,
            )
            .unwrap();
        assert!(
            !service_wiring::failed_for(&outcomes, &[&id]),
            "Firecracker record must reconcile without Incus"
        );
        content.template
    }

    #[test]
    fn a_firecracker_record_reconciles_without_an_incus_instance() {
        let rig = rig();
        let before = rig.fake.service_requests().len();
        seed_workit(&rig, "workit", "1", 8080);
        assert_eq!(rig.fake.service_requests().len(), before);
    }

    struct WorkitHttpFixture(std::net::IpAddr);

    impl arca_router::Activator for WorkitHttpFixture {
        fn activate<'a>(
            &'a self,
            _: &'a arca_router::RouteEntry,
            _: tokio::time::Instant,
        ) -> arca_router::Operation<'a, arca_router::Instance> {
            Box::pin(async { Ok(arca_router::Instance::App(self.0)) })
        }

        fn drain_and_release<'a>(
            &'a self,
            _: &'a arca_router::RouteEntry,
            _: &'a arca_router::Instance,
            _: bool,
        ) -> arca_router::Operation<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    fn setup_workit_edge(rig: &Rig) -> (arca_router::Router, std::net::IpAddr) {
        use crate::workloads::Workloads;
        use arca_mvm_engine::{
            api::WorkloadRole,
            fake::FakeHelper,
            workload::{Pool, Settings},
        };
        rig.call(
            "service_create",
            json!({"name":"edge","template":"arca-edge","start":false}),
        );
        let edge = edge_of(rig.kernel.lock().unwrap().entries()).unwrap().1;
        let peer = edge.ipv4.parse().unwrap();
        let pool_settings: Settings = serde_json::from_value(json!({
            "subnet":"10.218.0.0/28","uidRange":21,"dns":["192.0.2.53"],"egress":["192.0.2.53"],
            "kernel":"vmlinux","supervisor":"workload.ext4","scratch":"empty.ext4","helper":["true"],"maxInstances":2
        })).unwrap();
        let pool = Arc::new(
            Pool::new(
                "apps".into(),
                pool_settings,
                WorkloadRole::App,
                Arc::new(FakeHelper::new(&rig.dir.0)),
            )
            .unwrap(),
        );
        let router = arca_router::Router::new(Arc::new(WorkitHttpFixture(
            std::net::Ipv4Addr::LOCALHOST.into(),
        )))
        .with_edge_peers([peer].into());
        let node = Workloads::with_test_router(
            &rig.kernel,
            pool,
            "192.0.2.1:8088".parse().unwrap(),
            router.clone(),
            rig.dir.0.clone(),
        );
        rig.kernel.lock().unwrap().workloads = Some(node);
        rig.fake.set_instance_status(PROJECT, "edge", "Running");
        (router, peer)
    }

    #[tokio::test]
    async fn public_workload_route_writes_caddy_and_forwards_https_until_both_routes_are_removed() {
        use axum::{
            body::Body,
            http::{HeaderMap, Request},
        };
        const HOST: &str = "workit.automagik.si";
        let rig = rig().with_dns_token();
        let (router, peer) = setup_workit_edge(&rig);
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = backend.local_addr().unwrap();
        let http = tokio::spawn(async move {
            let app = axum::Router::new().fallback(|headers: HeaderMap| async move {
                format!(
                    "{}|{}|{}",
                    headers["host"].to_str().unwrap(),
                    headers["x-forwarded-proto"].to_str().unwrap(),
                    headers["x-forwarded-for"].to_str().unwrap()
                )
            });
            axum::serve(backend, app).await.unwrap();
        });
        let template = seed_workit(&rig, "workit", "1", local.port());
        seed_workit(&rig, "other-workload", "2", local.port());
        for key in &template.secrets {
            let value = "a".repeat(64);
            let reply = rig.call(
                "service_secret_set",
                json!({"name":"workit","key":key,"value":value}),
            );
            assert_eq!(reply, json!({"ok":true}));
            let path =
                service::secret_file(&rig.dir.0.join("secrets"), "service-workit", key).unwrap();
            assert_eq!(fs::read_to_string(path).unwrap(), value);
        }

        let route = json!({"hostname":HOST,"instance":"workit","port":local.port(),"reach":"public","pathPrefix":"/mcp"});
        rig.reload();
        let added = rig.call("route_add", route.clone());
        assert_eq!(added["url"], format!("https://{HOST}/mcp"));
        assert_eq!(added["reloaded"], true, "{added}");
        let rendered = rig.caddyfile();
        assert!(rendered.contains(&format!("{HOST} {{")));
        assert!(rendered.contains("reverse_proxy 192.0.2.1:8088 {"));
        assert!(rendered.contains("header_up Host {hostport}"));
        assert!(rendered.contains("header_up X-Forwarded-Proto https"));
        let edge = edge_of(rig.kernel.lock().unwrap().entries()).unwrap().1;
        let acl = service::egress(&edge, &json!([]));
        assert!(acl.iter().any(|rule| rule["action"] == "allow"
            && rule["destination"] == "192.0.2.1/32"
            && rule["protocol"] == "tcp"
            && rule["destination_port"] == "8088"));
        assert!(acl.iter().any(|rule| rule["action"] == "reject"
            && rule["destination"] == "192.0.2.1/32"
            && rule["protocol"] == "tcp"
            && rule["destination_port"] == "1-8087,8089-65535"));
        let listed = rig.call("route_list", json!({}));
        let rows = listed["routes"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["runtime"], "firecracker");

        let request = || {
            Request::builder()
                .uri("/mcp")
                .header("host", format!("{HOST}:443"))
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-for", "198.51.100.17")
                .body(Body::empty())
                .unwrap()
        };
        let reply = router.handle(request(), peer).await;
        assert_eq!(reply.status(), 200);
        let body = axum::body::to_bytes(reply.into_body(), 1024).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            format!("{HOST}:443|https|198.51.100.17, {peer}")
        );
        assert_eq!(
            router
                .handle(request(), "127.0.0.1".parse().unwrap())
                .await
                .status(),
            403
        );

        let caller = Caller {
            token_id: "doctor".into(),
            scope: Scope::Doctor,
            tools: None,
            limits: Default::default(),
        };
        for (instance, project) in [("other-workload", PROJECT), ("backend", "other")] {
            let mut collision = route.clone();
            collision["instance"] = json!(instance);
            collision["project"] = json!(project);
            collision.as_object_mut().unwrap().remove("pathPrefix");
            assert!(rig.handlers["route_add"].call(collision, &caller).is_err());
        }
        rig.reload();
        let same = rig.call("route_add", route);
        assert_eq!(same["reloaded"], true, "{same}");

        rig.reload();
        let removed = rig.call("route_remove", json!({"hostname":HOST}));
        assert_eq!(removed["removed"], true);
        assert_eq!(removed["reloaded"], true, "{removed}");
        assert!(!rig.caddyfile().contains(HOST));
        assert!(
            rig.call("route_list", json!({}))["routes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(router.handle(request(), peer).await.status(), 404);
        http.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_remove_clears_a_public_firecracker_route_from_caddy_acl_and_router() {
        use crate::action_proposal::ActionKind;
        use arca_incus::{IncusRead, UnixIncus};
        use axum::{body::Body, http::Request};

        const HOST: &str = "workit.example.com";
        let rig = rig().with_dns_token();
        let (router, peer) = setup_workit_edge(&rig);
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let http = tokio::spawn(async move {
            let app = axum::Router::new().fallback(|| async { "running" });
            axum::serve(backend, app).await.unwrap();
        });
        seed_workit(&rig, "workit", "1", port);
        rig.reload();
        let added = rig.call(
            "route_add",
            json!({"hostname":HOST,"instance":"workit","port":port,"reach":"public"}),
        );
        assert_eq!(added["reloaded"], true, "{added}");
        let request = || {
            Request::builder()
                .header("host", HOST)
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(router.handle(request(), peer).await.status(), 200);
        assert!(rig.caddyfile().contains(HOST));

        let incus = UnixIncus::new(rig.fake.socket().to_path_buf());
        let acl_name = service::acl_name(PROJECT, "edge");
        let egress = || {
            incus
                .get(&format!("/1.0/network-acls/{acl_name}?project=default"))
                .unwrap()["egress"]
                .as_array()
                .unwrap()
                .clone()
        };
        let opens_router = |rule: &Value| {
            rule["action"] == "allow"
                && rule["destination"] == "192.0.2.1/32"
                && rule["protocol"] == "tcp"
                && rule["destination_port"] == "8088"
        };
        assert!(egress().iter().any(opens_router));

        let mut args = json!({"name":"workit"});
        let approved = {
            let mut kernel = rig.kernel.lock().unwrap();
            let proposal = kernel
                .propose_action(ActionKind::ServiceRemove, args.clone(), NOW, None)
                .unwrap();
            kernel
                .approve_action_in_terminal(&proposal.id, "test-admin", proposal.created_ms, NOW)
                .unwrap()
        };
        args["approval"] = json!(approved.grant);
        rig.reload();
        let removed = tokio::task::block_in_place(|| rig.call("service_remove", args));
        assert_eq!(removed["removed"], true);
        assert!(!rig.caddyfile().contains(HOST));
        let rules = egress();
        assert!(!rules.iter().any(opens_router));
        assert!(rules.iter().any(|rule| {
            rule["action"] == "reject"
                && rule["destination"]
                    .as_str()
                    .unwrap()
                    .split(',')
                    .any(|address| address == "192.0.2.1/32")
        }));
        assert_eq!(router.handle(request(), peer).await.status(), 404);
        http.abort();
    }

    #[tokio::test]
    async fn firecracker_route_cannot_take_a_hostname_already_routed_to_incus() {
        const HOST: &str = "shared.example.com";
        let rig = rig().with_dns_token();
        let (_router, _) = setup_workit_edge(&rig);
        seed_workit(&rig, "workit", "1", 8080);
        rig.reload();
        let incus = rig.call("route_add", public_route(HOST));
        assert_eq!(incus["reloaded"], true, "{incus}");
        assert!(rig.caddyfile().contains("reverse_proxy 203.0.113.18:8080"));

        let caller = Caller {
            token_id: "doctor".into(),
            scope: Scope::Doctor,
            tools: None,
            limits: Default::default(),
        };
        let collision = rig.handlers["route_add"].call(
            json!({"hostname":HOST,"instance":"workit","port":8080,"reach":"public"}),
            &caller,
        );
        assert!(matches!(
            collision,
            Err(CallError::Refused { message, .. }) if message.contains("hostname is already routed")
        ));
        assert_eq!(
            rig.call("route_list", json!({}))["routes"][0]["instance"],
            "backend"
        );
    }

    /// The address every tenant's front has in these tests.
    const FRONT: &str = "192.0.2.27";

    fn workspace_record(
        tenant: &str,
        id: &str,
        ip: &str,
        block: &str,
    ) -> crate::desired_store::EntryChange {
        let config = json!({
            "id":id,"name":"workspace","template":"cloud-automagik-workspace",
            "instance":format!("workspace-{tenant}"),"project":format!("arcak-t-{tenant}"),
            "ipv4":ip,"gateway":"192.0.2.1","ports":[8080,8081],"created":NOW,
            "source":{},"pool":"pool1","bridge":"arcak-svcbr",
            "backend":{"type":"firecracker","rootfs":"workspace.ext4"},
            "tenant":{"id":tenant,"block":block,"front":FRONT},
        });
        crate::desired_store::EntryChange::Put(service_entry(
            &service::entry_id(Some(tenant), "workspace"),
            "arca.service",
            config,
        ))
    }

    #[tokio::test]
    async fn a_public_workspace_route_updates_only_its_firewall_and_preserves_the_legacy_front() {
        const HOST: &str = "workspace.example.com";
        const TENANT: &str = "abcdefgh";
        const OTHER_TENANT: &str = "ijklmnop";
        const ID: &str = "svc_11111111111111111111111111111111";
        const OTHER_ID: &str = "svc_22222222222222222222222222222222";
        const IP: &str = "192.0.2.32";
        const OTHER_IP: &str = "192.0.2.48";
        let rig = rig();
        let tag = rig.tag();
        let project = format!("arcak-t-{TENANT}");
        let instance = format!("workspace-{TENANT}");
        let managed = json!([{"id":DNS,"name":HOST,"type":"CNAME","proxied":true,"ttl":1,
            "content":format!("{TUNNEL}.cfargotunnel.com"),"comment":format!("arca-managed:{tag}")}]);
        let responses = dns_exchange(json!([]))
            .into_iter()
            .chain([ok(json!({}))])
            .chain(dns_exchange(managed.clone()))
            .chain(dns_exchange(managed.clone()))
            .chain(dns_exchange(managed))
            .chain([ok(json!({}))]);
        let received = run_against_mock(responses, move || {
            rig.configure();
            rig.set_token();
            let record = workspace_record;
            rig.kernel.lock().unwrap().propose(vec![
                record(TENANT, ID, IP, "192.0.2.32/28"),
                record(OTHER_TENANT, OTHER_ID, OTHER_IP, "192.0.2.48/28"),
            ], NOW).unwrap();
            let (edge, workspace, other_workspace) = {
                let kernel = rig.kernel.lock().unwrap();
                let workspace = crate::workspace::record(kernel.entries(), &project, &instance).unwrap();
                let other = crate::workspace::record(
                    kernel.entries(), &format!("arcak-t-{OTHER_TENANT}"), &format!("workspace-{OTHER_TENANT}"),
                ).unwrap();
                (edge_of(kernel.entries()).unwrap().1, workspace, other)
            };
            let base_policy = service::workspace_policy(&workspace, &json!({}), Some(&edge));
            let log = rig.dir.0.join(format!("network-{ID}"));
            let other_log = rig.dir.0.join(format!("network-{OTHER_ID}"));
            let network_log = || {
                fs::read_to_string(&log).unwrap().lines()
                    .map(|line| serde_json::from_str::<Value>(line).unwrap())
                    .collect::<Vec<_>>()
            };
            rig.fake.set_instance_status(PROJECT, "edge", "Running");
            let request = json!({
                "hostname":HOST,"reach":"public","instance":instance,"project":project,"port":8080
            });
            rig.reload();
            let added = rig.call("route_add", request.clone());
            assert_eq!(added["cloudflareSynced"], true);
            assert_eq!(added["reloaded"], true);
            assert_eq!(added["address"], IP);
            let rules = network_log();
            assert_eq!(rules.len(), 1);
            let expected = json!({
                "allow":true,"source":format!("{}/32", edge.ipv4),"destination":[format!("{IP}/32")],
                "protocol":"tcp","ports":["8080"],"front":true
            });
            assert_eq!(rules[0]["ingress"].as_array().unwrap().len(), 2);
            assert_eq!(rules[0]["ingress"][0]["source"], format!("{FRONT}/32"));
            assert_eq!(rules[0]["ingress"][0]["ports"], json!(["8080", "8081"]));
            assert_eq!(rules[0]["ingress"][1], expected);

            let edge = edge_of(rig.kernel.lock().unwrap().entries()).unwrap().1;
            let routed_policy = service::workspace_policy(&workspace, &json!({}), Some(&edge));
            assert_eq!(routed_policy.egress, base_policy.egress);
            assert!(routed_policy.egress.iter().any(|rule| {
                use arca_netproject::tenant::Purpose;
                !rule.allow && rule.purpose == Purpose::OutsideBlock
                    && rule.destination.iter().any(|range| range.starts_with(OTHER_IP))
            }));
            let other_rules = service::workspace_policy(&other_workspace, &json!({}), Some(&edge));
            assert_eq!(other_rules, service::workspace_policy(&other_workspace, &json!({}), None));
            assert_eq!(edge.edge.as_ref().unwrap().find(HOST).unwrap().workspace_id.as_deref(), Some(ID));
            let mut replacement = workspace.clone();
            replacement.id = Some(OTHER_ID.into());
            assert_eq!(
                service::workspace_policy(&replacement, &json!({}), Some(&edge)).ingress,
                base_policy.ingress
            );

            // Simulate a route recorded before the workspace acquired its current address.
            let mut stale = edge;
            stale.edge.as_mut().unwrap().routes[0].address = Ipv4Addr::new(192, 0, 2, 33);
            rig.kernel.lock().unwrap().propose(vec![
                crate::desired_store::EntryChange::Put(service_entry(
                    &stale.entry_id(), "arca.service", json!(stale),
                )),
            ], NOW).unwrap();
            rig.reload();
            let synced = rig.call("ingress_sync", json!({}));
            assert_eq!(synced["routes_skipped"], json!([]));
            assert_eq!(synced["routes_updated"], 1);
            assert_eq!(synced["caddy_reloaded"], true);
            assert_eq!(synced["cloudflare_synced"], true);
            let kept = &rig.fake.service_files()[&format!("{PROJECT}/edge:/data/Caddyfile")];
            assert!(std::str::from_utf8(kept).unwrap().contains(&format!("reverse_proxy {IP}:8080")));
            assert_eq!(network_log(), [rules[0].clone(), rules[0].clone()]);

            let stopped = rig.dir.0.join(format!("stopped-{ID}"));
            fs::write(&stopped, "").unwrap();
            rig.reload();
            let synced = rig.call("ingress_sync", json!({}));
            assert_eq!(synced["routes_skipped"], json!([{
                "project":project,"instance":instance,"reason":"stopped"
            }]));
            assert_eq!(synced["cloudflare_synced"], true);
            assert_eq!(network_log().len(), 2);
            fs::remove_file(stopped).unwrap();

            // A failed revocation keeps the route in desired state for a retry.
            let failure = rig.dir.0.join("refuse-network");
            fs::write(&failure, "").unwrap();
            let remove = json!({"hostname":HOST});
            let caller = Caller {
                token_id:"doctor".into(),scope:Scope::Doctor,tools:None,limits:Default::default(),
            };
            assert!(matches!(
                rig.handlers["route_remove"].call(remove.clone(), &caller),
                Err(CallError::Refused { .. })
            ));
            assert_eq!(rig.call("route_list", json!({}))["routes"][0]["hostname"], HOST);
            fs::remove_file(failure).unwrap();
            rig.reload();
            let removed = rig.call("route_remove", remove);
            assert_eq!(removed["removed"], true);
            assert_eq!(removed["cloudflareSynced"], true);
            let rules = network_log();
            assert_eq!(rules.len(), 3);
            assert_eq!(rules[2]["ingress"], json!([rules[0]["ingress"][0]]));
            assert_eq!(rules[2]["egress"], rules[0]["egress"]);
            assert!(!other_log.exists());
            assert!(!rig.fake.requests().iter().any(|req| req.path.contains(&format!("/instances/{instance}?"))));
        }).await;
        for index in [0, 5, 9] {
            let request = &received[index];
            let ingress = &request.2["config"]["ingress"];
            assert_eq!(request.0, Method::PUT, "{index}");
            assert_eq!(ingress[0]["hostname"], HOST);
            assert!(ingress[0]["service"].as_str().unwrap().ends_with(":8080"));
        }
        assert_eq!(
            received[13].2["config"]["ingress"],
            json!([{"service":"http_status:404"}])
        );
        assert_eq!(received[17].0, Method::DELETE);
    }

    /// Routes whose certificate the authority checks on port 443 ([`route::TLS_ALPN`]).
    mod own_certificates {
        use super::*;
        use crate::own_domain::tests::{Authority, Net, Server};
        use crate::route::PortCertificate;
        use service_routes::words;
        use std::net::SocketAddr;

        const HOST: &str = "www.example.com";
        const NODE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
        const TENANT: &str = "abcdefgh";
        const OTHER_TENANT: &str = "ijklmnop";
        const WAITS: &str = "www.example.com {\n\ttls internal\n";
        const ASKS: &str = "www.example.com {\n\ttls {\n\t\tissuer acme {\n\t\t\tdisable_http_challenge\n\t\t}\n\t}\n";

        /// A node whose running edge answers for its own address and, once the name points there, for the public one.
        struct Site {
            rig: Rig,
            net: Net,
            public: Authority,
            server: Server,
        }

        fn site(rig: Rig) -> Site {
            rig.fake.set_instance_status(PROJECT, "edge", "Running");
            rig.fake
                .set_last_used(PROJECT, "edge", "2026-10-30T12:00:00Z");
            let (net, public) = (Net::new(), Authority::new());
            let server = Server::new(Some(Authority::of_caddy().certificate(HOST)));
            let edge = edge_of(rig.kernel.lock().unwrap().entries()).unwrap().1;
            net.trust(&public);
            net.put(service_routes::edge_socket(&edge).unwrap(), &server);
            net.put(SocketAddr::from((NODE, 443)), &server);
            Site {
                rig,
                net,
                public,
                server,
            }
        }

        /// An edge with no tunnel and no Cloudflare token.
        fn plain() -> Rig {
            let rig = rig();
            rig.call(
                "service_create",
                json!({"name":"edge","template":"arca-edge","start":false}),
            );
            rig
        }

        /// The same with the token of the DNS challenge, so that it can serve the other kinds of route.
        fn plain_with_token() -> Rig {
            let rig = plain();
            set_dns_token(&rig);
            rig
        }

        fn set_dns_token(rig: &Rig) {
            rig.call(
                "service_secret_set",
                json!({"name":"edge","key":ACME_TOKEN,"value":TEST_SECRET}),
            );
        }

        /// The next reload ends with this exit code.
        fn reload_exits(rig: &Rig, code: i64) {
            rig.fake
                .script_exec(ExecScript::new(ExecCommand::EdgeReload.argv(), code, ""));
        }

        fn private_route(hostname: &str) -> Value {
            let mut args = public_route(hostname);
            args["reach"] = json!("private");
            args
        }

        fn own_route(hostname: &str) -> Value {
            let mut args = public_route(hostname);
            args["certificate"] = json!("tls-alpn");
            args
        }

        fn requested(loads: u8) -> PortCertificate {
            PortCertificate::Requested { since: NOW, loads }
        }

        impl Site {
            fn points_here(&self) {
                self.net.point(HOST, &[NODE.into()]);
            }

            fn edge_socket(&self) -> SocketAddr {
                let edge = edge_of(self.rig.kernel.lock().unwrap().entries())
                    .unwrap()
                    .1;
                service_routes::edge_socket(&edge).unwrap()
            }

            /// The certificate is there, and the node saw it.
            fn issued(&self) {
                self.asked();
                self.server.show(Some(self.public.certificate(HOST)));
                self.look();
                assert_eq!(self.certificate(), Some(PortCertificate::ISSUED));
            }

            fn certificate(&self) -> Option<PortCertificate> {
                let edge = edge_of(self.rig.kernel.lock().unwrap().entries())
                    .unwrap()
                    .1;
                edge.edge.unwrap().find(HOST).unwrap().certificate
            }

            fn refused(&self, args: Value) -> String {
                let before = json!(
                    edge_of(self.rig.kernel.lock().unwrap().entries())
                        .unwrap()
                        .1
                );
                let caller = Caller {
                    token_id: "doctor".into(),
                    scope: Scope::Doctor,
                    tools: None,
                    limits: Default::default(),
                };
                let error = self.rig.handlers["route_add"]
                    .call(args, &caller)
                    .unwrap_err();
                let after = json!(
                    edge_of(self.rig.kernel.lock().unwrap().entries())
                        .unwrap()
                        .1
                );
                assert_eq!(before, after);
                words(&error)
            }

            /// A route that Caddy is asking the authority for, after one load.
            fn asked(&self) {
                self.points_here();
                self.rig.reload();
                let added = self.rig.call("route_add", own_route(HOST));
                assert_eq!(added["certificateState"], "waiting", "{added}");
                let note = added["certificateNote"].as_str().unwrap();
                assert!(note.contains("within a minute"), "{note}");
                self.rig.reload();
                self.look();
                assert_eq!(self.certificate(), Some(requested(1)));
            }

            fn look(&self) {
                self.rig.watcher.look_at_certificates(true).unwrap();
            }
        }

        #[test]
        fn a_name_gets_its_certificate_once_its_dns_changes_with_nobody_at_the_node() {
            let site = site(plain());
            site.rig.reload();
            let added = site.rig.call("route_add", own_route(HOST));
            assert_eq!(added["certificate"], "tls-alpn");
            assert_eq!(added["certificateState"], "waiting");
            assert_eq!(added["reloaded"], true);
            let note = added["certificateNote"].as_str().unwrap();
            assert!(note.contains("has no address"), "{note}");
            let text = site.rig.caddyfile();
            assert!(text.contains(WAITS), "{text}");
            assert!(!text.contains("acme"), "{text}");

            // Nothing is written while nothing changes: a reload that no script waits for fails the fake.
            site.look();
            assert_eq!(site.certificate(), Some(PortCertificate::Waiting));

            site.points_here();
            site.rig.reload();
            site.look();
            assert_eq!(site.certificate(), Some(requested(1)));
            let text = site.rig.caddyfile();
            assert!(text.contains(ASKS), "{text}");

            site.server.show(Some(site.public.certificate(HOST)));
            site.look();
            assert_eq!(site.certificate(), Some(PortCertificate::ISSUED));
            assert_eq!(site.rig.caddyfile(), text);
            let listed = site.rig.call("route_list", json!({}));
            assert_eq!(listed["routes"][0]["certificateState"], "issued");

            // The last one gone, the edge has a config it can load without a Cloudflare token.
            site.rig.reload();
            site.rig.call("route_remove", json!({"hostname":HOST}));
            assert!(!site.rig.caddyfile().contains("acme"));
        }

        #[test]
        fn a_request_that_comes_to_nothing_ends_and_starts_over_only_when_a_person_says_so() {
            let site = site(plain());
            site.asked();
            let at = |minute: u64| {
                site.rig
                    .clock
                    .store(NOW + minute * 60_000, Ordering::Relaxed)
            };
            at(9);
            site.look();
            assert!(site.rig.caddyfile().contains(ASKS));
            at(10);
            site.rig.reload();
            site.look();
            let failed = Some(PortCertificate::Failed { since: NOW });
            assert_eq!(site.certificate(), failed);
            assert!(site.rig.caddyfile().contains(WAITS));

            site.rig.reload();
            let soon = site.rig.call("route_add", own_route(HOST));
            assert_eq!(soon["certificateState"], "failed");
            let note = soon["certificateNote"].as_str().unwrap();
            assert!(note.contains("in 50 minutes"), "{note}");
            at(60);
            site.look();
            assert_eq!(site.certificate(), failed);

            site.rig.reload();
            let later = site.rig.call("route_add", own_route(HOST));
            assert_eq!(later["certificateState"], "waiting");
            site.rig.reload();
            site.look();
            assert!(site.rig.caddyfile().contains(ASKS));
        }

        #[test]
        fn a_look_that_fails_leaves_a_working_site_alone_and_the_route_says_so() {
            let site = site(plain());
            site.issued();
            let served = site.rig.caddyfile();
            let listed = || site.rig.call("route_list", json!({}))["routes"][0].clone();
            assert_eq!(listed()["certificateNote"], Value::Null);

            // No reload is scripted, so one would fail the look.
            site.net.put(site.edge_socket(), &Server::silent());
            site.look();
            let route = listed();
            assert_eq!(route["certificateState"], "issued");
            let note = route["certificateNote"].as_str().unwrap();
            assert!(
                note.contains("last look at this certificate failed"),
                "{note}"
            );
            assert_eq!(site.rig.caddyfile(), served);

            // A change of another route during the trouble does not take the site down either.
            site.rig.reload();
            site.rig
                .call("route_remove", json!({"hostname":"gone.example.com"}));
            assert_eq!(site.rig.caddyfile(), served);

            // The next minute looks again, not only the next hour.
            site.net.put(site.edge_socket(), &site.server);
            site.rig.watcher.look_at_certificates(false).unwrap();
            assert_eq!(listed()["certificateNote"], Value::Null);
            assert_eq!(site.certificate(), Some(PortCertificate::ISSUED));
        }

        /// The file the edge starts from.
        fn starts_from(rig: &Rig) -> String {
            let path = format!("{PROJECT}/edge:{}", arca_incus::exec::EDGE_CONFIG);
            String::from_utf8(rig.fake.service_files()[&path].clone()).unwrap()
        }

        #[test]
        fn a_config_that_caddy_runs_and_that_was_not_saved_is_saved_later_without_a_load() {
            let site = site(plain());
            site.rig.reload();
            site.rig.call("route_add", own_route(HOST));
            site.points_here();
            site.rig
                .fake
                .refuse_file_writes(arca_incus::exec::EDGE_CONFIG, 2);
            site.rig.reload();
            // No more reload is scripted, so one would fail the looks below.
            for _ in 0..2 {
                let why = site.rig.watcher.look_at_certificates(false).unwrap_err();
                assert!(words(&why).contains("could not be saved"));
                assert!(starts_from(&site.rig).contains(WAITS));
            }
            for _ in 0..2 {
                site.rig.watcher.look_at_certificates(false).unwrap();
                assert!(starts_from(&site.rig).contains(ASKS));
                assert_eq!(site.certificate(), Some(requested(1)));
            }
        }

        #[test]
        fn a_load_that_ended_unclearly_is_done_again_and_counts() {
            let site = site(plain());
            site.rig.reload();
            site.rig.call("route_add", own_route(HOST));
            site.points_here();
            reload_exits(&site.rig, 124);
            site.rig.watcher.look_at_certificates(false).unwrap_err();
            assert!(starts_from(&site.rig).contains(WAITS));
            site.rig.reload();
            for _ in 0..2 {
                site.rig.watcher.look_at_certificates(false).unwrap();
                assert!(starts_from(&site.rig).contains(ASKS));
                assert_eq!(site.certificate(), Some(requested(2)));
            }
        }

        #[test]
        fn an_edge_that_started_from_an_old_config_loads_the_right_one_a_few_times_an_hour_at_most()
        {
            let site = site(plain());
            site.issued();
            let right = starts_from(&site.rig);
            site.server
                .show(Some(Authority::of_caddy().certificate(HOST)));
            let look = || {
                site.rig.fake.set_service_file(
                    PROJECT,
                    "edge",
                    arca_incus::exec::EDGE_CONFIG,
                    b"old",
                );
                site.look();
                starts_from(&site.rig)
            };
            for hour in 0..2 {
                let now = NOW + hour * 60 * 60_000;
                site.rig.clock.store(now, Ordering::Relaxed);
                for _ in 0..3 {
                    site.rig.reload();
                    assert_eq!(look(), right);
                }
                // No reload is scripted, so one would fail the look.
                assert_eq!(look(), "old");
            }
            assert_eq!(
                site.rig.call("route_list", json!({}))["routes"][0]["certificateState"],
                "issued"
            );

            // It serves the certificate again.
            site.server.show(Some(site.public.certificate(HOST)));
            site.rig.clock.store(NOW + 120 * 60_000, Ordering::Relaxed);
            site.look();
            assert_eq!(site.certificate(), Some(PortCertificate::ISSUED));
        }

        #[test]
        fn a_config_refused_when_the_edge_starts_is_said() {
            let site = site(plain());
            let edge = |status: &str| {
                site.rig.fake.set_instance_status(PROJECT, "edge", status);
            };
            edge("Stopped");
            let added = site.rig.call("route_add", own_route(HOST));
            assert_eq!(added["reloaded"], false);
            let look = || site.rig.watcher.look_at_certificates(false);
            let note = || site.rig.call("route_list", json!({}))["edge"]["configNote"].clone();
            // Nothing to try while it is stopped.
            look().unwrap();
            assert_eq!(note(), Value::Null);

            edge("Running");
            reload_exits(&site.rig, 1);
            let why = words(&look().unwrap_err());
            assert!(why.contains("Caddy refused the reload"), "{why}");
            let said = note();
            assert!(said.as_str().unwrap().contains("refused the newest config"));

            site.rig.reload();
            look().unwrap();
            assert_eq!(note(), Value::Null);
            look().unwrap();
        }

        #[test]
        fn a_list_of_requests_that_cannot_be_read_stops_no_other_change() {
            let site = site(plain_with_token());
            site.asked();
            let file = site.rig.dir.0.join("edge-certificates/asked.json");
            fs::write(&file, "{").unwrap();
            site.rig.reload();
            let added = site.rig.call("route_add", private_route("app.example.com"));
            assert_eq!(added["applied"], true);
            // A name that the file may hold is not asked for.
            let why = site.refused(own_route("shop.example.com"));
            assert!(why.contains("Remove that file"), "{why}");
            fs::remove_file(&file).unwrap();
            site.rig.reload();
            let added = site.rig.call("route_add", own_route("shop.example.com"));
            assert_eq!(added["certificateState"], "waiting");
        }

        #[test]
        fn an_issued_certificate_is_looked_at_only_in_the_hourly_pass() {
            let site = site(plain());
            site.issued();
            site.net.connected();
            site.rig.watcher.look_at_certificates(false).unwrap();
            assert!(site.net.connected().is_empty());
            site.look();
            assert_eq!(site.net.connected(), [site.edge_socket()]);
        }

        #[test]
        fn a_name_that_failed_is_not_asked_for_earlier_by_a_new_route() {
            let site = site(plain_with_token());
            site.asked();
            let minute = |minute: u64| {
                site.rig
                    .clock
                    .store(NOW + minute * 60_000, Ordering::Relaxed);
            };
            let call = |verb: &str, args: Value| {
                site.rig.reload();
                site.rig.call(verb, args)
            };
            let mut cloudflare = public_route(HOST);
            cloudflare["certificate"] = json!("cloudflare");
            // During the request: its time and its loads go on.
            call("route_remove", json!({"hostname":HOST}));
            call("route_add", own_route(HOST));
            assert_eq!(site.certificate(), Some(requested(2)));

            minute(10);
            site.rig.reload();
            site.look();
            for (verb, args) in [
                ("route_remove", json!({"hostname":HOST})),
                ("route_add", cloudflare),
            ] {
                call(verb, args);
                let added = call("route_add", own_route(HOST));
                assert_eq!(added["certificateState"], "failed", "{verb}");
                let note = added["certificateNote"].as_str().unwrap();
                assert!(note.contains("in 50 minutes"), "{note}");
                assert!(site.rig.caddyfile().contains(WAITS));
            }
            minute(60);
            call("route_remove", json!({"hostname":HOST}));
            let added = call("route_add", own_route(HOST));
            assert_eq!(added["certificateState"], "waiting");
        }

        #[test]
        fn a_load_that_caddy_refuses_asked_the_authority_for_nothing() {
            let site = site(plain_with_token());
            site.rig.reload();
            site.rig.call("route_add", own_route(HOST));
            let served = site.rig.caddyfile();
            site.points_here();
            reload_exits(&site.rig, 1);
            let why = site.rig.watcher.look_at_certificates(true).unwrap_err();
            assert!(words(&why).contains("Caddy refused the reload"));
            assert_eq!(site.certificate(), Some(PortCertificate::Waiting));
            assert_eq!(site.rig.caddyfile(), served);

            // The request that then starts is a whole one, also when another change is refused during it.
            site.rig.reload();
            site.look();
            assert_eq!(site.certificate(), Some(requested(1)));
            reload_exits(&site.rig, 1);
            let added = site.rig.call("route_add", private_route("app.example.com"));
            assert_eq!(added["applied"], false);
            assert_eq!(site.certificate(), Some(requested(1)));

            // Caddy may have taken a reload that its time limit cut off, so it counts.
            reload_exits(&site.rig, 124);
            let added = site.rig.call("route_add", private_route("app.example.com"));
            let note = added["note"].as_str().unwrap();
            assert!(note.contains("did not end as it should"), "{note}");
            assert_eq!(site.certificate(), Some(requested(2)));
        }

        #[test]
        fn a_look_that_is_out_of_date_ends_no_request_and_shortens_none() {
            let site = site(plain());
            site.rig.reload();
            site.rig.call("route_add", own_route(HOST));
            site.points_here();
            // The look itself takes five minutes: the request begins after it.
            let clock = site.rig.clock.clone();
            let begun = NOW + 5 * 60_000;
            site.net
                .during_lookup(move || clock.store(begun, Ordering::Relaxed));
            site.rig.reload();
            site.look();
            let asked = PortCertificate::Requested {
                since: begun,
                loads: 1,
            };
            assert_eq!(site.certificate(), Some(asked));

            // The certificate comes between the look that ends the request and the write.
            site.rig.clock.store(begun + 600_000, Ordering::Relaxed);
            site.net.put_later(
                site.edge_socket(),
                &Server::new(Some(site.public.certificate(HOST))),
            );
            site.look();
            assert_eq!(site.certificate(), Some(asked));
            site.look();
            assert_eq!(site.certificate(), Some(PortCertificate::ISSUED));
        }

        #[test]
        fn names_that_arrive_together_share_one_load() {
            const SECOND: &str = "shop.example.com";
            let site = site(plain());
            for host in [HOST, SECOND] {
                site.rig.reload();
                site.rig.call("route_add", own_route(host));
            }
            for host in [HOST, SECOND] {
                site.net.point(host, &[NODE.into()]);
            }
            // One reload is scripted. A second would fail the look.
            site.rig.reload();
            site.look();
            assert_eq!(site.rig.caddyfile().matches("issuer acme").count(), 2);
            assert_eq!(site.certificate(), Some(requested(1)));
        }

        #[test]
        fn a_link_to_the_edge_loads_its_config_and_counts() {
            let rig = rig();
            rig.configure();
            let site = site(rig);
            site.asked();
            let edge = edge_of(site.rig.kernel.lock().unwrap().entries())
                .unwrap()
                .1;
            let connector = edge.incoming[0].consumer.clone();
            for (verb, loads) in [("service_disconnect", 2), ("service_connect", 3)] {
                site.rig.reload();
                site.rig.call(verb, json!({"from":connector,"to":"edge"}));
                assert_eq!(site.certificate(), Some(requested(loads)), "{verb}");
            }
        }

        #[test]
        fn a_route_add_does_not_hold_the_write_gate_while_it_looks_at_the_name() {
            let site = site(plain());
            let writes = site.rig.watcher.writes.clone();
            let lookups = Arc::new(AtomicUsize::new(0));
            let seen = lookups.clone();
            site.net.during_lookup(move || {
                assert!(writes.try_lock().is_ok(), "the write gate is held");
                seen.fetch_add(1, Ordering::Relaxed);
            });
            site.rig.reload();
            let added = site.rig.call("route_add", own_route(HOST));
            assert!(added["certificateNote"].is_string(), "{added}");
            assert_eq!(lookups.load(Ordering::Relaxed), 1);
        }

        #[test]
        fn a_route_that_the_edge_could_not_load_is_refused() {
            const UNREADABLE: &str = "xn--0.example.com";
            let site = site(plain());
            for args in [
                public_route("app.example.com"),
                private_route("app.example.com"),
            ] {
                let why = site.refused(args);
                assert!(why.contains("service_secret_set"), "{why}");
            }
            for args in [own_route(UNREADABLE), private_route(UNREADABLE)] {
                let why = site.refused(args);
                assert!(why.contains("no punycode"), "{why}");
            }
            // One that an earlier Arca took can still be removed.
            site.rig.reload();
            let gone = site
                .rig
                .call("route_remove", json!({"hostname":UNREADABLE}));
            assert_eq!(gone["applied"], true);

            set_dns_token(&site.rig);
            site.rig.reload();
            let added = site.rig.call("route_add", private_route("app.example.com"));
            assert_eq!(added["applied"], true);
        }

        #[test]
        fn every_load_of_the_config_while_a_name_is_asked_for_counts_and_few_are_allowed() {
            let site = site(plain_with_token());
            site.asked();
            let other = |index: u8| {
                site.rig.reload();
                site.rig.call(
                    "route_add",
                    private_route(&format!("app{index}.example.com")),
                );
            };
            other(1);
            assert_eq!(site.certificate(), Some(requested(2)));
            // The same route again changes no byte, but Caddy is told to load, and it orders again.
            other(1);
            assert_eq!(site.certificate(), Some(requested(3)));
            site.rig.reload();
            site.rig.call("ingress_sync", json!({}));
            assert_eq!(site.certificate(), Some(requested(4)));
            assert!(site.rig.caddyfile().contains(ASKS));
            other(2);
            assert_eq!(
                site.certificate(),
                Some(PortCertificate::Failed { since: NOW })
            );
            assert!(site.rig.caddyfile().contains(WAITS));
        }

        #[test]
        fn a_load_that_finds_the_certificate_there_does_not_count() {
            let site = site(plain());
            site.asked();
            site.server.show(Some(site.public.certificate(HOST)));
            site.rig.reload();
            site.rig
                .call("route_remove", json!({"hostname":"gone.example.com"}));
            assert_eq!(site.certificate(), Some(PortCertificate::ISSUED));
        }

        #[test]
        fn the_certificate_of_a_name_never_passes_from_one_tenant_to_another() {
            let site = site(plain_with_token());
            site.rig
                .kernel
                .lock()
                .unwrap()
                .propose(
                    vec![
                        workspace_record(
                            TENANT,
                            "svc_11111111111111111111111111111111",
                            "192.0.2.32",
                            "192.0.2.32/28",
                        ),
                        workspace_record(
                            OTHER_TENANT,
                            "svc_22222222222222222222222222222222",
                            "192.0.2.48",
                            "192.0.2.48/28",
                        ),
                    ],
                    NOW,
                )
                .unwrap();
            let of = |tenant: &str, certificate: Option<&str>| {
                let mut args = json!({
                    "hostname":HOST,"reach":"public","port":8080,
                    "instance":format!("workspace-{tenant}"),"project":format!("arcak-t-{tenant}"),
                });
                if let Some(certificate) = certificate {
                    args["certificate"] = json!(certificate);
                }
                args
            };
            let held = |args: Value| {
                let why = site.refused(args);
                assert!(why.contains("held by a route of another tenant"), "{why}");
            };
            // A name whose route has no certificate of its own is not one to ask for either.
            site.rig.reload();
            site.rig.call("route_add", of(TENANT, None));
            held(of(OTHER_TENANT, Some("tls-alpn")));
            held(own_route(HOST));

            site.rig.reload();
            site.rig.call("route_add", of(TENANT, Some("tls-alpn")));
            for certificate in [None, Some("tls-alpn"), Some("cloudflare")] {
                held(of(OTHER_TENANT, certificate));
            }
            held(public_route(HOST));

            // The rule is for the name itself: Arca cannot tell whose domain a name below or beside it is.
            let mut below = of(OTHER_TENANT, Some("tls-alpn"));
            below["hostname"] = json!(format!("shop.{HOST}"));
            site.rig.reload();
            assert_eq!(site.rig.call("route_add", below)["applied"], true);

            // Its own route may still change, and the name is free once its route is gone.
            site.rig.reload();
            site.rig.call("route_add", of(TENANT, None));
            assert_eq!(site.certificate(), Some(PortCertificate::Waiting));
            site.rig.reload();
            site.rig.call("route_remove", json!({"hostname":HOST}));
            site.rig.reload();
            site.rig
                .call("route_add", of(OTHER_TENANT, Some("tls-alpn")));
        }

        #[test]
        fn a_route_keeps_its_kind_of_certificate_until_another_is_named() {
            let site = site(plain_with_token());
            site.asked();
            // The same route again, without the argument: neither its kind nor its request starts over.
            site.rig.reload();
            let again = site.rig.call("route_add", public_route(HOST));
            assert_eq!(again["certificateState"], "requested");
            assert_eq!(site.certificate(), Some(requested(2)));
            let mut private = public_route(HOST);
            private["reach"] = json!("private");
            assert!(site.refused(private).contains("public reach only"));

            let mut cloudflare = public_route(HOST);
            cloudflare["certificate"] = json!("cloudflare");
            site.rig.reload();
            let back = site.rig.call("route_add", cloudflare);
            assert_eq!(back["certificate"], Value::Null);
            assert_eq!(site.certificate(), None);
            assert!(!site.rig.caddyfile().contains("issuer"));
        }

        #[test]
        fn the_argument_is_for_a_public_route_only() {
            let site = site(plain());
            for (field, value, why) in [
                ("reach", json!("private"), "requires public reach"),
                ("reach", json!("lan"), "requires public reach"),
                ("reach", json!("tailnet"), "requires public reach"),
                (
                    "certificate",
                    json!("http"),
                    "expected cloudflare or tls-alpn",
                ),
                (
                    "certificate",
                    json!(true),
                    "expected cloudflare or tls-alpn",
                ),
                (
                    "adopt_unmanaged_dns",
                    json!(true),
                    "does not go with certificate tls-alpn",
                ),
            ] {
                let mut args = own_route(HOST);
                args[field] = value;
                let refused = site.refused(args);
                assert!(refused.contains(why), "{refused}");
            }
            let mut unsaid = own_route(HOST);
            unsaid.as_object_mut().unwrap().remove("reach");
            assert!(site.refused(unsaid).contains("requires public reach"));
        }

        #[test]
        fn an_edge_that_serves_only_own_domains_needs_no_cloudflare_token() {
            let site = site(plain());
            let missing = || site.rig.call("ingress_setup", json!({}))["missing_secrets"].clone();
            assert!(missing().to_string().contains(ACME_TOKEN));
            site.rig.reload();
            site.rig.call("route_add", own_route(HOST));
            assert!(!missing().to_string().contains(ACME_TOKEN));
        }

        #[tokio::test]
        async fn a_node_with_a_tunnel_serves_the_name_on_its_own_port_and_leaves_its_dns_alone() {
            let received = run_against_mock([], || {
                let rig = rig();
                rig.configure();
                rig.set_token();
                let site = site(rig);
                site.asked();
                let text = site.rig.caddyfile();
                let own = text.split(ASKS).nth(1).expect("the name has its own site");
                assert!(own.contains("reverse_proxy 203.0.113.18:8080"), "{text}");
                assert!(!text.contains("http://"), "{text}");
            })
            .await;
            assert!(received.is_empty(), "{received:?}");
        }

        #[tokio::test]
        async fn a_name_that_leaves_the_tunnel_leaves_arcas_dns_record_too() {
            let rig = rig();
            let managed = json!([{"id":DNS,"name":HOST,"type":"CNAME","proxied":true,"ttl":1,
                "content":format!("{TUNNEL}.cfargotunnel.com"),
                "comment":format!("arca-managed:{}", rig.tag())}]);
            let responses = dns_exchange(json!([]))
                .into_iter()
                .chain([ok(json!({}))])
                .chain(dns_exchange(managed))
                .chain([ok(json!({}))]);
            let received = run_against_mock(responses, || {
                rig.configure();
                rig.set_token();
                let site = site(rig);
                site.rig.reload();
                let added = site.rig.call("route_add", public_route(HOST));
                assert_eq!(added["cloudflareSynced"], true, "{added}");
                site.rig.reload();
                let own = site.rig.call("route_add", own_route(HOST));
                assert_eq!(own["cloudflareSynced"], true, "{own}");
            })
            .await;
            assert_eq!(
                received[5].2["config"]["ingress"],
                json!([{"service":"http_status:404"}])
            );
            let last = received.last().unwrap();
            assert_eq!(last.0, Method::DELETE);
            assert!(last.1.ends_with(DNS), "{}", last.1);
        }

        #[test]
        fn switching_an_existing_route_to_tls_alpn_warns_on_the_approval_card_only_when_it_applies()
        {
            // Node with a Cloudflare tunnel.
            let rig = rig();
            rig.configure();
            let site = site(rig);
            let card_row = |rows: &[(String, String)], label: &str| {
                rows.iter()
                    .find(|(key, _)| key == label)
                    .map(|(_, value)| value.clone())
            };

            // New tls-alpn route: no switch warning.
            let (_, _, _, rows) = site.rig.propose("route_add", own_route("new.example.com"));
            assert!(!card_row(&rows, "Edge").unwrap().contains('\n'), "{rows:?}");
            assert_eq!(card_row(&rows, "Existing route"), None, "{rows:?}");

            // Existing tunneled public route switched to tls-alpn: warns of tunnel removal, CNAME deletion, and downtime.
            site.rig.reload();
            site.rig.call("route_add", public_route(HOST));
            let mut upper = own_route("WWW.EXAMPLE.COM");
            upper["port"] = json!(8080);
            let (_, _, _, rows) = site.rig.propose("route_add", upper);
            assert!(!card_row(&rows, "Edge").unwrap().contains('\n'), "{rows:?}");
            let note = card_row(&rows, "Existing route").expect("switch warning on card");
            assert!(note.contains("Cloudflare tunnel"), "{note}");
            assert!(note.contains("CNAME"), "{note}");
            assert!(note.contains("unreachable"), "{note}");

            // Same existing route without switching to tls-alpn: no switch warning.
            let (_, _, _, rows) = site.rig.propose("route_add", public_route(HOST));
            assert_eq!(card_row(&rows, "Existing route"), None, "{rows:?}");
            let mut cloudflare = public_route(HOST);
            cloudflare["certificate"] = json!("cloudflare");
            let (_, _, _, rows) = site.rig.propose("route_add", cloudflare);
            assert_eq!(card_row(&rows, "Existing route"), None, "{rows:?}");

            // Node serving routes directly (no tunnel).
            let direct = site_direct();
            for (name, args) in [
                (HOST, public_route(HOST)),
                ("priv.example.com", private_route("priv.example.com")),
            ] {
                direct.rig.reload();
                direct.rig.call("route_add", args);
                let (_, _, _, rows) = direct.rig.propose("route_add", own_route(name));
                assert!(!card_row(&rows, "Edge").unwrap().contains('\n'), "{rows:?}");
                let note = card_row(&rows, "Existing route").expect("direct switch warning");
                assert!(note.contains("untrusted"), "{note}");
                assert!(!note.contains("CNAME"), "{note}");
            }

            // Re-adding a route that already uses tls-alpn: no switch warning (advance past the prior proposal's TTL
            // so action_propose makes a fresh card instead of returning the earlier waiting one).
            direct.rig.reload();
            direct.rig.call("route_add", own_route(HOST));
            direct.rig.clock.store(NOW + 20 * 60_000, Ordering::Relaxed);
            let (_, _, _, rows) = direct.rig.propose("route_add", own_route(HOST));
            assert_eq!(card_row(&rows, "Existing route"), None, "{rows:?}");
        }

        #[tokio::test]
        async fn switching_a_firecracker_app_route_to_tls_alpn_warns_on_the_approval_card() {
            let card_row = |rows: &[(String, String)], label: &str| {
                rows.iter()
                    .find(|(key, _)| key == label)
                    .map(|(_, value)| value.clone())
            };
            let workit_route = |hostname: &str, own: bool| {
                let mut args = json!({
                    "hostname": hostname,
                    "instance": "workit",
                    "port": 8080,
                    "reach": "public",
                });
                if own {
                    args["certificate"] = json!("tls-alpn");
                }
                args
            };

            // Directly served Firecracker app route switched to tls-alpn.
            let direct = rig().with_dns_token();
            setup_workit_edge(&direct);
            seed_workit(&direct, "workit", "1", 8080);
            direct.reload();
            direct.call("route_add", workit_route(HOST, false));
            assert!(
                edge_of(direct.kernel.lock().unwrap().entries())
                    .unwrap()
                    .1
                    .edge
                    .unwrap()
                    .find(HOST)
                    .unwrap()
                    .workload_id
                    .is_some()
            );
            let (_, _, _, rows) = direct.propose("route_add", workit_route(HOST, true));
            let note = card_row(&rows, "Existing route").expect("direct Firecracker warning");
            assert!(note.contains("untrusted"), "{note}");
            assert!(!note.contains("CNAME"), "{note}");

            // Tunneled Firecracker app route switched to tls-alpn.
            let tunneled = rig();
            setup_workit_edge(&tunneled);
            let setup = tunneled.call(
                "ingress_setup",
                json!({
                    "tailnet_hostname": "edge",
                    "cloudflare": { "account_id": ACCOUNT, "tunnel_id": TUNNEL }
                }),
            );
            assert_eq!(setup["cloudflare"]["linked"], true);
            seed_workit(&tunneled, "workit", "1", 8080);
            tunneled.reload();
            tunneled.call("route_add", workit_route(HOST, false));
            assert!(
                edge_of(tunneled.kernel.lock().unwrap().entries())
                    .unwrap()
                    .1
                    .edge
                    .unwrap()
                    .find(HOST)
                    .unwrap()
                    .workload_id
                    .is_some()
            );
            let (_, _, _, rows) = tunneled.propose("route_add", workit_route(HOST, true));
            let note = card_row(&rows, "Existing route").expect("tunneled Firecracker warning");
            assert!(note.contains("Cloudflare tunnel"), "{note}");
            assert!(note.contains("CNAME"), "{note}");
            assert!(note.contains("unreachable"), "{note}");

            // New Firecracker app route with tls-alpn: no switch warning.
            let (_, _, _, rows) =
                tunneled.propose("route_add", workit_route("new-app.example.com", true));
            assert_eq!(card_row(&rows, "Existing route"), None, "{rows:?}");
        }

        fn site_direct() -> Site {
            site(plain_with_token())
        }

        #[test]
        fn a_config_that_was_not_saved_is_loaded_again_after_the_edge_restarts() {
            let site = site(plain());
            site.rig.reload();
            site.rig.call("route_add", own_route(HOST));
            site.points_here();
            site.rig
                .fake
                .refuse_file_writes(arca_incus::exec::EDGE_CONFIG, 1);
            site.rig.reload();
            let why = site.rig.watcher.look_at_certificates(false).unwrap_err();
            assert!(words(&why).contains("could not be saved"));
            assert!(starts_from(&site.rig).contains(WAITS));
            assert_eq!(site.certificate(), Some(requested(1)));

            // The edge restarts from its older saved file before the minute look runs again.
            site.rig
                .fake
                .set_last_used(PROJECT, "edge", "2026-10-30T12:01:00Z");
            site.rig.reload();
            site.rig.watcher.look_at_certificates(false).unwrap();
            assert!(starts_from(&site.rig).contains(ASKS));
            assert_eq!(site.certificate(), Some(requested(2)));

            // Once saved, the next look needs no reload.
            site.rig.watcher.look_at_certificates(false).unwrap();
        }

        #[test]
        fn function_remove_holds_the_write_gate_while_relinking_the_edge() {
            let site = site(plain_with_token());
            let create_args = site.rig.approve_args(
                "function_create",
                json!({
                    "name": "relay",
                    "image": "registry.example/acme/relay",
                    "digest": format!("sha256:{}", "a".repeat(64)),
                    "command": ["/relay", "--once"],
                    "links": [{ "to": "edge", "port": 443 }],
                    "triggers": [{ "timer": { "everySeconds": 30 } }],
                }),
            );
            site.rig.reload();
            site.rig.call("function_create", create_args);
            site.asked();

            let remove_args = site
                .rig
                .approve_args("function_remove", json!({ "name": "relay" }));
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let blocker_port = listener.local_addr().unwrap().port();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let pause = std::thread::spawn(move || {
                if let Ok((stream, _)) = listener.accept() {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                    drop(stream);
                }
            });

            // Two reloads: one for function_remove's edge_relinked, one for route_add.
            site.rig.reload();
            site.rig.reload();

            let edge_sock = site.edge_socket();
            let remove_handler = Arc::clone(&site.rig.handlers["function_remove"]);
            let remover = std::thread::spawn(move || {
                let net = Net::new();
                net.put(edge_sock, &Server::at(blocker_port));
                let caller = Caller {
                    token_id: "doctor".into(),
                    scope: Scope::Doctor,
                    tools: None,
                    limits: Default::default(),
                };
                remove_handler.call(remove_args, &caller).unwrap()
            });

            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("function_remove reached count_load inside edge_relinked");

            let add_handler = Arc::clone(&site.rig.handlers["route_add"]);
            let server = site.server.clone();
            let adder = std::thread::spawn(move || {
                let net = Net::new();
                net.put(edge_sock, &server);
                let caller = Caller {
                    token_id: "doctor".into(),
                    scope: Scope::Doctor,
                    tools: None,
                    limits: Default::default(),
                };
                add_handler
                    .call(private_route("app.example.com"), &caller)
                    .unwrap()
            });

            // Give an unblocked route_add plenty of time to sneak in and finish before edge_relinked writes back.
            std::thread::sleep(Duration::from_millis(150));
            let _ = release_tx.send(());

            let removed = remover.join().unwrap();
            let added = adder.join().unwrap();
            let _ = pause.join();
            assert_eq!(removed["removed"], true);
            assert_eq!(added["applied"], true);

            let listed = site.rig.call("route_list", json!({}));
            let hosts: Vec<&str> = listed["routes"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|route| route["hostname"].as_str())
                .collect();
            assert!(
                hosts.contains(&"app.example.com"),
                "concurrent route_add vanished after function_remove: {hosts:?}"
            );
            assert!(site.rig.caddyfile().contains("app.example.com"));
        }

        #[test]
        fn all_requested_names_share_one_deadline_before_a_reload() {
            let site = site(plain_with_token());
            let names = [
                "a.example.com",
                "b.example.com",
                "c.example.com",
                "d.example.com",
            ];
            for host in names {
                site.rig.reload();
                site.rig.call("route_add", own_route(host));
                site.net.point(host, &[NODE.into()]);
            }
            site.rig.reload();
            site.look();
            site.net.put(site.edge_socket(), &Server::silent());
            site.rig.reload();
            let start = Instant::now();
            let added = site.rig.call("route_add", private_route("app.example.com"));
            let elapsed = start.elapsed();
            assert_eq!(added["applied"], true);
            assert!(
                elapsed < Duration::from_secs(3),
                "count_load took {elapsed:?} for {} silent requested names",
                names.len()
            );
            let edge = edge_of(site.rig.kernel.lock().unwrap().entries())
                .unwrap()
                .1;
            let record = edge.edge.unwrap();
            for host in names {
                assert_eq!(
                    record.find(host).unwrap().certificate,
                    Some(requested(2)),
                    "{host} should stay requested when the edge is silent"
                );
            }
        }

        /// Programs that end with the test.
        struct Programs(Vec<std::process::Child>);

        impl Drop for Programs {
            fn drop(&mut self) {
                for program in &mut self.0 {
                    let _ = program.kill();
                    let _ = program.wait();
                }
            }
        }

        fn free_port() -> u16 {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap().port()
        }

        fn until(what: &str, mut done: impl FnMut() -> bool) {
            let start = Instant::now();
            while !done() {
                assert!(start.elapsed() < Duration::from_secs(60), "{what}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }

        /// The whole way with the real Caddy, which loads every config Arca writes, and with Pebble, the test server of
        /// Let's Encrypt, as the authority. Pebble finds the name through its own DNS server and connects to Caddy as
        /// the real one does. Run it with the paths of the three programs, Caddy from the edge's image:
        ///
        /// ```sh
        /// ARCA_TEST_CADDY=... ARCA_TEST_PEBBLE=... ARCA_TEST_CHALLTESTSRV=... \
        ///   cargo test -p arca --lib -- --ignored real_caddy
        /// ```
        #[test]
        #[ignore = "needs Caddy and Pebble: set ARCA_TEST_CADDY, ARCA_TEST_PEBBLE and ARCA_TEST_CHALLTESTSRV"]
        fn a_real_caddy_gets_the_certificate_from_a_test_authority_only_once_the_name_is_here() {
            let program = |name: &str| {
                std::process::Command::new(std::env::var(name).unwrap_or_else(|_| panic!("{name}")))
            };
            let mut site = site(plain());
            let dir = site.rig.dir.0.join("real");
            fs::create_dir(&dir).unwrap();
            let [admin, https, http, acme, roots, dns, names] =
                std::array::from_fn(|_| free_port());
            site.server = Server::at(https);
            let edge = edge_of(site.rig.kernel.lock().unwrap().entries())
                .unwrap()
                .1;
            for at in [
                service_routes::edge_socket(&edge).unwrap(),
                SocketAddr::from((NODE, 443)),
            ] {
                site.net.put(at, &site.server);
            }

            // Pebble's own HTTPS, and the DNS server it asks.
            let local = Authority::new();
            local.local_server();
            fs::write(
                dir.join("pebble.json"),
                json!({"pebble":{
                    "listenAddress":format!("127.0.0.1:{acme}"),
                    "managementListenAddress":format!("127.0.0.1:{roots}"),
                    "certificate":local.dir.join("leaf.pem"),"privateKey":local.dir.join("leaf.key"),
                    "httpPort":http,"tlsPort":https,"ocspResponderURL":"","externalAccountBindingRequired":false,
                }})
                .to_string(),
            )
            .unwrap();
            let log = dir.join("pebble.log");
            let output = fs::File::create(&log).unwrap();
            let mut programs = Programs(Vec::new());
            programs.0.push(
                program("ARCA_TEST_CHALLTESTSRV")
                    .args(["-dnsserver", &format!("127.0.0.1:{dns}")])
                    .args(["-management", &format!("127.0.0.1:{names}")])
                    .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
                    .args(["-defaultIPv4", "127.0.0.1", "-defaultIPv6", ""])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            programs.0.push(
                program("ARCA_TEST_PEBBLE")
                    .args(["-config", dir.join("pebble.json").to_str().unwrap()])
                    .args(["-dnsserver", &format!("127.0.0.1:{dns}")])
                    .env("PEBBLE_VA_NOSLEEP", "1")
                    .stdout(output.try_clone().unwrap())
                    .stderr(output)
                    .spawn()
                    .unwrap(),
            );
            until("Pebble says its root", || {
                std::process::Command::new("curl")
                    .args([
                        "-sf",
                        "--cacert",
                        local.dir.join("ca.pem").to_str().unwrap(),
                    ])
                    .args(["-o", site.public.dir.join("ca.pem").to_str().unwrap()])
                    .arg(format!("https://127.0.0.1:{roots}/roots/0"))
                    .status()
                    .unwrap()
                    .success()
            });
            site.public.reload_root();
            site.net.trust(&site.public);
            let orders = || {
                fs::read_to_string(&log)
                    .unwrap()
                    .matches("POST /order-plz")
                    .count()
            };

            // The file as Arca wrote it, but for the ports and the authority.
            let config = dir.join("Caddyfile");
            let write = || {
                let text = site.rig.caddyfile();
                let ours = format!(
                    "issuer acme {{\n\t\t\tdir https://127.0.0.1:{acme}/dir\n\t\t\ttest_dir https://127.0.0.1:{acme}/dir\n\t\t\ttrusted_roots {}\n",
                    local.dir.join("ca.pem").display()
                );
                assert!(!text.contains("acme_dns"));
                fs::write(
                    &config,
                    text.replace(
                        "\tadmin localhost:2019\n",
                        &format!(
                            "\tadmin localhost:{admin}\n\thttps_port {https}\n\thttp_port {http}\n\tstorage file_system {}\n",
                            dir.join("data").display()
                        ),
                    )
                    .replace("servers :443 {", &format!("servers :{https} {{"))
                    .replace("issuer acme {\n", &ours),
                )
                .unwrap();
            };
            let load = || {
                write();
                let loaded = program("ARCA_TEST_CADDY")
                    .args(["reload", "--force", "--adapter", "caddyfile", "--address"])
                    .arg(format!("localhost:{admin}"))
                    .arg("--config")
                    .arg(&config)
                    .output()
                    .unwrap();
                assert!(
                    loaded.status.success(),
                    "{}",
                    String::from_utf8_lossy(&loaded.stderr)
                );
            };

            site.rig.reload();
            site.rig.call("route_add", own_route(HOST));
            write();
            programs.0.push(
                program("ARCA_TEST_CADDY")
                    .args(["run", "--adapter", "caddyfile", "--config"])
                    .arg(&config)
                    .env("HOME", &dir)
                    .stdout(std::process::Stdio::null())
                    .stderr(fs::File::create(dir.join("caddy.log")).unwrap())
                    .spawn()
                    .unwrap(),
            );
            until("Caddy listens", || {
                std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, https)).is_ok()
            });
            load();
            site.look();
            assert_eq!(site.certificate(), Some(PortCertificate::Waiting));
            assert_eq!(orders(), 0, "nothing is asked for a name that waits");

            site.points_here();
            site.rig.reload();
            site.look();
            assert_eq!(site.certificate(), Some(requested(1)));
            load();
            until("the certificate is issued", || {
                site.look();
                site.certificate() == Some(PortCertificate::ISSUED)
            });
            assert_eq!(orders(), 1);
            load();
            site.look();
            assert_eq!(site.certificate(), Some(PortCertificate::ISSUED));
            assert_eq!(orders(), 1, "the certificate on the volume is used again");
        }
    }
}
