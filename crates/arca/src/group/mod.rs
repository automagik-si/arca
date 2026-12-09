//! Redundancy membership is a local desired-state record. Linked kernels supply observations only.

mod connector;
mod peers;
mod rollout;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arca_api::refusals::{GROUP_BUSY, GROUP_DEGRADED, GROUP_NOT_FORMED};
use arca_kernel::canon::{Digest, canonical_json};
use arca_kernel::desired::{Entry, EntryId, PluginId};
use arca_kernel::identity::NodeId;
use arca_kernel::ownership::KERNEL_ENTRY_KEY;
use arca_kernel::plugin::{Ctx, Manifest, Plugin, PluginError};
use arca_mcp::{CallError, Caller, ToolHandler};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::action_proposal::ActionKind;
use crate::config::NodeConfig;
use crate::desired_store::EntryChange;
use crate::handlers::service_update::{
    UpdateOptions, declared_health_answers, digest_ok, is_updating, state_changer_for,
};
use crate::handlers::{
    Clock, ServiceHandlers, fresh_nonce, import_not_approved, internal, lock, node_only_looks,
    only_looks, service_entry,
};
use crate::kernel::Kernel;
use crate::linked::RelayError;
use crate::service::{self, ServiceConfig};

use peers::Peers;

pub(crate) struct Group;

impl Plugin for Group {
    const ID: &'static str = "arca.group";
    type Config = Record;

    fn manifest() -> Manifest {
        Manifest {
            id: PluginId(Self::ID.into()),
            version: "0.1.0".into(),
            provides: vec![],
            effects: vec![],
            projects: vec![],
            observes: false,
        }
    }

    fn apply(_ctx: &mut Ctx<'_>, _cfg: &Record) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Active,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Member {
    node: NodeId,
    service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tenant: Option<String>,
}

impl Member {
    fn args(&self, name: &str) -> Value {
        let mut args = json!({"name": name});
        if let Some(tenant) = &self.tenant {
            args["tenant"] = json!(tenant);
        }
        args
    }

    fn status_args(&self, group: &str) -> Value {
        let mut args = self.args(group);
        args["local"] = json!(true);
        args
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Rollout {
    order: Vec<NodeId>,
    settle_seconds: u16,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    id: String,
    name: String,
    mode: Mode,
    members: Vec<Member>,
    coordinator: NodeId,
    rollout: Rollout,
    generation: u64,
}

impl Record {
    fn from_args(args: &Value) -> Result<Self, CallError> {
        let mut members: Vec<Member> =
            serde_json::from_value(args["members"].clone()).map_err(|_| {
                CallError::Invalid("members: expected a list of member nodes and services".into())
            })?;
        members.sort_by_key(|member| member.node);
        let nodes: BTreeSet<_> = members.iter().map(|member| member.node).collect();
        if !(2..=arca_api::verbs::GROUP_MAX_MEMBERS).contains(&members.len())
            || nodes.len() != members.len()
        {
            return Err(CallError::Invalid(
                "members: name at least two distinct nodes, with one service per node".into(),
            ));
        }
        let coordinator: NodeId = serde_json::from_value(args["coordinator"].clone())
            .map_err(|_| CallError::Invalid("coordinator: expected a node id".into()))?;
        if !nodes.contains(&coordinator) {
            return Err(CallError::Invalid(
                "coordinator: must be a member node".into(),
            ));
        }
        let rollout = match args.get("rollout") {
            Some(rollout) => serde_json::from_value::<Rollout>(rollout.clone()).map_err(|_| {
                CallError::Invalid("rollout: expected order and settleSeconds".into())
            })?,
            None => Rollout {
                order: nodes
                    .iter()
                    .copied()
                    .filter(|node| *node != coordinator)
                    .chain([coordinator])
                    .collect(),
                settle_seconds: 30,
            },
        };
        if rollout.order.len() != members.len()
            || rollout.order.iter().copied().collect::<BTreeSet<_>>() != nodes
        {
            return Err(CallError::Invalid(
                "rollout/order: name each member node once".into(),
            ));
        }
        Ok(Self {
            id: text(args, "id")?.to_owned(),
            name: text(args, "name")?.to_owned(),
            mode: serde_json::from_value(args["mode"].clone())
                .map_err(|_| CallError::Invalid("mode: expected active".into()))?,
            members,
            coordinator,
            rollout,
            generation: 1,
        })
    }

    fn digest(&self) -> Digest {
        let shared = json!({
            "id": self.id, "mode": self.mode, "members": self.members, "coordinator": self.coordinator
        });
        Digest::of(
            canonical_json(&shared)
                .expect("group shared fields canonicalize")
                .as_bytes(),
        )
    }

    fn member(&self, node: NodeId, tenant: Option<&str>) -> Result<&Member, CallError> {
        self.members
            .iter()
            .find(|member| member.node == node && member.tenant.as_deref() == tenant)
            .ok_or_else(|| {
                CallError::Invalid(
                    "members: name this node with the same tenant as the call".into(),
                )
            })
    }
}

fn text<'a>(args: &'a Value, key: &str) -> Result<&'a str, CallError> {
    args[key]
        .as_str()
        .ok_or_else(|| CallError::Invalid(format!("{key}: expected a string")))
}

fn entry_id(tenant: Option<&str>, name: &str) -> EntryId {
    EntryId(match tenant {
        Some(tenant) => format!("t-{tenant}-group-{name}"),
        None => format!("group-{name}"),
    })
}

fn entry<'a>(kernel: &'a Kernel, id: &EntryId) -> Option<&'a Entry> {
    kernel.entries().iter().find(|entry| entry.id == *id)
}

fn group_record(entry: &Entry) -> Option<Record> {
    (entry.plugin.0 == Group::ID && !entry.disabled)
        .then(|| serde_json::from_value(entry.config.clone()).ok())
        .flatten()
}

pub(crate) struct IngressMember {
    pub(crate) id: String,
    pub(crate) coordinator: NodeId,
    pub(crate) service: ServiceConfig,
    pub(crate) peers: Vec<NodeId>,
}

/// Associate ingress only with an unambiguous group and its locally declared service.
pub(crate) fn ingress_member(
    entries: &[Entry],
    node: NodeId,
    group: &str,
) -> Option<IngressMember> {
    let mut records = entries.iter().filter_map(group_record).filter(|record| {
        (record.id == group || record.name == group)
            && record.members.iter().any(|member| member.node == node)
    });
    let record = records.next()?;
    if records.next().is_some() {
        return None;
    }
    let member = record.members.iter().find(|member| member.node == node)?;
    let id = service::entry_id(member.tenant.as_deref(), &member.service);
    let entry = entries
        .iter()
        .find(|entry| entry.id.0 == id && entry.plugin.0 == "arca.service" && !entry.disabled)?;
    Some(IngressMember {
        id: record.id,
        coordinator: record.coordinator,
        service: serde_json::from_value(entry.config.clone()).ok()?,
        peers: record
            .members
            .iter()
            .filter(|peer| peer.node != node)
            .map(|peer| peer.node)
            .collect(),
    })
}

/// The service of this node's member of the group `name` in `tenant` (the node's own project when `None`), from the
/// group record alone. `group_status`'s refusals when the node holds no such record, or is not a member in that tenant.
pub(crate) fn local_member_service(
    entries: &[Entry],
    node: NodeId,
    tenant: Option<&str>,
    name: &str,
) -> Result<String, CallError> {
    let id = entry_id(tenant, name);
    let record = entries
        .iter()
        .find(|entry| entry.id == id)
        .and_then(group_record)
        .ok_or_else(missing_group)?;
    Ok(record.member(node, tenant)?.service.clone())
}

fn record_busy() -> CallError {
    refusal(
        GROUP_BUSY,
        "a different group record already uses this entry name",
    )
}

pub(crate) fn missing_group() -> CallError {
    refusal(
        GROUP_NOT_FORMED,
        "this node holds no group record under that name and tenant",
    )
}

fn refusal(code: &str, why: impl Into<String>) -> CallError {
    CallError::Refused {
        code: code.into(),
        message: why.into(),
    }
}

fn local_service(
    kernel: &Kernel,
    member: &Member,
) -> Option<(EntryId, ServiceConfig, Option<String>)> {
    let id = EntryId(service::entry_id(member.tenant.as_deref(), &member.service));
    let entry = kernel
        .entries()
        .iter()
        .find(|e| e.id == id && e.plugin.0 == "arca.service" && !e.disabled)?;
    let config: ServiceConfig = serde_json::from_value(entry.config.clone()).ok()?;
    let uuid = kernel.service_uuid(&id, &config.instance);
    Some((id, config, uuid))
}

fn member_config(
    cfg: &NodeConfig,
    kernel: &Kernel,
    member: &Member,
) -> Result<ServiceConfig, CallError> {
    let (entry, config, uuid) = local_service(kernel, member)
        .ok_or_else(|| refusal(GROUP_DEGRADED, "the local member service does not exist"))?;
    if config.health.is_none() {
        return Err(refusal(
            GROUP_DEGRADED,
            "the local member service has no declared health check",
        ));
    }
    let changer = state_changer_for(cfg, &config)?;
    let seen = changer
        .read(&config.project, &config.instance)
        .map_err(|_| {
            refusal(
                GROUP_DEGRADED,
                "the local member instance could not be read",
            )
        })?;
    if uuid.is_none()
        || uuid != seen.uuid
        || seen.own_config.get(KERNEL_ENTRY_KEY) != Some(&entry.0)
    {
        return Err(refusal(
            GROUP_DEGRADED,
            "the local member instance is not the one Arca recorded",
        ));
    }
    let snapshots = changer.instance_snapshots(&seen).map_err(|_| {
        refusal(
            GROUP_DEGRADED,
            "the local member's instance snapshots could not be read",
        )
    })?;
    if !snapshots.is_empty() {
        return Err(refusal(
            GROUP_DEGRADED,
            "the local member holds an instance snapshot",
        ));
    }
    Ok(config)
}

pub(crate) fn prepare_proposal(
    cfg: &NodeConfig,
    kernel: &Mutex<Kernel>,
    action: ActionKind,
    mut args: Value,
    now: u64,
) -> Result<Value, CallError> {
    if node_only_looks(cfg) {
        return Err(only_looks());
    }
    let kernel = lock(kernel)?;
    let tenant = args["tenant"].as_str();
    let id = entry_id(tenant, text(&args, "name")?);
    let existing = entry(&kernel, &id);
    if action == ActionKind::GroupRemove {
        let record = existing.and_then(group_record).ok_or_else(missing_group)?;
        args["id"] = json!(record.id);
        args["digest"] = json!(record.digest());
    } else {
        args.as_object_mut()
            .ok_or_else(internal)?
            .remove("previous");
        if let Some(existing) = existing {
            let record = group_record(existing).ok_or_else(record_busy)?;
            if args.get("id").is_some_and(|id| id != &record.id) {
                return Err(record_busy());
            }
            args["id"] = json!(record.id);
            args["previous"] = json!(existing.digest);
        }
        let issue_id = args.get("id").is_none();
        if issue_id {
            args["id"] = json!(format!("grp_{}", fresh_nonce()?));
        }
        let record = Record::from_args(&args)?;
        let member = record.member(kernel.node_id(), args["tenant"].as_str())?;
        let config = member_config(cfg, &kernel, member)?;
        args["template"] = json!(config.template);
        // An identical first-card retry keeps the same id, proposal and rate-limit slot.
        if issue_id {
            let mut candidate = args.clone();
            if let Some(waiting) = kernel.action_proposals().iter().find(|proposal| {
                candidate["id"] = proposal.args["id"].clone();
                proposal.action == action.as_str()
                    && !proposal.expired(now)
                    && candidate == proposal.args
            }) {
                args["id"] = waiting.args["id"].clone();
            }
        }
    }
    Ok(args)
}

pub(crate) struct Groups {
    cfg: Arc<NodeConfig>,
    kernel: Arc<Mutex<Kernel>>,
    clock: Clock,
    writes: Arc<Mutex<()>>,
    peers: Peers,
    update: UpdateOptions,
    service_update: Arc<dyn ToolHandler>,
    rollouts: rollout::Journal,
    claims: rollout::Claims,
    connectors: connector::Connectors,
    exec: Arc<crate::service_exec::ServiceExec>,
}

impl Groups {
    pub(crate) fn new(
        kernel: Arc<Mutex<Kernel>>,
        clock: Clock,
        cfg: Arc<NodeConfig>,
        update: UpdateOptions,
        services: &ServiceHandlers,
    ) -> Self {
        let peers = Peers::new(
            cfg.approval
                .as_ref()
                .map(|a| a.linked_hosts.clone())
                .unwrap_or_default(),
        );
        let writes = kernel.lock().expect("kernel at startup").write_gate();
        let service_update = services
            .iter()
            .find(|(verb, _)| *verb == "service_update")
            .expect("group rollouts use the node's service_update handler")
            .1
            .clone();
        Self {
            rollouts: rollout::Journal::new(&cfg.state_dir),
            claims: rollout::Claims::default(),
            connectors: connector::Connectors::new(&cfg.state_dir),
            exec: crate::handlers::service_exec(services),
            cfg,
            kernel,
            clock,
            writes,
            peers,
            update,
            service_update,
        }
    }

    pub(crate) fn handlers(
        self: &Arc<Self>,
    ) -> impl Iterator<Item = (&'static str, Arc<dyn ToolHandler>)> + use<> {
        let groups = self.clone();
        [
            "group_create",
            "group_remove",
            "group_status",
            "group_update",
        ]
        .into_iter()
        .map(move |verb| {
            (
                verb,
                Arc::new(GroupHandler {
                    groups: groups.clone(),
                    verb,
                }) as Arc<dyn ToolHandler>,
            )
        })
    }

    pub(crate) fn recover(&self) -> std::io::Result<()> {
        self.rollouts.interrupt((self.clock)()).map_err(|error| {
            std::io::Error::other(format!(
                "the group rollout journal could not be recovered: {error}"
            ))
        })?;
        self.connectors.recover().map_err(|error| {
            std::io::Error::other(format!(
                "the group connector journal could not be recovered: {error}"
            ))
        })
    }
}

struct GroupHandler {
    groups: Arc<Groups>,
    verb: &'static str,
}

impl ToolHandler for GroupHandler {
    fn call(&self, args: Value, _caller: &Caller) -> Result<Value, CallError> {
        crate::handlers::require_incus(&self.groups.cfg, self.verb)?;
        let name = text(&args, "name")?;
        let tenant = args["tenant"].as_str();
        let id = entry_id(tenant, name);
        let groups = &self.groups;
        if self.verb == "group_status" {
            return groups.status(&id, tenant, args["local"] == true);
        }
        if node_only_looks(&groups.cfg) {
            return Err(only_looks());
        }
        if self.verb == "group_update" {
            return groups.update(&args);
        }
        let _claim = groups.claims.take(&id)?;
        let mut kernel = lock(&groups.kernel)?;
        let grant = args["approval"].as_str().ok_or_else(import_not_approved)?;
        if !kernel.consume_action_grant(self.verb, &args, grant) {
            return Err(import_not_approved());
        }
        drop(kernel);
        if self.verb == "group_remove" {
            groups.remove(&id, &args)
        } else {
            groups.create(&id, tenant, &args)
        }
    }
}

impl Groups {
    fn create(&self, id: &EntryId, tenant: Option<&str>, args: &Value) -> Result<Value, CallError> {
        let mut record = Record::from_args(args)?;
        let node = lock(&self.kernel)?.node_id();
        let local = record.member(node, tenant)?;
        let template = text(args, "template")?;
        let remote: Vec<_> = record
            .members
            .iter()
            .filter(|member| member.node != node)
            .collect();
        let replies = self.peers.read(&remote, "service_status", |member| {
            member.args(&member.service)
        });
        for (member, reply) in remote.into_iter().zip(replies) {
            match reply {
                Ok(value) if value["template"] == template => {}
                Ok(_) => {
                    return Err(refusal(
                        GROUP_DEGRADED,
                        format!(
                            "the service on node {} uses a different template",
                            member.node
                        ),
                    ));
                }
                Err(error) if error.token_refused() => return Err(link_token(member.node)),
                Err(_) => {
                    return Err(refusal(
                        GROUP_DEGRADED,
                        format!("the service on node {} could not be verified", member.node),
                    ));
                }
            }
        }

        let _write = self.writes.lock().map_err(|_| internal())?;
        let mut kernel = lock(&self.kernel)?;
        let config = member_config(&self.cfg, &kernel, local)?;
        if config.template != template {
            return Err(refusal(
                GROUP_DEGRADED,
                "the local service's template changed since the card was made",
            ));
        }
        let existing = entry(&kernel, id);
        if let Some(existing) = existing {
            let prior = group_record(existing)
                .filter(|prior| prior.id == record.id)
                .ok_or_else(record_busy)?;
            if args["previous"] != json!(existing.digest) {
                return Err(refusal(
                    GROUP_BUSY,
                    "the group record changed since the card was made",
                ));
            }
            record.generation = prior
                .generation
                .checked_add(u64::from(prior.digest() != record.digest()))
                .ok_or_else(internal)?;
        } else if args.get("previous").is_some() {
            return Err(missing_group());
        } else if kernel
            .entries()
            .iter()
            .any(|entry| entry.plugin.0 == Group::ID && entry.config["id"] == record.id)
        {
            return Err(refusal(
                GROUP_BUSY,
                "this group id is already recorded on this node",
            ));
        }
        let value = serde_json::to_value(&record).map_err(|_| internal())?;
        if !existing.is_some_and(|existing| existing.config == value) {
            let entry = service_entry(&id.0, Group::ID, value);
            kernel
                .propose(vec![EntryChange::Put(entry)], (self.clock)())
                .map_err(|_| internal())?;
        }
        Ok(change_result(id, &record))
    }

    fn remove(&self, id: &EntryId, args: &Value) -> Result<Value, CallError> {
        let _write = self.writes.lock().map_err(|_| internal())?;
        let mut kernel = lock(&self.kernel)?;
        let record = entry(&kernel, id)
            .and_then(group_record)
            .ok_or_else(missing_group)?;
        if args["id"] != record.id || args["digest"] != json!(record.digest()) {
            return Err(refusal(
                GROUP_NOT_FORMED,
                "the group record changed since the card was made",
            ));
        }
        kernel
            .propose(vec![EntryChange::Remove(id.clone())], (self.clock)())
            .map_err(|_| internal())?;
        Ok(change_result(id, &record))
    }

    fn status(
        &self,
        id: &EntryId,
        tenant: Option<&str>,
        local_only: bool,
    ) -> Result<Value, CallError> {
        let (record, node, service) = {
            let kernel = lock(&self.kernel)?;
            let record = entry(&kernel, id)
                .and_then(group_record)
                .ok_or_else(missing_group)?;
            let node = kernel.node_id();
            let service = local_service(&kernel, record.member(node, tenant)?);
            (record, node, service)
        };
        let local = record.member(node, tenant)?;
        let digest = record.digest();
        let own = self.observe(local, &digest, service);
        let mut answer = json!({
            "id": record.id, "name": record.name, "mode": record.mode, "coordinator": record.coordinator,
            "digest": digest, "members": [own],
        });
        if let Some(connector) = self.local_connector(&record) {
            answer["connector"] = self.connector_view(&connector);
        }
        if let Some(rollout) = self.rollouts.latest(&record.id).map_err(|_| internal())? {
            answer["rollout"] = rollout.status();
        }
        if local_only {
            return Ok(answer);
        }

        let remote: Vec<_> = record
            .members
            .iter()
            .filter(|member| member.node != node)
            .collect();
        let replies = self.read_peers(&record, &remote);
        let mut formed = true;
        let digest = json!(digest);
        let rows = answer["members"]
            .as_array_mut()
            .expect("members is an array");
        for (member, reply) in remote.into_iter().zip(replies) {
            let view = match reply {
                Ok(value) => peer_view(member, &value),
                Err(error) if error.token_refused() => return Err(link_token(member.node)),
                Err(RelayError::Refused { .. }) => member_view(member, true, None, "unknown", None),
                Err(_) => member_view(member, false, None, "unknown", None),
            };
            formed &= view["digest"] == digest && view["reachable"] == true;
            rows.push(view);
        }
        answer["formed"] = json!(formed);
        Ok(answer)
    }

    fn read_peers(&self, record: &Record, members: &[&Member]) -> Vec<Result<Value, RelayError>> {
        self.peers.read(members, "group_status", |member| {
            member.status_args(&record.name)
        })
    }

    fn observe(
        &self,
        member: &Member,
        digest: &Digest,
        service: Option<(EntryId, ServiceConfig, Option<String>)>,
    ) -> Value {
        let view = |state, healthy| member_view(member, true, Some(digest.clone()), state, healthy);
        let Some((id, config, uuid)) = service else {
            return view("missing", Some(false));
        };
        let Some(incus) = &self.cfg.incus else {
            return view("unknown", None);
        };
        let Ok(changer) = state_changer_for(&self.cfg, &config) else {
            return view("unknown", None);
        };
        let seen = match changer.read(&config.project, &config.instance) {
            Ok(seen) => seen,
            Err(arca_incus::IncusError::Status { code: 404, .. }) => {
                return view("missing", Some(false));
            }
            Err(_) => return view("unknown", None),
        };
        if uuid.is_none()
            || uuid != seen.uuid
            || seen.own_config.get(KERNEL_ENTRY_KEY) != Some(&id.0)
        {
            return view("unknown", None);
        }
        let mut row = if seen.is_running() {
            view(
                "running",
                declared_health_answers(&config, &self.update.probe, Duration::from_secs(2)),
            )
        } else if seen.is_stopped() {
            view("stopped", Some(false))
        } else {
            view("unknown", Some(false))
        };
        row["imageDigest"] = json!(image_digest(&config));
        row["hasSnapshots"] = json!(
            changer
                .instance_snapshots(&seen)
                .ok()
                .map(|snapshots| !snapshots.is_empty())
        );
        row["updating"] = if is_updating(&self.cfg, &id) {
            json!(true)
        } else {
            json!(
                arca_incus::read::writing_on(
                    &arca_incus::UnixIncus::new(incus.socket.clone()),
                    arca_kernel::ownership::IncusKind::Instance,
                    &config.project,
                    None,
                    &config.instance,
                )
                .ok()
                .map(|operations| !operations.is_empty())
            )
        };
        row
    }
}

fn image_digest(config: &ServiceConfig) -> Option<String> {
    if config.adopted
        || config.vm.is_some()
        || config.function.is_some()
        || config.backend.is_some()
    {
        return None;
    }
    config.source["fingerprint"]
        .as_str()
        .map(|digest| format!("sha256:{digest}"))
        .or_else(|| {
            config.source["alias"]
                .as_str()?
                .rsplit_once('@')
                .map(|(_, digest)| digest.into())
        })
        .filter(|digest| digest_ok(digest))
}

fn link_token(node: NodeId) -> CallError {
    refusal(
        "LinkToken",
        format!("the linked node for {node} does not accept the token for this group read"),
    )
}

fn change_result(id: &EntryId, record: &Record) -> Value {
    json!({"id": record.id, "entry": id, "digest": record.digest()})
}

fn member_view(
    member: &Member,
    reachable: bool,
    digest: Option<Digest>,
    state: &str,
    healthy: Option<bool>,
) -> Value {
    let mut view = json!(member);
    view["reachable"] = json!(reachable);
    view["digest"] = json!(digest);
    view["state"] = json!(state);
    view["healthy"] = json!(healthy);
    view["imageDigest"] = Value::Null;
    view["updating"] = Value::Null;
    view["hasSnapshots"] = Value::Null;
    view
}

fn peer_view(member: &Member, value: &Value) -> Value {
    let row = &value["members"][0];
    if row["node"] != json!(member.node) {
        return member_view(member, false, None, "unknown", None);
    }
    let digest = row["digest"]
        .as_str()
        .and_then(|text| Digest::from_hex(text).ok());
    if row["service"] != member.service || row["tenant"] != json!(member.tenant) {
        return member_view(member, true, digest, "unknown", None);
    }
    let state = row["state"]
        .as_str()
        .filter(|state| matches!(*state, "running" | "stopped" | "missing"))
        .unwrap_or("unknown");
    let mut view = member_view(member, true, digest, state, row["healthy"].as_bool());
    view["imageDigest"] = json!(
        row["imageDigest"]
            .as_str()
            .filter(|digest| digest_ok(digest))
    );
    view["updating"] = json!(row["updating"].as_bool());
    view["hasSnapshots"] = json!(row["hasSnapshots"].as_bool());
    view
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> Value {
        let a = NodeId([0; 32]);
        let b = NodeId([1; 32]);
        json!({
            "name": "web",
            "id": "grp_0123456789abcdef0123456789abcdef",
            "mode": "active",
            "coordinator": a,
            "members": [
                {"node": a, "service": "web", "tenant": "abcdefgh"},
                {"node": b, "service": "web", "tenant": "ijklmnop"}
            ],
        })
    }

    #[test]
    fn digest_covers_shared_fields_and_member_identity_only() {
        let mut other = args();
        let record = Record::from_args(&other).unwrap();
        other["members"].as_array_mut().unwrap().reverse();
        other["name"] = json!("other");
        other["rollout"] = json!({"order": [NodeId([0; 32]), NodeId([1; 32])], "settleSeconds": 5});
        let mut changed = Record::from_args(&other).unwrap();
        changed.generation += 1;
        assert_eq!(record.digest(), changed.digest());
        other["coordinator"] = json!(NodeId([1; 32]));
        assert_ne!(record.digest(), Record::from_args(&other).unwrap().digest());
        other["coordinator"] = json!(NodeId([0; 32]));
        other["members"][0]["tenant"] = json!("qrstuvwx");
        assert_ne!(record.digest(), Record::from_args(&other).unwrap().digest());
    }

    #[test]
    fn local_member_uses_its_node_local_tenant_and_validates_the_roster() {
        let mut payload = args();
        let record = Record::from_args(&payload).unwrap();
        assert!(record.member(NodeId([0; 32]), Some("abcdefgh")).is_ok());
        assert!(record.member(NodeId([0; 32]), Some("ijklmnop")).is_err());
        assert!(record.member(NodeId([2; 32]), None).is_err());
        assert_eq!(entry_id(Some("abcdefgh"), "web").0, "t-abcdefgh-group-web");
        assert_eq!(entry_id(None, "web").0, "group-web");
        payload["members"][1] = payload["members"][0].clone();
        assert!(Record::from_args(&payload).is_err());
    }
}
