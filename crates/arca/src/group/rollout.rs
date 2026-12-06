//! Coordinator-side rolling updates. Each member's own service_update owns its rebuild and rollback.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use arca_api::Scope;
use arca_api::refusals::{GROUP_UPDATE_HALTED, NOT_COORDINATOR};

use super::connector::{Action, Command, active_peer};
use super::*;
use crate::handlers::service_update::health_seconds;
use crate::linked;

const FILE: &str = "group-rollouts.jsonl";
const INTERRUPTED: &str = "GroupUpdateInterrupted";
const CONNECTOR_TIMEOUT: Duration = Duration::from_secs(110);
const CONNECTOR_PACE: Duration = Duration::from_millis(250);

#[derive(Default)]
pub(super) struct Claims(Mutex<BTreeSet<EntryId>>);

impl Claims {
    pub(super) fn take(&self, id: &EntryId) -> Result<Claim<'_>, CallError> {
        if !self.0.lock().map_err(|_| internal())?.insert(id.clone()) {
            return Err(refusal(
                GROUP_BUSY,
                "another operation holds this group's rollout claim",
            ));
        }
        Ok(Claim {
            claims: self,
            id: id.clone(),
        })
    }
}

pub(super) struct Claim<'a> {
    claims: &'a Claims,
    id: EntryId,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.claims
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Phase {
    Begin,
    End,
    Halt,
    Interrupted,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Outcome {
    Untouched,
    AlreadyCurrent,
    Updated,
    RolledBack,
    Refused,
    Unknown,
    Reverted,
    RevertFailed,
}

#[derive(Clone, Deserialize, Serialize)]
struct MemberOutcome {
    #[serde(flatten)]
    member: Member,
    outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Event {
    id: String,
    group: String,
    group_id: String,
    started_at: u64,
    new_digest: String,
    at: u64,
    state: Phase,
    members: Vec<MemberOutcome>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    old_digests: BTreeMap<NodeId, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    connector: Option<Command>,
}

impl Event {
    pub(super) fn status(&self) -> Value {
        let mut value = json!({
            "id": self.id, "state": self.state, "digest": self.new_digest, "at": self.at,
        });
        if let Some(reason) = &self.reason {
            value["reason"] = json!(reason);
        }
        match self.state {
            Phase::Begin => {
                if let Some(connector) = self.connector {
                    value["connector"] = json!(connector);
                }
            }
            Phase::End => value["members"] = json!(self.members),
            Phase::Halt => {
                value["alert"] = json!(GROUP_UPDATE_HALTED);
                value["members"] = json!(self.members);
            }
            Phase::Interrupted => value["alert"] = json!(INTERRUPTED),
        }
        value
    }
}

pub(super) struct Journal {
    path: PathBuf,
    io: Mutex<()>,
}

impl Journal {
    pub(super) fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join(FILE),
            io: Mutex::new(()),
        }
    }

    /// Each complete line is one event. A final partial line can be left by a process that was stopped while writing.
    fn read(&self, mut visit: impl FnMut(Event)) -> io::Result<u64> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut complete = 0;
        loop {
            line.clear();
            let size = reader.read_until(b'\n', &mut line)?;
            if line.last() != Some(&b'\n') {
                return Ok(complete);
            }
            complete += size as u64;
            visit(serde_json::from_slice(&line)?);
        }
    }

    pub(super) fn latest(&self, group_id: &str) -> io::Result<Option<Event>> {
        let _io = self.io.lock().expect("rollout journal lock");
        let mut latest = None;
        self.read(|event| {
            if event.group_id == group_id {
                latest = Some(event);
            }
        })?;
        Ok(latest)
    }

    fn has_failed(&self, group_id: &str, digest: &str) -> io::Result<bool> {
        let _io = self.io.lock().expect("rollout journal lock");
        let mut failed = false;
        self.read(|event| {
            failed |= event.group_id == group_id
                && event.new_digest == digest
                && matches!(event.state, Phase::Halt | Phase::Interrupted);
        })?;
        Ok(failed)
    }

    fn append(&self, event: &Event) -> io::Result<()> {
        let _io = self.io.lock().expect("rollout journal lock");
        self.write(event)
    }

    fn write(&self, event: &Event) -> io::Result<()> {
        let mut row = serde_json::to_vec(event)?;
        row.push(b'\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        let len = file.metadata()?.len();
        if let Err(error) = file.write_all(&row).and_then(|()| file.sync_data()) {
            let _ = file.set_len(len);
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn interrupt(&self, now: u64) -> io::Result<()> {
        let _io = self.io.lock().expect("rollout journal lock");
        let mut unfinished = BTreeMap::new();
        let complete = self.read(|event| match event.state {
            Phase::Begin => {
                unfinished.insert(event.id.clone(), event);
            }
            _ => {
                unfinished.remove(&event.id);
            }
        })?;
        match OpenOptions::new().write(true).open(&self.path) {
            Ok(file) if file.metadata()?.len() > complete => {
                file.set_len(complete)?;
                file.sync_data()?;
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        for (_, mut event) in unfinished {
            event.state = Phase::Interrupted;
            event.connector = None;
            event.at = now;
            event.reason = Some("the coordinator stopped before recording an outcome".into());
            for member in &mut event.members {
                member.outcome = Outcome::Unknown;
            }
            self.write(&event)?;
            eprintln!(
                "arca: {INTERRUPTED}: group {} rollout {} was interrupted",
                event.group, event.id
            );
        }
        Ok(())
    }
}

impl Groups {
    /// Find the current local membership for the follower, including members whose peers have not formed yet.
    pub(crate) fn followed_group(
        &self,
        config: &ServiceConfig,
    ) -> Result<Option<(String, bool)>, CallError> {
        let kernel = lock(&self.kernel)?;
        let node = kernel.node_id();
        let mut groups = kernel
            .entries()
            .iter()
            .filter_map(group_record)
            .filter(|record| {
                record
                    .member(
                        node,
                        config.tenant.as_ref().map(|tenant| tenant.id.as_str()),
                    )
                    .is_ok_and(|member| member.service == config.name)
            });
        let Some(group) = groups.next() else {
            return Ok(None);
        };
        if groups.next().is_some() {
            return Err(refusal(
                GROUP_BUSY,
                "the followed service belongs to more than one group",
            ));
        }
        Ok(Some((group.name, group.coordinator == node)))
    }

    pub(crate) fn follower_has_failed(
        &self,
        name: &str,
        tenant: Option<&str>,
        digest: &str,
    ) -> Result<bool, CallError> {
        let record = {
            let kernel = lock(&self.kernel)?;
            entry(&kernel, &entry_id(tenant, name))
                .and_then(group_record)
                .ok_or_else(missing_group)?
        };
        self.rollouts
            .has_failed(&record.id, digest)
            .map_err(journal_error)
    }

    pub(crate) fn update(&self, args: &Value) -> Result<Value, CallError> {
        if node_only_looks(&self.cfg) {
            return Err(only_looks());
        }
        let name = text(args, "name")?;
        let tenant = args["tenant"].as_str();
        let id = entry_id(tenant, name);
        let digest = text(args, "digest")?;
        if !digest_ok(digest) {
            return Err(CallError::Invalid(
                "digest: expected sha256: and 64 lower-case hex digits".into(),
            ));
        }
        let timeout = health_seconds(args)?;
        let (record, node) = {
            let kernel = lock(&self.kernel)?;
            (
                entry(&kernel, &id)
                    .and_then(group_record)
                    .ok_or_else(missing_group)?,
                kernel.node_id(),
            )
        };
        if node != record.coordinator {
            return Err(CallError::RefusedWith {
                code: NOT_COORDINATOR.into(),
                message: format!("call group_update on coordinator {}", record.coordinator),
                fields: serde_json::Map::from_iter([(
                    "coordinator".into(),
                    json!(record.coordinator),
                )]),
            });
        }
        let _claim = self.claims.take(&id)?;
        // Re-read after taking the claim in case an owner changed the membership while this call was arriving.
        let record = {
            let kernel = lock(&self.kernel)?;
            let current = entry(&kernel, &id)
                .and_then(group_record)
                .ok_or_else(missing_group)?;
            if current.coordinator != node || current.id != record.id {
                return Err(refusal(
                    GROUP_NOT_FORMED,
                    "membership changed before the rollout started",
                ));
            }
            current
        };
        record.member(node, tenant)?;
        let shared = json!(record.digest());
        let run = Run {
            groups: self,
            record: &record,
            node,
            shared,
            timeout,
            connector_timeout: CONNECTOR_TIMEOUT,
        };
        let old_digests = run.preflight()?;
        let started_at = (self.clock)();
        let mut event = Event {
            id: fresh_nonce()?,
            group: record.name.clone(),
            group_id: record.id.clone(),
            started_at,
            at: started_at,
            state: Phase::Begin,
            new_digest: digest.into(),
            members: record
                .rollout
                .order
                .iter()
                .map(|node| MemberOutcome {
                    member: record
                        .members
                        .iter()
                        .find(|member| member.node == *node)
                        .expect("rollout order covers membership")
                        .clone(),
                    outcome: Outcome::Untouched,
                    code: None,
                })
                .collect(),
            old_digests,
            reason: None,
            connector: None,
        };
        {
            let operation = self
                .connectors
                .operation(&record.id)
                .map_err(|_| internal())?;
            let _operation = operation.lock().map_err(|_| internal())?;
            let _write = self.writes.lock().map_err(|_| internal())?;
            self.rollouts.append(&event).map_err(journal_error)?;
        }
        event.reason = run.roll(&mut event);
        event.at = (self.clock)();
        if let Some(reason) = &event.reason {
            event.state = Phase::Halt;
            eprintln!(
                "arca: {GROUP_UPDATE_HALTED}: group {name} rollout {}: {reason}",
                event.id
            );
            let message = if let Err(error) = self.rollouts.append(&event) {
                eprintln!("arca: could not save the group rollout halt: {error}");
                format!("{reason}; the rollout's halt could not be saved")
            } else {
                reason.clone()
            };
            return Err(CallError::RefusedWith {
                code: GROUP_UPDATE_HALTED.into(),
                message,
                fields: serde_json::Map::from_iter([
                    ("rollout".into(), json!(event.id)),
                    ("members".into(), json!(event.members)),
                ]),
            });
        }
        event.state = Phase::End;
        self.rollouts.append(&event).map_err(journal_error)?;
        Ok(json!({"name": name, "rollout": event.id, "digest": digest, "members": event.members}))
    }
}

fn journal_error(error: io::Error) -> CallError {
    eprintln!("arca: group rollout journal: {error}");
    CallError::Internal("the group rollout journal could not be read or written".into())
}

struct Run<'a> {
    groups: &'a Groups,
    record: &'a Record,
    node: NodeId,
    shared: Value,
    timeout: u64,
    connector_timeout: Duration,
}

struct ChangeFailure {
    outcome: Outcome,
    code: String,
}

impl ChangeFailure {
    fn unavailable() -> Self {
        Self {
            outcome: Outcome::Unknown,
            code: "MemberUnknown".into(),
        }
    }

    fn refusal(code: &str) -> Self {
        let outcome = match code {
            "rolled_back" => Outcome::RolledBack,
            "update_unsettled" | "rollback_failed" => Outcome::Unknown,
            _ => Outcome::Refused,
        };
        Self {
            outcome,
            code: code.into(),
        }
    }
}

impl Run<'_> {
    fn views(&self, exclude: Option<NodeId>) -> BTreeMap<NodeId, Value> {
        let members = self
            .record
            .members
            .iter()
            .filter(|m| Some(m.node) != exclude);
        let remote: Vec<_> = members.clone().filter(|m| m.node != self.node).collect();
        let local = members.filter(|m| m.node == self.node);
        // Issue every peer read together. Observe our own member through the same checks as group_status.
        let remote_views = self.groups.read_peers(self.record, &remote);
        local
            .map(|member| {
                let service = lock(&self.groups.kernel)
                    .ok()
                    .and_then(|k| local_service(&k, member));
                (
                    member.node,
                    self.groups.observe(member, &self.record.digest(), service),
                )
            })
            .chain(remote.into_iter().zip(remote_views).map(|(member, reply)| {
                let row = match reply {
                    Ok(value) => peer_view(member, &value),
                    Err(RelayError::Refused { code, .. }) if code == GROUP_NOT_FORMED => {
                        member_view(member, true, None, "unknown", None)
                    }
                    Err(_) => member_view(member, false, None, "unknown", None),
                };
                (member.node, row)
            }))
            .collect()
    }

    fn preflight(&self) -> Result<BTreeMap<NodeId, String>, CallError> {
        let views = self.views(None);
        if let Some((node, _)) = views.iter().find(|(_, view)| view["reachable"] != true) {
            return Err(refusal(
                GROUP_DEGRADED,
                format!("member {node} could not be verified"),
            ));
        }
        if let Some((node, _)) = views.iter().find(|(_, view)| view["digest"] != self.shared) {
            return Err(refusal(
                GROUP_NOT_FORMED,
                format!("member {node} does not report this group's shared digest"),
            ));
        }
        views.into_iter().map(|(node, view)| {
            let digest = view["imageDigest"].as_str().filter(|_| self.ready(&view));
            digest.map(|digest| (node, digest.to_owned())).ok_or_else(|| {
                refusal(GROUP_DEGRADED, format!("member {node} must have a known image digest, be healthy and idle, and have no instance snapshots"))
            })
        }).collect()
    }

    fn ready(&self, view: &Value) -> bool {
        view["reachable"] == true
            && view["digest"] == self.shared
            && view["state"] == "running"
            && view["healthy"] == true
            && view["updating"] == false
            && view["hasSnapshots"] == false
    }

    fn blocked_peer(&self, node: NodeId) -> Option<NodeId> {
        self.views(Some(node))
            .into_iter()
            .find_map(|(peer, view)| (!self.ready(&view)).then_some(peer))
    }

    fn settled(&self, node: NodeId, digest: &str) -> bool {
        let deadline =
            Instant::now() + Duration::from_secs(self.record.rollout.settle_seconds.into());
        loop {
            let view = self.member_view(node);
            if !self.ready(&view) || view["imageDigest"] != digest {
                return false;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return true;
            }
            thread::sleep(self.groups.update.pace.min(remaining));
        }
    }

    fn member_view(&self, node: NodeId) -> Value {
        let member = self
            .record
            .members
            .iter()
            .find(|m| m.node == node)
            .expect("member of this group");
        if node == self.node {
            let service = lock(&self.groups.kernel)
                .ok()
                .and_then(|k| local_service(&k, member));
            self.groups.observe(member, &self.record.digest(), service)
        } else {
            self.groups
                .read_peers(self.record, &[member])
                .pop()
                .and_then(Result::ok)
                .map_or(Value::Null, |value| peer_view(member, &value))
        }
    }

    fn change(&self, member: &Member, from: &str, digest: &str) -> Result<(), ChangeFailure> {
        let mut args = member.args(&member.service);
        args["digest"] = json!(digest);
        args["timeoutSeconds"] = json!(self.timeout);
        let result = if member.node == self.node {
            let view = self.member_view(member.node);
            self.check_target(&view, from)?;
            self.groups
                .service_update
                .call(
                    args,
                    &Caller {
                        token_id: "group-rollout".into(),
                        scope: Scope::Doctor,
                        tools: None,
                        limits: Default::default(),
                    },
                )
                .map_err(|error| {
                    error
                        .refusal()
                        .map_or_else(ChangeFailure::unavailable, |(code, _)| {
                            ChangeFailure::refusal(code)
                        })
                })
        } else {
            let host = self
                .groups
                .peers
                .host(member.node)
                .ok_or_else(ChangeFailure::unavailable)?;
            let status = linked::call_within(
                host,
                "group_status",
                member.status_args(&self.record.name),
                Duration::from_secs(8),
            )
            .map_err(|_| ChangeFailure::unavailable())?;
            self.check_target(&peer_view(member, &status), from)?;
            let wait = linked::approval_wait("service_update", &args);
            linked::call_within(host, "service_update", args, wait).map_err(|error| match error {
                RelayError::Refused { code, .. } => ChangeFailure::refusal(&code),
                RelayError::Token | RelayError::Scope => ChangeFailure::refusal("LinkToken"),
                _ => ChangeFailure::unavailable(),
            })
        }?;
        if result["digest"] != digest || result["updated"] != true {
            return Err(ChangeFailure::unavailable());
        }
        Ok(())
    }

    fn check_target(&self, view: &Value, from: &str) -> Result<(), ChangeFailure> {
        // A failed settle may leave the target unhealthy. It is safe to put that target back when the other members are ready.
        if view["reachable"] != true
            || view["digest"] != self.shared
            || view["updating"] != false
            || view["hasSnapshots"] != false
            || view["imageDigest"] != from
            || view["state"] != "running"
        {
            return Err(ChangeFailure::unavailable());
        }
        Ok(())
    }

    fn peer_connector(&self, member: &Member) -> Option<Value> {
        self.groups
            .read_peers(self.record, &[member])
            .pop()
            .and_then(Result::ok)
            .filter(|reply| reply["digest"] == self.shared && reply["id"] == self.record.id)
    }

    fn connector(
        &self,
        event: &Event,
        member: &Member,
        action: Action,
        reverting: bool,
    ) -> Result<(), ChangeFailure> {
        let unavailable = || ChangeFailure {
            outcome: Outcome::Unknown,
            code: "GroupConnectorUnavailable".into(),
        };
        let local = self.groups.local_connector(self.record);
        let remote_connector = if member.node == self.node {
            None
        } else {
            Some(self.peer_connector(member).ok_or_else(unavailable)?)
        };
        let tunnel = if let Some(reply) = &remote_connector {
            reply["connector"]["tunnelId"].as_str()
        } else {
            local
                .as_ref()
                .map(|connector| connector.tunnel.tunnel_id.as_str())
        };
        let Some(tunnel) = tunnel else { return Ok(()) };
        if action == Action::Drain
            && !reverting
            && !remote_connector.as_ref().map_or_else(
                || {
                    local.as_ref().is_some_and(|connector| {
                        self.groups
                            .connector_acknowledged(connector, &event.id, action)
                    })
                },
                |reply| acknowledges(reply, event, action),
            )
        {
            let peers: Vec<_> = self
                .record
                .members
                .iter()
                .filter(|peer| peer.node != member.node && peer.node != self.node)
                .collect();
            let local_active = self.node != member.node
                && local.as_ref().is_some_and(|connector| {
                    connector.tunnel.tunnel_id.eq_ignore_ascii_case(tunnel)
                        && self.ready(&self.member_view(self.node))
                        && self.groups.connector_view(connector)["active"] == true
                });
            if !local_active
                && !peers
                    .iter()
                    .zip(self.groups.read_peers(self.record, &peers))
                    .any(|(peer, reply)| {
                        reply.is_ok_and(|value| {
                            value["digest"] == self.shared
                                && value["id"] == self.record.id
                                && active_peer(peer, &value, tunnel)
                        })
                    })
            {
                return Err(ChangeFailure::refusal("NoHealthyGroupConnector"));
            }
        }
        let mut row = event.clone();
        row.at = (self.groups.clock)();
        row.connector = Some(Command {
            node: member.node,
            action,
        });
        self.groups
            .rollouts
            .append(&row)
            .map_err(|_| unavailable())?;
        if member.node == self.node {
            self.groups
                .apply_rollout_connector(self.record, &event.id, action)
                .map_err(|_| unavailable())?;
            if action != Action::Undrain {
                return Ok(());
            }
        }
        let deadline = Instant::now() + self.connector_timeout;
        while Instant::now() < deadline {
            let ready = if member.node == self.node {
                local.as_ref().is_some_and(|connector| {
                    self.groups.connector_view(connector)["active"] == true
                })
            } else {
                self.peer_connector(member).is_some_and(|value| {
                    acknowledges(&value, event, action)
                        && (action != Action::Undrain || value["connector"]["active"] == true)
                })
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(unavailable());
            }
            if ready {
                return Ok(());
            }
            thread::sleep(CONNECTOR_PACE.min(remaining));
        }
        Err(unavailable())
    }

    fn change_member(
        &self,
        event: &Event,
        member: &Member,
        from: &str,
        digest: &str,
        reverting: bool,
    ) -> Result<(), ChangeFailure> {
        self.check_target(&self.member_view(member.node), from)?;
        change_with_connector(
            |action| self.connector(event, member, action, reverting),
            || self.change(member, from, digest),
            |digest| self.settled(member.node, digest),
            from,
            digest,
        )
    }

    fn roll(&self, event: &mut Event) -> Option<String> {
        for i in 0..event.members.len() {
            let member = &event.members[i].member;
            let node = member.node;
            if let Some(peer) = self.blocked_peer(node) {
                return Some(format!(
                    "member {peer} is unavailable or unhealthy; member {node} was left untouched"
                ));
            }
            if event.old_digests[&node] == event.new_digest {
                event.members[i].outcome = Outcome::AlreadyCurrent;
                continue;
            }
            if let Err(failure) = self.change_member(
                event,
                member,
                &event.old_digests[&node],
                &event.new_digest,
                false,
            ) {
                event.members[i].outcome = failure.outcome;
                event.members[i].code = Some(failure.code);
                if failure.outcome != Outcome::Unknown {
                    self.revert(event);
                }
                return Some(if failure.outcome == Outcome::Updated {
                    format!("member {node} did not stay healthy after the update")
                } else {
                    format!("the update of member {node} failed")
                });
            }
            event.members[i].outcome = Outcome::Updated;
        }
        None
    }

    fn revert(&self, event: &mut Event) {
        // An unknown member vetoes every rollback. A fresh guard also protects each subsequent revert.
        if self.views(None).values().any(|view| {
            view["reachable"] != true
                || view["digest"] != self.shared
                || view["state"] == "unknown"
                || view["updating"] != false
                || view["imageDigest"].is_null()
        }) {
            return;
        }
        for index in (0..event.members.len()).rev() {
            let row = &event.members[index];
            if row.outcome != Outcome::Updated {
                continue;
            }
            if self.blocked_peer(row.member.node).is_some() {
                return;
            }
            let old = &event.old_digests[&row.member.node];
            let result = self.change_member(event, &row.member, &event.new_digest, old, true);
            let row = &mut event.members[index];
            match result {
                Ok(()) => row.outcome = Outcome::Reverted,
                Err(failure) => {
                    row.outcome = Outcome::RevertFailed;
                    row.code = Some(failure.code);
                    return;
                }
            }
        }
    }
}

fn acknowledges(reply: &Value, event: &Event, action: Action) -> bool {
    reply["connector"]["ack"]["id"] == event.id
        && reply["connector"]["ack"]["action"] == json!(action)
}

fn change_with_connector(
    mut connector: impl FnMut(Action) -> Result<(), ChangeFailure>,
    update: impl FnOnce() -> Result<(), ChangeFailure>,
    settled: impl Fn(&str) -> bool,
    from: &str,
    digest: &str,
) -> Result<(), ChangeFailure> {
    connector(Action::Drain)?;
    match update() {
        Ok(()) if settled(digest) => connector(Action::Undrain),
        Ok(()) => Err(ChangeFailure {
            outcome: Outcome::Updated,
            code: "MemberUnhealthy".into(),
        }),
        Err(failure) => {
            if failure.outcome != Outcome::Unknown && settled(from) {
                connector(Action::Undrain)?;
            }
            Err(failure)
        }
    }
}

#[cfg(test)]
pub(in crate::group) mod integration;

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[test]
    fn drains_before_update_and_undrains_after_the_new_digest_settles() {
        let calls = RefCell::new(Vec::new());
        assert!(
            change_with_connector(
                |action| {
                    calls.borrow_mut().push(if action == Action::Drain {
                        "drain"
                    } else {
                        "undrain"
                    });
                    Ok(())
                },
                || {
                    calls.borrow_mut().push("update");
                    Ok(())
                },
                |digest| {
                    assert_eq!(digest, "new");
                    calls.borrow_mut().push("healthy");
                    true
                },
                "old",
                "new",
            )
            .is_ok()
        );
        assert_eq!(
            calls.into_inner(),
            ["drain", "update", "healthy", "undrain"]
        );
    }

    #[test]
    fn rollback_undrains_only_after_the_old_digest_is_healthy() {
        for healthy in [false, true] {
            let calls = RefCell::new(Vec::new());
            let failure = change_with_connector(
                |action| {
                    calls.borrow_mut().push(if action == Action::Drain {
                        "drain"
                    } else {
                        "undrain"
                    });
                    Ok(())
                },
                || {
                    calls.borrow_mut().extend(["update", "rollback"]);
                    Err(ChangeFailure::refusal("rolled_back"))
                },
                |digest| {
                    assert_eq!(digest, "old");
                    calls.borrow_mut().push("old health");
                    healthy
                },
                "old",
                "new",
            )
            .err()
            .unwrap();
            assert!(failure.outcome == Outcome::RolledBack);
            let mut expected = vec!["drain", "update", "rollback", "old health"];
            if healthy {
                expected.push("undrain");
            }
            assert_eq!(calls.into_inner(), expected);
        }
    }
}
