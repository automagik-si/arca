//! Group connector health and coordinator-directed lifecycle changes.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{MutexGuard, Weak};
use std::thread;
use std::time::{Duration, Instant};

use crate::route::GroupTunnel;
use crate::service_exec::ExecTarget;
use arca_incus::lifecycle::StateAction;

use super::*;

pub(super) const PROBE_INTERVAL: Duration = Duration::from_secs(5);
const FAIL_THRESHOLD: u8 = 3;
const PASS_THRESHOLD: u8 = 2;
const MAX_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Action {
    None,
    #[serde(rename = "connector_drain")]
    Drain,
    #[serde(rename = "connector_undrain")]
    Undrain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Peer {
    Active,
    Inactive,
    Unreachable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Suppressed {
    NoHealthyPeer,
    PeerUnreachable,
}

#[derive(Default)]
struct Gate {
    passes: u8,
    failures: u8,
    unhealthy: bool,
    drained: bool,
    alert: bool,
    suppressed: Option<Suppressed>,
    ack: Option<Ack>,
    pending: Option<Event>,
}

impl Gate {
    fn observe(
        &mut self,
        healthy: bool,
        peer: Peer,
        rollout_active: bool,
    ) -> (Action, Option<Suppressed>) {
        if rollout_active {
            self.passes = 0;
            self.failures = 0;
            return (Action::None, None);
        }
        if healthy {
            self.failures = 0;
            self.passes = self.passes.saturating_add(1).min(PASS_THRESHOLD);
            if self.passes == PASS_THRESHOLD {
                self.unhealthy = false;
                self.suppressed = None;
                if self.drained {
                    return (Action::Undrain, None);
                }
            }
        } else {
            self.passes = 0;
            self.failures = self.failures.saturating_add(1).min(FAIL_THRESHOLD);
            if self.failures == FAIL_THRESHOLD {
                self.unhealthy = true;
            }
            if self.unhealthy && self.failures == FAIL_THRESHOLD && !self.drained {
                return match peer {
                    Peer::Active => (Action::Drain, None),
                    Peer::Inactive => (Action::None, Some(Suppressed::NoHealthyPeer)),
                    Peer::Unreachable => (Action::None, Some(Suppressed::PeerUnreachable)),
                };
            }
        }
        (Action::None, None)
    }

    fn apply(&mut self, event: Event) {
        if event.pending {
            self.pending = Some(event);
            return;
        }
        self.pending = None;
        if event.action != Action::None {
            self.drained = event.action == Action::Drain;
            if self.drained {
                self.passes = 0;
                self.failures = 0;
            }
            self.alert = self.drained && event.ack.is_none();
            self.ack = event.ack;
        }
        self.suppressed = event.suppressed;
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(super) struct Command {
    pub(super) node: NodeId,
    pub(super) action: Action,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
struct Ack {
    id: String,
    action: Action,
}

#[derive(Clone, Deserialize, Serialize)]
struct Event {
    at: u64,
    key: String,
    action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    suppressed: Option<Suppressed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ack: Option<Ack>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pending: bool,
}

pub(super) struct Connectors {
    path: PathBuf,
    states: Mutex<BTreeMap<String, Gate>>,
    operations: Mutex<BTreeMap<String, Weak<Mutex<()>>>>,
}

impl Connectors {
    pub(super) fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join("group-connectors.jsonl"),
            states: Mutex::default(),
            operations: Mutex::default(),
        }
    }

    fn states(&self) -> io::Result<MutexGuard<'_, BTreeMap<String, Gate>>> {
        self.states.lock().map_err(|_| lock_unavailable())
    }

    pub(super) fn operation(&self, group: &str) -> io::Result<Arc<Mutex<()>>> {
        let mut operations = self.operations.lock().map_err(|_| lock_unavailable())?;
        operations.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = operations.get(group).and_then(Weak::upgrade) {
            return Ok(lock);
        }
        let lock = Arc::new(Mutex::new(()));
        operations.insert(group.into(), Arc::downgrade(&lock));
        Ok(lock)
    }

    fn open(&self, create: bool) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(create)
            .mode(0o600)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(&self.path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1 {
            return Err(io::Error::other(
                "the group connector journal must be a regular private file",
            ));
        }
        Ok(file)
    }

    pub(super) fn recover(&self) -> io::Result<()> {
        let mut states = self.states()?;
        let file = match self.open(false) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let mut reader = BufReader::new(&file);
        let mut complete = 0;
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line)? != 0 {
            if line.last() != Some(&b'\n') {
                file.set_len(complete)?;
                file.sync_data()?;
                break;
            }
            complete += line.len() as u64;
            let event: Event = serde_json::from_slice(&line)?;
            states.entry(event.key.clone()).or_default().apply(event);
            line.clear();
        }
        Ok(())
    }

    fn record(
        &self,
        states: &mut BTreeMap<String, Gate>,
        event: Event,
        retained: impl FnOnce(&BTreeMap<String, Gate>) -> io::Result<BTreeSet<String>>,
    ) -> io::Result<()> {
        let mut file = self.open(true)?;
        if file.metadata()?.len() > MAX_JOURNAL_BYTES {
            let mut keys = retained(states)?;
            keys.insert(event.key.clone());
            self.rotate(states, &keys, event.at)?;
            states.retain(|key, _| keys.contains(key));
            file = self.open(false)?;
        }
        append(&mut file, &event)?;
        states.entry(event.key.clone()).or_default().apply(event);
        Ok(())
    }

    /// An update journal can discard old events. This journal must carry drains, acks and pending
    /// operations across rotation, so replace it atomically with a checkpoint of the current gates.
    fn rotate(
        &self,
        states: &BTreeMap<String, Gate>,
        keys: &BTreeSet<String>,
        at: u64,
    ) -> io::Result<()> {
        let nonce = fresh_nonce().map_err(|_| io::Error::other("connector journal nonce"))?;
        let temp = self.path.with_extension(format!("jsonl.{nonce}.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let result = (|| {
            for (key, gate) in keys.iter().filter_map(|key| Some((key, states.get(key)?))) {
                let action = if gate.drained {
                    Action::Drain
                } else if gate.ack.is_some() {
                    Action::Undrain
                } else {
                    Action::None
                };
                if action != Action::None || gate.suppressed.is_some() {
                    write_row(
                        &mut file,
                        &Event {
                            at,
                            key: key.clone(),
                            action,
                            suppressed: gate.suppressed,
                            ack: gate.ack.clone(),
                            pending: false,
                        },
                    )?;
                }
                if let Some(pending) = &gate.pending {
                    write_row(&mut file, pending)?;
                }
            }
            file.sync_all()?;
            fs::rename(&temp, &self.path)?;
            File::open(self.path.parent().expect("journal has a parent"))?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

fn lock_unavailable() -> io::Error {
    io::Error::other("connector lock unavailable")
}

fn write_row(file: &mut File, event: &Event) -> io::Result<()> {
    let mut row = serde_json::to_vec(event)?;
    row.push(b'\n');
    file.write_all(&row)
}

fn append(file: &mut File, event: &Event) -> io::Result<()> {
    let len = file.metadata()?.len();
    if let Err(error) = write_row(file, event).and_then(|()| file.sync_data()) {
        let _ = file.set_len(len);
        return Err(error);
    }
    Ok(())
}

pub(super) struct Local {
    key: String,
    pub(super) tunnel: GroupTunnel,
    target: Option<ExecTarget>,
}

impl Groups {
    pub(super) fn local_connector(&self, record: &Record) -> Option<Local> {
        let kernel = self.kernel.lock().ok()?;
        self.connector_in(record, &kernel)
    }

    fn connector_in(&self, record: &Record, kernel: &Kernel) -> Option<Local> {
        let services = crate::handlers::service_entries(kernel.entries());
        let (_, edge) = crate::handlers::node_edge(&services)?;
        let edge_record = edge.edge.as_ref()?;
        let mut tunnels = edge_record
            .valid_group_tunnels()
            .filter(|tunnel| tunnel.group == record.id || tunnel.group == record.name);
        let tunnel = tunnels.next()?.clone();
        if tunnels.next().is_some() {
            return None;
        }
        let target = services
            .iter()
            .find(|(entry, service)| {
                !entry.disabled
                    && service.name == tunnel.tunnel_service
                    && service.tenant.is_none()
                    && !service.adopted
                    && service.vm.is_none()
                    && !service.on_host_bridge()
                    && crate::reach::kind(&self.cfg, service).as_deref() == Some("cloudflare")
                    && tunnel.connector_address(&edge.incoming).is_some()
            })
            .and_then(|(entry, service)| {
                Some(ExecTarget {
                    entry: entry.id.clone(),
                    service: service.clone(),
                    uuid: Some(kernel.service_uuid(&entry.id, &service.instance)?),
                    retained: kernel.retained_entries().ok()?,
                })
            });
        let uuid = target
            .as_ref()
            .and_then(|target| target.uuid.as_deref())
            .unwrap_or_default();
        let key = format!(
            "{}/{}/{}/{}",
            record.id, tunnel.tunnel_id, tunnel.tunnel_service, uuid
        );
        Some(Local {
            key,
            tunnel,
            target,
        })
    }

    pub(super) fn connector_view(&self, local: &Local) -> Value {
        let (alert, ack) = self
            .connectors
            .states()
            .ok()
            .and_then(|states| {
                states
                    .get(&local.key)
                    .map(|gate| (gate.alert, gate.ack.clone()))
            })
            .unwrap_or_default();
        // The readiness exec checks the live instance's running state and its tunnel connection.
        let drain_ack = ack.as_ref().is_some_and(|ack| ack.action == Action::Drain);
        let stopped = drain_ack && self.connector_stopped(local);
        let active = !stopped
            && local
                .target
                .as_ref()
                .is_some_and(|target| self.exec.cloudflare_ready(target));
        let mut view =
            json!({"tunnelId": local.tunnel.tunnel_id, "active": active, "alert": alert});
        if let Some(ack) = ack
            && (!drain_ack || stopped)
        {
            view["ack"] = json!(ack);
        }
        view
    }

    fn record_connector(
        &self,
        states: &mut BTreeMap<String, Gate>,
        event: Event,
    ) -> io::Result<()> {
        self.connectors.record(states, event, |states| {
            let kernel = self.kernel.lock().map_err(|_| lock_unavailable())?;
            let keys: BTreeSet<_> = kernel
                .entries()
                .iter()
                .filter_map(group_record)
                .filter_map(|record| self.connector_in(&record, &kernel).map(|local| local.key))
                .collect();
            let operations = self
                .connectors
                .operations
                .lock()
                .map_err(|_| lock_unavailable())?;
            Ok(states
                .iter()
                .filter(|(key, gate)| {
                    let Some((group, _)) = key.split_once('/') else {
                        return false;
                    };
                    keys.contains(*key)
                        || (gate.pending.is_some()
                            && operations
                                .get(group)
                                .is_some_and(|lock| lock.strong_count() > 0))
                })
                .map(|(key, _)| key.clone())
                .collect())
        })
    }

    pub(super) fn connector_acknowledged(&self, local: &Local, id: &str, action: Action) -> bool {
        let acknowledged = self.connectors.states().is_ok_and(|states| {
            states
                .get(&local.key)
                .and_then(|gate| gate.ack.as_ref())
                .is_some_and(|ack| ack.id == id && ack.action == action)
        });
        acknowledged && (action != Action::Drain || self.connector_stopped(local))
    }

    fn connector_stopped(&self, local: &Local) -> bool {
        self.connector_state(local.target.as_ref())
            .is_ok_and(|(_, state)| state.is_stopped())
    }

    pub(super) fn apply_rollout_connector(
        &self,
        record: &Record,
        id: &str,
        action: Action,
    ) -> io::Result<()> {
        let operation = self.connectors.operation(&record.id)?;
        let _operation = operation.lock().map_err(|_| lock_unavailable())?;
        let local = self
            .local_connector(record)
            .ok_or_else(|| io::Error::other("group connector settings changed"))?;
        self.recover_pending(&local)?;
        self.transition_connector(
            record,
            &local,
            action,
            None,
            Some(Ack {
                id: id.into(),
                action,
            }),
        )
    }

    /// The caller holds this group's operation lock. Status and unrelated writers stay independent.
    fn transition_connector(
        &self,
        record: &Record,
        local: &Local,
        action: Action,
        suppressed: Option<Suppressed>,
        ack: Option<Ack>,
    ) -> io::Result<()> {
        if action == Action::None && suppressed.is_none() {
            return Ok(());
        }
        {
            let _writes = self.writes.lock().map_err(|_| lock_unavailable())?;
            if ack.is_none()
                && self
                    .rollouts
                    .latest(&record.id)?
                    .is_some_and(|event| event.status()["state"] == "begin")
            {
                return Ok(());
            }
            if self
                .local_connector(record)
                .is_none_or(|current| current.key != local.key)
            {
                return Err(io::Error::other("group connector settings changed"));
            }
        }
        let (drained, prior, previous_suppressed) = self
            .connectors
            .states()?
            .get(&local.key)
            .map(|gate| (gate.drained, gate.ack.clone(), gate.suppressed))
            .unwrap_or_default();
        if action == Action::None && previous_suppressed == suppressed {
            return Ok(());
        }
        let mut event = Event {
            at: (self.clock)(),
            key: local.key.clone(),
            action,
            suppressed,
            ack,
            pending: false,
        };
        if action != Action::None {
            let (changer, seen) = self.connector_state(local.target.as_ref())?;
            let acknowledged = event.ack.is_some() && event.ack == prior;
            if acknowledged && reached(&seen, action) {
                return Ok(());
            }
            if let Some(ack) = &event.ack
                && action == Action::Undrain
                && !acknowledged
                && ((drained && prior.as_ref().is_none_or(|prior| prior.id != ack.id))
                    || (!drained && !seen.is_running()))
            {
                return Err(io::Error::other(
                    "the rollout does not hold the connector drain",
                ));
            }
            let desired = match action {
                Action::Drain if seen.is_running() => Some(StateAction::Stop),
                Action::Drain if seen.is_stopped() && drained => None,
                Action::Undrain if seen.is_stopped() => Some(StateAction::Start),
                Action::Undrain if seen.is_running() => None,
                _ => {
                    return Err(io::Error::other(
                        "group connector is not in a controllable state",
                    ));
                }
            };
            if let Some(desired) = desired {
                event.pending = true;
                self.record_connector(&mut *self.connectors.states()?, event.clone())?;
                let updated = changer
                    .change(&seen, desired)
                    .map_err(|_| io::Error::other("group connector state change failed"))?;
                if !reached(&updated, action) {
                    return Err(io::Error::other(
                        "group connector did not reach the requested state",
                    ));
                }
                event.pending = false;
            }
        }
        self.record_connector(&mut *self.connectors.states()?, event)
    }

    fn connector_state(
        &self,
        target: Option<&ExecTarget>,
    ) -> io::Result<(arca_incus::StateChanger, arca_incus::InstanceState)> {
        let target = target.ok_or_else(|| io::Error::other("group connector unavailable"))?;
        let changer = state_changer_for(&self.cfg, &target.service)
            .map_err(|_| io::Error::other("group connector unavailable"))?
            .with_deadline(Duration::from_secs(90));
        let seen = changer
            .read(&target.service.project, &target.service.instance)
            .map_err(|_| io::Error::other("group connector unavailable"))?;
        if seen.uuid != target.uuid
            || seen.own_config.get(KERNEL_ENTRY_KEY) != Some(&target.entry.0)
        {
            return Err(io::Error::other("group connector ownership changed"));
        }
        Ok((changer, seen))
    }

    fn recover_pending(&self, local: &Local) -> io::Result<()> {
        let Some(mut event) = self
            .connectors
            .states()?
            .get(&local.key)
            .and_then(|gate| gate.pending.clone())
        else {
            return Ok(());
        };
        let Some(incus) = &self.cfg.incus else {
            return Ok(());
        };
        let (_, seen) = self.connector_state(local.target.as_ref())?;
        if !reached(&seen, event.action) {
            let writes = arca_incus::read::writing_on(
                &arca_incus::UnixIncus::new(incus.socket.clone()),
                arca_kernel::ownership::IncusKind::Instance,
                &seen.project,
                None,
                &seen.name,
            )
            .map_err(|_| io::Error::other("group connector operations unavailable"))?;
            if !writes.is_empty() {
                return Err(io::Error::other(
                    "group connector state change is still pending",
                ));
            }
            event.action = Action::None;
            event.ack = None;
        }
        event.pending = false;
        event.at = (self.clock)();
        self.record_connector(&mut *self.connectors.states()?, event)
    }

    pub(crate) fn spawn_connector_monitor(self: &Arc<Self>) -> io::Result<()> {
        if node_only_looks(&self.cfg) {
            return Ok(());
        }
        let groups = self.clone();
        thread::Builder::new()
            .name("arca-group-connectors".into())
            .spawn(move || {
                loop {
                    let start = Instant::now();
                    groups.probe_connectors();
                    thread::sleep(PROBE_INTERVAL.saturating_sub(start.elapsed()));
                }
            })
            .map(|_| ())
    }

    fn probe_connectors(&self) {
        let Ok(kernel) = self.kernel.lock() else {
            return;
        };
        let node = kernel.node_id();
        let records: Vec<_> = kernel.entries().iter().filter_map(group_record).collect();
        drop(kernel);
        for record in records {
            let Some(local) = self.local_connector(&record) else {
                continue;
            };
            if let Err(error) = self.probe_connector(&record, node, &local) {
                eprintln!("arca: group {} connector: {error}", record.name);
            }
        }
    }

    fn probe_connector(&self, record: &Record, node: NodeId, local: &Local) -> io::Result<()> {
        let Some(member) = record.members.iter().find(|member| member.node == node) else {
            return Ok(());
        };
        let digest = record.digest();
        let peers: Vec<_> = record
            .members
            .iter()
            .filter(|peer| peer.node != node)
            .collect();
        let replies = self.read_peers(record, &peers);
        let shared = json!(digest);
        let observed = |index: usize| {
            replies[index]
                .as_ref()
                .ok()
                .filter(|value| value["id"] == record.id && value["digest"] == shared)
        };
        let operation = self.connectors.operation(&record.id)?;
        let Ok(_operation) = operation.try_lock() else {
            return Ok(());
        };
        self.recover_pending(local)?;
        let local_rollout = if record.coordinator == node {
            self.rollouts
                .latest(&record.id)?
                .map(|event| event.status())
        } else {
            None
        };
        let rollout = if record.coordinator == node {
            Some(local_rollout.as_ref().unwrap_or(&Value::Null))
        } else {
            peers
                .iter()
                .position(|peer| peer.node == record.coordinator)
                .and_then(observed)
                .map(|reply| &reply["rollout"])
        };
        let active = rollout.is_some_and(|rollout| rollout["state"] == "begin");
        if active
            && let Some(rollout) = rollout
            && let Ok(command) = serde_json::from_value::<Command>(rollout["connector"].clone())
            && command.node == node
            && command.action != Action::None
            && let Some(id) = rollout["id"].as_str()
        {
            return self.transition_connector(
                record,
                local,
                command.action,
                None,
                Some(Ack {
                    id: id.into(),
                    action: command.action,
                }),
            );
        }
        // Without verified coordinator state, permit local recovery and suppress new self-drains.
        let peer = if rollout.is_none() {
            Peer::Unreachable
        } else if peers.iter().enumerate().any(|(index, peer)| {
            observed(index).is_some_and(|reply| active_peer(peer, reply, &local.tunnel.tunnel_id))
        }) {
            Peer::Active
        } else if (0..replies.len()).any(|index| observed(index).is_none()) {
            Peer::Unreachable
        } else {
            Peer::Inactive
        };
        self.observe_connector(record, local, member, &digest, peer, active)
    }

    fn observe_connector(
        &self,
        record: &Record,
        local: &Local,
        member: &Member,
        digest: &Digest,
        peer: Peer,
        rollout_active: bool,
    ) -> io::Result<()> {
        let service = self
            .kernel
            .lock()
            .ok()
            .and_then(|kernel| local_service(&kernel, member));
        let view = self.observe(member, digest, service);
        let healthy = view["healthy"].as_bool();
        let changing = rollout_active || view["updating"] == true;
        let running = if let Some(target) = &local.target {
            self.connector_state(Some(target))?.1.is_running()
        } else {
            false
        };
        let (action, suppressed) = {
            let mut states = self.connectors.states()?;
            let gate = states.entry(local.key.clone()).or_default();
            if gate.drained && running {
                if !changing && healthy == Some(false) && peer == Peer::Active {
                    // Incus autostart or a manual start bypassed the drain.
                    drop(states);
                    return self.transition_connector(record, local, Action::Drain, None, None);
                }
                if healthy == Some(true) || peer != Peer::Active {
                    // The connector already serves. Clear the stale drain without starting anything.
                    return self.record_connector(
                        &mut states,
                        Event {
                            at: (self.clock)(),
                            key: local.key.clone(),
                            action: Action::Undrain,
                            suppressed: None,
                            ack: None,
                            pending: false,
                        },
                    );
                }
            }
            match healthy {
                Some(healthy) => gate.observe(healthy, peer, changing),
                None => {
                    gate.passes = 0;
                    gate.failures = 0;
                    return Ok(());
                }
            }
        };
        self.transition_connector(record, local, action, suppressed, None)
    }
}

fn reached(seen: &arca_incus::InstanceState, action: Action) -> bool {
    match action {
        Action::Drain => seen.is_stopped(),
        Action::Undrain => seen.is_running(),
        Action::None => false,
    }
}

pub(super) fn active_peer(member: &Member, reply: &Value, tunnel_id: &str) -> bool {
    let view = peer_view(member, reply);
    view["healthy"] == true
        && view["state"] == "running"
        && reply["connector"]["active"] == true
        && reply["connector"]["tunnelId"]
            .as_str()
            .is_some_and(|id| id.eq_ignore_ascii_case(tunnel_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::rollout::integration::{CONNECTOR, Rig};
    use arca_netproject::PROJECT;
    use std::sync::atomic::Ordering;

    const ROLLOUT: &str = "rollout";

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(fresh_nonce().unwrap());
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn apply(gate: &mut Gate, action: Action) {
        gate.apply(Event {
            at: 0,
            key: "test".into(),
            action,
            suppressed: None,
            ack: None,
            pending: false,
        });
    }

    #[test]
    fn unhealthy_or_unreachable_peers_never_allow_self_drain() {
        for (peer, reason) in [
            (Peer::Inactive, Suppressed::NoHealthyPeer),
            (Peer::Unreachable, Suppressed::PeerUnreachable),
        ] {
            let mut gate = Gate::default();
            for _ in 0..2 {
                assert_eq!(gate.observe(false, peer, false), (Action::None, None));
            }
            for _ in 0..4 {
                assert_eq!(
                    gate.observe(false, peer, false),
                    (Action::None, Some(reason))
                );
            }
            assert!(!gate.drained);
            assert!(!gate.alert);
        }
    }

    #[test]
    fn three_failures_drain_and_two_consecutive_passes_clear_the_alert() {
        let mut gate = Gate::default();
        for _ in 0..2 {
            assert_eq!(gate.observe(false, Peer::Active, false).0, Action::None);
        }
        assert_eq!(gate.observe(false, Peer::Active, false).0, Action::Drain);
        apply(&mut gate, Action::Drain);
        assert!(gate.alert);
        for sample in [true, false, true] {
            assert_eq!(
                gate.observe(sample, Peer::Unreachable, false).0,
                Action::None
            );
        }
        assert_eq!(
            gate.observe(true, Peer::Unreachable, false).0,
            Action::Undrain
        );
        apply(&mut gate, Action::Undrain);
        assert!(!gate.alert);
        assert!(!gate.drained);
    }

    #[test]
    fn flapping_and_rollout_windows_reset_probe_streaks() {
        let mut gate = Gate::default();
        for sample in [false, false, true, false, false] {
            assert_eq!(gate.observe(sample, Peer::Active, false).0, Action::None);
        }
        for _ in 0..10 {
            assert_eq!(gate.observe(false, Peer::Active, true).0, Action::None);
        }
        assert_eq!(gate.observe(false, Peer::Active, false).0, Action::None);
        apply(&mut gate, Action::Drain);
        for _ in 0..10 {
            assert_eq!(gate.observe(true, Peer::Active, true).0, Action::None);
        }
        assert_eq!(gate.observe(true, Peer::Active, false).0, Action::None);
        assert_eq!(gate.observe(true, Peer::Active, false).0, Action::Undrain);
    }

    #[test]
    fn a_rollout_drained_member_recovers_after_two_healthy_probes_without_its_coordinator() {
        let rig = Rig::new(false);
        let local = rig.groups.local_connector(&rig.record).unwrap();
        let probe = || {
            rig.groups
                .probe_connector(&rig.record, rig.local_node, &local)
                .unwrap();
        };
        probe(); // A healthy observation before the drain cannot count toward its recovery.
        rig.groups
            .apply_rollout_connector(&rig.record, ROLLOUT, Action::Drain)
            .unwrap();
        assert!(
            rig.groups
                .connector_acknowledged(&local, ROLLOUT, Action::Drain)
        );
        rig.set_peer_reachable(false);
        for _ in 1..PASS_THRESHOLD {
            probe();
            assert!(rig.groups.connector_stopped(&local));
        }
        probe();
        rig.script_ready([0]);
        assert_eq!(rig.groups.connector_view(&local)["active"], true);
        assert!(!rig.groups.connectors.states().unwrap()[&local.key].drained);
        assert_eq!(
            rig.fake.state_actions(PROJECT, CONNECTOR),
            ["stop", "start"]
        );
    }

    #[test]
    fn an_external_start_is_drained_again_when_the_member_is_unhealthy_and_a_peer_is_active() {
        let rig = Rig::new(true);
        let local = rig.groups.local_connector(&rig.record).unwrap();
        rig.groups
            .apply_rollout_connector(&rig.record, ROLLOUT, Action::Drain)
            .unwrap();
        rig.fake.set_instance_status(PROJECT, CONNECTOR, "Running");
        rig.healthy.store(false, Ordering::Relaxed);
        rig.groups
            .probe_connector(&rig.record, rig.local_node, &local)
            .unwrap();
        assert!(rig.groups.connector_stopped(&local));
        assert!(rig.groups.connectors.states().unwrap()[&local.key].drained);
        assert_eq!(rig.fake.state_actions(PROJECT, CONNECTOR), ["stop", "stop"]);
    }

    #[test]
    fn an_external_start_on_a_healthy_member_is_active_and_clears_the_stale_drain() {
        let rig = Rig::new(true);
        let local = rig.groups.local_connector(&rig.record).unwrap();
        rig.groups
            .apply_rollout_connector(&rig.record, ROLLOUT, Action::Drain)
            .unwrap();
        rig.fake.set_instance_status(PROJECT, CONNECTOR, "Running");
        rig.script_ready([0, 0]);
        let view = rig.groups.connector_view(&local);
        assert_eq!(view["active"], true);
        assert!(view.get("ack").is_none());
        rig.groups
            .probe_connector(&rig.record, rig.local_node, &local)
            .unwrap();
        assert!(!rig.groups.connectors.states().unwrap()[&local.key].drained);
        assert_eq!(rig.groups.connector_view(&local)["active"], true);
        assert_eq!(rig.fake.state_actions(PROJECT, CONNECTOR), ["stop"]);
    }

    #[test]
    fn a_pending_connector_stop_leaves_writes_and_connector_status_available() {
        let rig = Rig::new(true);
        let operation = rig.fake.hold_state(PROJECT, CONNECTOR);
        let groups = &rig.groups;
        let local = groups.local_connector(&rig.record).unwrap();
        thread::scope(|scope| {
            let worker =
                scope.spawn(|| groups.apply_rollout_connector(&rig.record, ROLLOUT, Action::Drain));
            let deadline = Instant::now() + Duration::from_secs(5);
            while rig.fake.state_actions(PROJECT, CONNECTOR).is_empty() && Instant::now() < deadline
            {
                thread::sleep(Duration::from_millis(10));
            }
            let sent = !rig.fake.state_actions(PROJECT, CONNECTOR).is_empty();
            let writes_free = groups.writes.try_lock().is_ok();
            let states_free = groups.connectors.states.try_lock().is_ok();
            let status = states_free.then(|| groups.connector_view(&local));
            rig.fake.release_operation(&operation);
            worker.join().unwrap().unwrap();

            assert!(sent && writes_free && states_free);
            assert_eq!(status.unwrap()["active"], false);
        });
    }

    #[test]
    fn connector_journal_requires_a_regular_private_file_and_recovers_a_drain() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let scratch = Scratch::new();
        let journal = Connectors::new(&scratch.0);
        symlink(scratch.0.join("target"), &journal.path).unwrap();
        assert!(journal.open(true).is_err());
        std::fs::remove_file(&journal.path).unwrap();
        let mut file = journal.open(true).unwrap();
        assert_eq!(file.metadata().unwrap().mode() & 0o7777, 0o600);
        append(
            &mut file,
            &Event {
                at: 1,
                key: "test".into(),
                action: Action::Drain,
                suppressed: None,
                ack: None,
                pending: false,
            },
        )
        .unwrap();
        file.write_all(b"{partial").unwrap();
        journal.recover().unwrap();
        assert!(journal.states.lock().unwrap()["test"].alert);
        assert!(
            std::fs::read_to_string(&journal.path)
                .unwrap()
                .ends_with('\n')
        );
        std::fs::set_permissions(&journal.path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(journal.open(false).is_err());
    }

    #[test]
    fn connector_journal_rotation_keeps_live_drains_and_pending_operations() {
        let scratch = Scratch::new();
        let journal = Connectors::new(&scratch.0);
        let event = |key: &str, action, pending| Event {
            at: 1,
            key: key.into(),
            action,
            suppressed: None,
            ack: Some(Ack {
                id: ROLLOUT.into(),
                action,
            }),
            pending,
        };
        {
            let mut states = journal.states().unwrap();
            let retain_all = |states: &BTreeMap<String, Gate>| Ok(states.keys().cloned().collect());
            for prior in [
                event("live", Action::Drain, false),
                event("live", Action::Undrain, true),
                event("retired", Action::Drain, false),
            ] {
                journal.record(&mut states, prior, retain_all).unwrap();
            }
            journal
                .open(false)
                .unwrap()
                .set_len(MAX_JOURNAL_BYTES + 1)
                .unwrap();
            journal
                .record(&mut states, event("new", Action::Drain, false), |_| {
                    Ok(BTreeSet::from(["live".into()]))
                })
                .unwrap();
        }
        let recovered = Connectors::new(&scratch.0);
        recovered.recover().unwrap();
        let states = recovered.states().unwrap();
        assert_eq!(
            states.keys().map(String::as_str).collect::<Vec<_>>(),
            ["live", "new"]
        );
        let live = &states["live"];
        assert!(live.drained);
        assert_eq!(live.ack, event("live", Action::Drain, false).ack);
        assert_eq!(live.pending.as_ref().unwrap().action, Action::Undrain);
        assert!(recovered.open(false).unwrap().metadata().unwrap().len() < 1024);
    }
}
