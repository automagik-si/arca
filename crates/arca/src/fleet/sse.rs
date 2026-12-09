//! Canvas wire projection and replay. The encoder accepts only fleet telemetry DTOs.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    convert::Infallible,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use arca_mcp::http::FLEET_STREAM_LIFETIME;
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use tokio::sync::watch;

use super::{
    heartbeat::{Cap, CapacityState, Class, Cpu, Engine, Gpu, Mem, Os, Pool, Vmm, Warm, lower_hex},
    place::Terms,
    view::{Liveness, Observed},
};

const LIMIT: usize = 16_384;
const REPLAY: usize = 4096;
const KEEPALIVE: Duration = Duration::from_secs(15);
const WINDOW: Duration = Duration::from_secs(1);

/// An opaque identifier with no string constructor. Only a fixed digest reaches JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id([u8; 16]);

impl Id {
    pub fn of(value: &str) -> Self {
        let hash = blake3::hash(value.as_bytes());
        Self(hash.as_bytes()[..16].try_into().expect("digest length"))
    }
}

impl Serialize for Id {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

/// A verified Link public identity. The textual representation is fixed at 64 hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NodeId(pub iroh::EndpointId);

impl Serialize for NodeId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(untagged)]
pub enum State {
    Live(Liveness),
    Capacity(CapacityState),
    Removed(Removal),
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Removal {
    Removed,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Lifecycle {
    Booting,
    Running,
    Draining,
    Destroyed,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    Started,
    Completed,
    Refused,
    Failed,
    Released,
    Conflict,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RequestKind {
    App,
    Function,
    Runner,
    Workspace,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Step {
    Prepare,
    Copy,
    Verify,
    Stage,
    Reboot,
    Rollback,
    Rebuild,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SpillReason {
    Capacity,
    Deadline,
    Drain,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportLane {
    Cold,
    Warm,
    Live,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    v: u8,
    cluster_id: Id,
    node_id: NodeId,
    name: String,
    boot_id: Id,
    seq: u64,
    at_ms: u64,
    age_ms: u64,
    liveness: Liveness,
    state: CapacityState,
    os: Os,
    vmm: Vmm,
    caps: Vec<Cap>,
    tags: BTreeMap<String, String>,
    cpu: Cpu,
    mem: Mem,
    engine: Engine,
    gpus: Vec<Gpu>,
    gpu_count: Option<u32>,
    pools: Vec<Pool>,
    pool_count: Option<u32>,
    classes_digest: Id,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Room {
    pub cpu_milli: u64,
    pub mem_mib: u64,
    pub instances: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassRow {
    node_id: NodeId,
    key: String,
    image: String,
    role: String,
    runtime: Cap,
    cpu_milli: u64,
    mib: u64,
    warm: Warm,
    running: u64,
}

impl ClassRow {
    fn from_class(node_id: NodeId, class: &Class) -> Self {
        Self {
            node_id,
            key: class.key.clone(),
            image: class.image.clone(),
            role: class.role.clone(),
            runtime: class.runtime,
            cpu_milli: class.cpu_milli,
            mib: class.mib,
            warm: class.warm,
            running: class.running,
        }
    }
}

impl From<Observed<'_>> for Node {
    fn from(view: Observed<'_>) -> Self {
        let hb = view.heartbeat;
        Self {
            v: hb.v,
            cluster_id: Id::of(&hb.cluster_id),
            node_id: NodeId(hb.node_id.parse().expect("verified node identity")),
            name: hb.name.clone(),
            boot_id: Id::of(&hb.boot_id),
            seq: hb.seq,
            at_ms: hb.at_ms,
            age_ms: view.age.as_millis().try_into().unwrap_or(u64::MAX),
            liveness: view.liveness,
            state: hb.state,
            os: hb.os.clone(),
            vmm: hb.vmm.clone(),
            caps: hb.caps.iter().copied().collect(),
            tags: hb.tags.clone(),
            cpu: hb.cpu.clone(),
            mem: hb.mem.clone(),
            engine: hb.engine.clone(),
            gpus: hb.gpus.clone(),
            gpu_count: hb.gpu_count,
            pools: hb.pools.clone(),
            pool_count: hb.pool_count,
            classes_digest: Id::of(&hb.classes_digest),
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "event", content = "data", rename_all_fields = "camelCase")]
pub enum Event {
    #[serde(rename = "fleet.snapshot")]
    Snapshot {
        snapshot_id: EventId,
        page: usize,
        pages: usize,
        last: bool,
        at_ms: u64,
        nodes: Vec<Node>,
        classes: Vec<ClassRow>,
    },
    #[serde(rename = "node.heartbeat")]
    Heartbeat(Box<Node>),
    #[serde(rename = "node.state")]
    NodeState {
        node_id: NodeId,
        from: State,
        to: State,
        at_ms: u64,
    },
    #[serde(rename = "class.warm")]
    ClassWarm {
        node_id: NodeId,
        key: String,
        image: String,
        role: String,
        from: Warm,
        to: Warm,
        at_ms: u64,
    },
    #[serde(rename = "pool.usage")]
    PoolUsage {
        node_id: NodeId,
        pool: String,
        held: Option<Room>,
        free: Room,
        queue: u32,
        restores_per_sec: u32,
        restore_p50_ms: u32,
        created: u64,
        destroyed: u64,
    },
    #[serde(rename = "instance.lifecycle")]
    InstanceLifecycle {
        node_id: NodeId,
        pool: Id,
        instance_id: Id,
        state: Lifecycle,
        boot_ms: u64,
        ram_mib: u64,
        at_ms: u64,
    },
    #[serde(rename = "place.decision")]
    PlaceDecision {
        request_kind: RequestKind,
        chosen: Option<NodeId>,
        asked: Vec<NodeId>,
        refused: Vec<NodeId>,
        terms: DecisionTerms,
    },
    #[serde(rename = "spill")]
    Spill {
        from: NodeId,
        to: Option<NodeId>,
        pool: Id,
        reason: SpillReason,
        outcome: Outcome,
    },
    #[serde(rename = "lease")]
    Lease {
        resource_id: Id,
        epoch: u64,
        holder_node_id: NodeId,
        fence_target_node_id: Option<NodeId>,
        outcome: Outcome,
    },
    #[serde(rename = "import.progress")]
    ImportProgress {
        wave: Id,
        vm: Id,
        lane: ImportLane,
        step: Step,
        copied_mib: u64,
        total_mib: u64,
        outcome: Outcome,
    },
    #[serde(rename = "os.update")]
    OsUpdate {
        node_id: NodeId,
        from: Id,
        to: Id,
        step: Step,
        classes_ready: u64,
        classes_total: u64,
    },
}

#[derive(Serialize)]
pub struct DecisionTerms {
    #[serde(rename = "W")]
    w: i32,
    #[serde(rename = "A")]
    a: i32,
    #[serde(rename = "H")]
    h: i32,
    #[serde(rename = "P")]
    p: i32,
    #[serde(rename = "D")]
    d: i32,
    #[serde(rename = "T")]
    t: i32,
}

impl From<Terms> for DecisionTerms {
    fn from(Terms { w, a, h, p, d, t }: Terms) -> Self {
        Self { w, a, h, p, d, t }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventId {
    epoch: u64,
    seq: u64,
}

impl fmt::Display for EventId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:016x}-{}", self.epoch, self.seq)
    }
}

impl Serialize for EventId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl EventId {
    fn parse(value: &str) -> Option<Self> {
        let (epoch, seq) = value.split_once('-')?;
        if !lower_hex(epoch, 16) || seq.starts_with('0') || !seq.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        Some(Self {
            epoch: u64::from_str_radix(epoch, 16).ok()?,
            seq: seq.parse().ok()?,
        })
    }
}

struct Epoch(u64);

impl Default for Epoch {
    fn default() -> Self {
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes).expect("fleet stream epoch entropy");
        Self(u64::from_ne_bytes(bytes))
    }
}

fn encode(id: EventId, event: &Event) -> Option<Bytes> {
    #[derive(serde::Deserialize)]
    struct Tagged<'a> {
        event: &'a str,
        #[serde(borrow)]
        data: &'a serde_json::value::RawValue,
    }
    let json = serde_json::to_string(event).ok()?;
    let frame: Tagged<'_> = serde_json::from_str(&json).ok()?;
    let wire = format!("id: {id}\nevent: {}\ndata: {}\n\n", frame.event, frame.data);
    (wire.len() <= LIMIT).then(|| Bytes::from(wire))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rate {
    Heartbeat(NodeId),
    Usage(NodeId, Id),
    Lifecycle(NodeId, Id),
    Placement,
}

#[derive(Default)]
struct Feed {
    epoch: Epoch,
    id: u64,
    dropped: u64,
    ring: VecDeque<(u64, Bytes)>,
    partial_snapshots: VecDeque<std::ops::Range<u64>>,
    windows: BTreeMap<Rate, VecDeque<Instant>>,
    totals: BTreeMap<(NodeId, Id), (u64, u64)>,
    nodes: BTreeMap<NodeId, Node>,
    heartbeat_versions: BTreeMap<NodeId, (Id, u64)>,
    pool_samples: BTreeMap<(NodeId, Id), ((Id, u64), Pool)>,
    classes: BTreeMap<(NodeId, String), ClassRow>,
}

impl Feed {
    fn emit(&mut self, mut event: Event, now: Instant) -> bool {
        let rate = match &mut event {
            Event::Heartbeat(node) => Some((Rate::Heartbeat(node.node_id), 1)),
            Event::PoolUsage {
                node_id,
                pool,
                created,
                destroyed,
                ..
            } => {
                let key = (*node_id, Id::of(pool));
                (*created, *destroyed) = self.totals.get(&key).copied().unwrap_or_default();
                Some((Rate::Usage(key.0, key.1), 1))
            }
            Event::InstanceLifecycle {
                node_id,
                pool,
                state,
                ..
            } => {
                match state {
                    Lifecycle::Booting => {
                        let created = &mut self.totals.entry((*node_id, *pool)).or_default().0;
                        *created = created.saturating_add(1);
                    }
                    Lifecycle::Destroyed => {
                        let destroyed = &mut self.totals.entry((*node_id, *pool)).or_default().1;
                        *destroyed = destroyed.saturating_add(1);
                    }
                    Lifecycle::Running | Lifecycle::Draining => {}
                }
                Some((Rate::Lifecycle(*node_id, *pool), 20))
            }
            Event::PlaceDecision { .. } => Some((Rate::Placement, 10)),
            _ => None,
        };
        let id = self.id.checked_add(1).expect("SSE sequence exhausted");
        let Some(frame) = encode(self.event_id(id), &event) else {
            return false;
        };
        if let Some((key, cap)) = rate {
            self.windows.retain(|_, times| {
                times.retain(|time| now.saturating_duration_since(*time) < WINDOW);
                !times.is_empty()
            });
            let times = self.windows.entry(key).or_default();
            if times.len() >= cap {
                return false;
            }
            times.push_back(now);
            if let Rate::Usage(node, pool) = key {
                self.totals.remove(&(node, pool));
            }
        }
        if let Event::Heartbeat(node) = &event {
            self.heartbeat_versions
                .insert(node.node_id, (node.boot_id, node.seq));
        }
        self.id = id;
        self.ring.push_back((id, frame));
        if self.ring.len() > REPLAY {
            self.dropped = self
                .dropped
                .max(self.ring.pop_front().expect("full ring").0);
        }
        true
    }

    fn event_id(&self, seq: u64) -> EventId {
        EventId {
            epoch: self.epoch.0,
            seq,
        }
    }

    fn snapshot(&mut self, now: u64) -> Vec<Bytes> {
        // Each page gets its own ID. A reconnect from an incomplete snapshot starts a new snapshot.
        // Live replay retains only published events, independently of private snapshot pages.
        let mut pages = Vec::new();
        let mut rows = SnapshotPage::default();
        let largest_id = self.event_id(u64::MAX);
        let overhead = encode(
            largest_id,
            &Event::Snapshot {
                snapshot_id: largest_id,
                page: usize::MAX,
                pages: usize::MAX,
                last: false,
                at_ms: now,
                nodes: Vec::new(),
                classes: Vec::new(),
            },
        )
        .expect("snapshot header fits")
        .len();
        let mut size = overhead;
        for (node, class) in self
            .nodes
            .values()
            .map(|node| (Some(node), None))
            .chain(self.classes.values().map(|class| (None, Some(class))))
        {
            let row_size = if let Some(node) = node {
                serde_json::to_vec(node).expect("node serializes").len()
            } else {
                serde_json::to_vec(&class.expect("class row"))
                    .expect("class serializes")
                    .len()
            } + 1;
            if size + row_size > LIMIT && (!rows.nodes.is_empty() || !rows.classes.is_empty()) {
                pages.push(std::mem::take(&mut rows));
                size = overhead;
            }
            rows.nodes.extend(node.cloned());
            rows.classes.extend(class.cloned());
            size += row_size;
        }
        pages.push(rows);
        let total = pages.len();
        let first = self.id.checked_add(1).expect("SSE sequence exhausted");
        self.id = self
            .id
            .checked_add(total as u64)
            .expect("SSE sequence exhausted");
        let snapshot_id = self.event_id(first);
        if first < self.id {
            self.partial_snapshots.push_back(first..self.id);
            if self.partial_snapshots.len() > REPLAY {
                let expired = self
                    .partial_snapshots
                    .pop_front()
                    .expect("bounded snapshot history");
                self.dropped = self.dropped.max(expired.end - 1);
            }
        }
        pages
            .into_iter()
            .enumerate()
            .map(|(index, rows)| {
                let page = index + 1;
                let event = Event::Snapshot {
                    snapshot_id,
                    page,
                    pages: total,
                    last: page == total,
                    at_ms: now,
                    nodes: rows.nodes,
                    classes: rows.classes,
                };
                encode(self.event_id(first + index as u64), &event)
                    .expect("bounded snapshot projection")
            })
            .collect()
    }

    fn resume(&mut self, after: Option<EventId>) -> (EventId, Vec<Bytes>) {
        let frames = match after {
            Some(after)
                if after.epoch == self.epoch.0
                    && self.dropped < after.seq
                    && after.seq <= self.id
                    && !self
                        .partial_snapshots
                        .iter()
                        .any(|range| range.contains(&after.seq)) =>
            {
                self.ring
                    .iter()
                    .filter(|(id, _)| *id > after.seq)
                    .map(|(_, frame)| frame.clone())
                    .collect()
            }
            _ => self.snapshot(crate::handlers::now_ms()),
        };
        (self.event_id(self.id), frames)
    }
}

#[derive(Default)]
struct SnapshotPage {
    nodes: Vec<Node>,
    classes: Vec<ClassRow>,
}

#[derive(Clone)]
pub struct Hub {
    feed: Arc<Mutex<Feed>>,
    change: watch::Sender<()>,
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            feed: Arc::default(),
            change: watch::channel(()).0,
        }
    }
}

impl Hub {
    pub fn emit(&self, event: Event, now: Instant) -> bool {
        let sent = self.feed.lock().expect("fleet feed").emit(event, now);
        if sent {
            self.change.send_replace(());
        }
        sent
    }

    pub(crate) fn update<'a>(
        &self,
        view: impl Iterator<Item = Observed<'a>>,
        now: Instant,
        at_ms: u64,
    ) {
        let mut feed = self.feed.lock().expect("fleet feed");
        let mut nodes = BTreeMap::new();
        let mut classes = BTreeMap::new();
        let mut events = Vec::new();
        let mut pool_events = Vec::new();
        let mut pools = BTreeSet::new();
        for observed in view {
            let node = Node::from(observed);
            let node_id = node.node_id;
            let old = feed.nodes.get(&node_id);
            if let Some(old) = old {
                if old.liveness != node.liveness {
                    events.push(Event::NodeState {
                        node_id,
                        from: State::Live(old.liveness),
                        to: State::Live(node.liveness),
                        at_ms,
                    });
                }
                if old.state != node.state {
                    events.push(Event::NodeState {
                        node_id,
                        from: State::Capacity(old.state),
                        to: State::Capacity(node.state),
                        at_ms,
                    });
                }
            }
            let version = (node.boot_id, node.seq);
            if feed.heartbeat_versions.get(&node_id) != Some(&version) {
                events.push(Event::Heartbeat(Box::new(node.clone())));
            }
            for pool in observed.pools() {
                let key = (node_id, Id::of(&pool.pool));
                pools.insert(key);
                if feed
                    .pool_samples
                    .get(&key)
                    .is_none_or(|(sent_version, sent)| *sent_version != version || sent != pool)
                    || feed.totals.contains_key(&key)
                {
                    pool_events.push((
                        key,
                        version,
                        pool,
                        Event::PoolUsage {
                            node_id,
                            pool: pool.pool.clone(),
                            held: None,
                            free: Room {
                                cpu_milli: pool.free_cpu_milli,
                                mem_mib: pool.free_mem_mib,
                                instances: pool.free_instances,
                            },
                            queue: pool.queue,
                            restores_per_sec: node.engine.restores_per_sec,
                            restore_p50_ms: node.engine.restore_p50_ms,
                            created: 0,
                            destroyed: 0,
                        },
                    ));
                }
            }
            for class in observed.classes {
                let row = ClassRow::from_class(node_id, class);
                let key = (node_id, row.key.clone());
                let from = feed.classes.get(&key).map_or(Warm::Absent, |old| old.warm);
                if from != row.warm {
                    events.push(Event::ClassWarm {
                        node_id,
                        key: row.key.clone(),
                        image: row.image.clone(),
                        role: row.role.clone(),
                        from,
                        to: row.warm,
                        at_ms,
                    });
                }
                classes.insert(key, row);
            }
            nodes.insert(node_id, node);
        }
        for (key, row) in &feed.classes {
            if !classes.contains_key(key) && row.warm != Warm::Absent {
                events.push(Event::ClassWarm {
                    node_id: row.node_id,
                    key: row.key.clone(),
                    image: row.image.clone(),
                    role: row.role.clone(),
                    from: row.warm,
                    to: Warm::Absent,
                    at_ms,
                });
            }
        }
        for (id, old) in &feed.nodes {
            if !nodes.contains_key(id) {
                events.push(Event::NodeState {
                    node_id: *id,
                    from: State::Live(old.liveness),
                    to: State::Removed(Removal::Removed),
                    at_ms,
                });
            }
        }
        feed.heartbeat_versions
            .retain(|id, _| nodes.contains_key(id));
        feed.pool_samples.retain(|key, _| pools.contains(key));
        feed.nodes = nodes;
        feed.classes = classes;
        let mut updated = false;
        for event in events {
            updated |= feed.emit(event, now);
        }
        for (key, version, pool, event) in pool_events {
            if feed.emit(event, now) {
                feed.pool_samples.insert(key, (version, pool.clone()));
                updated = true;
            }
        }
        if updated {
            self.change.send_replace(());
        }
    }

    pub fn response(&self, headers: &HeaderMap) -> Response {
        let after = headers
            .get("last-event-id")
            .and_then(|header| header.to_str().ok())
            .and_then(EventId::parse);
        let deadline = tokio::time::Instant::now() + FLEET_STREAM_LIFETIME;
        let change = self.change.subscribe();
        let feed = self.feed.clone();
        let (cursor, pending) = feed.lock().expect("fleet feed").resume(after);
        let events = futures_util::stream::unfold(
            (cursor, VecDeque::from(pending), feed, change),
            move |(mut cursor, mut pending, feed, mut change)| async move {
                let frame = loop {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return None;
                    }
                    if let Some(frame) = pending.pop_front() {
                        break frame;
                    }
                    match tokio::time::timeout_at((now + KEEPALIVE).min(deadline), change.changed())
                        .await
                    {
                        Ok(Ok(())) => {
                            let (id, frames) =
                                feed.lock().expect("fleet feed").resume(Some(cursor));
                            cursor = id;
                            pending = frames.into();
                        }
                        Ok(Err(_)) => return None,
                        Err(_) if tokio::time::Instant::now() >= deadline => return None,
                        Err(_) => break Bytes::from_static(b": keepalive\n\n"),
                    }
                };
                Some((Ok::<_, Infallible>(frame), (cursor, pending, feed, change)))
            },
        );
        (
            [
                (header::CONTENT_TYPE, "text/event-stream"),
                (header::CACHE_CONTROL, "no-cache"),
                (header::HeaderName::from_static("x-accel-buffering"), "no"),
            ],
            Body::from_stream(events),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use futures_util::StreamExt as _;
    use iroh::SecretKey;
    use serde_json::Value;

    fn read(frame: &[u8]) -> (EventId, String, Value) {
        let text = std::str::from_utf8(frame).unwrap();
        let mut lines = text.lines();
        let id = EventId::parse(lines.next().unwrap().strip_prefix("id: ").unwrap()).unwrap();
        let name = lines
            .next()
            .unwrap()
            .strip_prefix("event: ")
            .unwrap()
            .to_owned();
        let data =
            serde_json::from_str(lines.next().unwrap().strip_prefix("data: ").unwrap()).unwrap();
        (id, name, data)
    }

    fn observation(hb: &super::super::heartbeat::Heartbeat) -> Observed<'_> {
        Observed {
            heartbeat: hb,
            liveness: Liveness::Fresh,
            age: Duration::ZERO,
            classes: &[],
            overflow: None,
        }
    }

    fn event() -> Event {
        Event::OsUpdate {
            node_id: NodeId(SecretKey::from_bytes(&[3; 32]).public()),
            from: Id::of("old"),
            to: Id::of("new"),
            step: Step::Rebuild,
            classes_ready: 1,
            classes_total: 2,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn snapshot_replay_ring_gap_and_keepalive() {
        let hub = Hub::default();
        let mut stream = hub
            .response(&HeaderMap::new())
            .into_body()
            .into_data_stream();
        let (cursor, event_name, json) = read(&stream.next().await.unwrap().unwrap());
        assert_eq!(event_name, "fleet.snapshot");
        assert_eq!(json["nodes"].as_array().unwrap().len(), 0);
        for _ in 0..REPLAY {
            assert!(hub.emit(event(), Instant::now()));
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            "last-event-id",
            HeaderValue::from_str(&cursor.to_string()).unwrap(),
        );
        let mut replay = hub.response(&headers).into_body().into_data_stream();
        let first = read(&replay.next().await.unwrap().unwrap());
        assert_eq!(
            (first.0.seq, first.1.as_str()),
            (cursor.seq + 1, "os.update")
        );
        assert!(hub.emit(event(), Instant::now()));
        let mut gap = hub.response(&headers).into_body().into_data_stream();
        let snapshot = read(&gap.next().await.unwrap().unwrap());
        assert_eq!(snapshot.1, "fleet.snapshot");
        assert!(snapshot.0.seq > first.0.seq);
        let start = tokio::time::Instant::now();
        assert_eq!(
            gap.next().await.unwrap().unwrap().as_ref(),
            b": keepalive\n\n"
        );
        assert_eq!(start.elapsed(), Duration::from_secs(15));
        assert!(hub.emit(event(), Instant::now()));
        let live = read(&gap.next().await.unwrap().unwrap());
        assert_eq!(
            (live.0.seq, live.1.as_str()),
            (snapshot.0.seq + 1, "os.update")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn streams_close_at_the_deadline_and_resume_from_the_last_id() {
        let hub = Hub::default();
        let start = tokio::time::Instant::now();
        let mut stream = hub
            .response(&HeaderMap::new())
            .into_body()
            .into_data_stream();
        let (last, _, _) = read(&stream.next().await.unwrap().unwrap());
        tokio::time::advance(Duration::from_secs(299)).await;
        assert!(hub.emit(event(), Instant::now()));
        let before_deadline = read(&stream.next().await.unwrap().unwrap());
        assert_eq!(before_deadline.0.seq, last.seq + 1);
        assert!(stream.next().await.is_none());
        assert_eq!(start.elapsed(), Duration::from_secs(300));

        assert!(hub.emit(event(), Instant::now()));
        let mut headers = HeaderMap::new();
        headers.insert(
            "last-event-id",
            HeaderValue::from_str(&before_deadline.0.to_string()).unwrap(),
        );
        let mut stream = hub.response(&headers).into_body().into_data_stream();
        let (id, event, _) = read(&stream.next().await.unwrap().unwrap());
        assert_eq!((id.seq, event.as_str()), (last.seq + 2, "os.update"));
    }

    #[tokio::test]
    async fn restart_epoch_and_malformed_ids_always_get_a_fresh_snapshot() {
        let previous = Hub::default();
        for _ in 0..3 {
            assert!(previous.emit(event(), Instant::now()));
        }
        let old_id = previous.feed.lock().unwrap().event_id(3);
        let current = Hub::default();
        for _ in 0..10 {
            assert!(current.emit(event(), Instant::now()));
        }
        for (index, last) in [old_id.to_string(), "3".into(), "0000000000000001-+3".into()]
            .iter()
            .enumerate()
        {
            let mut headers = HeaderMap::new();
            headers.insert("last-event-id", HeaderValue::from_str(last).unwrap());
            let mut stream = current.response(&headers).into_body().into_data_stream();
            let (id, event, data) = read(&stream.next().await.unwrap().unwrap());
            assert_ne!(id.epoch, old_id.epoch);
            assert_eq!(id.seq, 11 + index as u64);
            assert_eq!(event, "fleet.snapshot");
            assert_eq!(data["snapshotId"], id.to_string());
        }
    }

    #[test]
    fn a_same_boot_directory_update_preserves_warm_placement_and_emits_only_changed_rows() {
        use crate::fleet::{
            heartbeat::Classes,
            place::{Distance, Node, Request, rank},
            tests::{class, heartbeat},
            view::{Directory, Thresholds},
        };
        let key = SecretKey::from_bytes(&[4; 32]);
        let paired = BTreeSet::from([key.public()]);
        let mut hb = heartbeat(&key);
        let mut directory = Directory::new(hb.cluster_id.clone(), Thresholds::default());
        let hub = Hub::default();
        let now = Instant::now();
        let limit = 1024;
        let mut ingest = |wire: &[u8], at| {
            directory
                .receive(wire, &paired, key.public(), true, 2048, at)
                .unwrap();
            hub.update(directory.observe(at), at, 0);
            directory
                .observe(at)
                .next()
                .unwrap()
                .classes
                .iter()
                .map(|class| {
                    let request = Request {
                        class: class.key.clone(),
                        pool: "pool".into(),
                        ..Request::default()
                    };
                    rank(
                        &request,
                        &[Node {
                            observed: directory.observe(at).next().unwrap(),
                            distance: Distance::Local,
                        }],
                    )[0]
                    .terms
                    .w
                })
                .collect::<Vec<_>>()
        };
        let mut rows: Vec<_> = (0..10).map(|index| class(index, Warm::Ready)).collect();
        let (wire, classes) = Classes::prepare(&mut hb, rows.clone(), &key).unwrap();
        assert!(ingest(&wire, now).is_empty());
        for chunk in classes
            .signed_chunks(&key, &hb.cluster_id, &hb.boot_id, limit)
            .unwrap()
        {
            ingest(&chunk, now);
        }
        let cursor = hub.feed.lock().unwrap().id;
        rows.push(class(10, Warm::Ready));
        let later = now + Duration::from_secs(2);
        hb.seq += 1;
        let (wire, classes) = Classes::prepare(&mut hb, rows, &key).unwrap();
        assert_eq!(ingest(&wire, later), [2; 10]);
        let chunks = classes
            .signed_chunks(&key, &hb.cluster_id, &hb.boot_id, limit)
            .unwrap();
        assert!(chunks.len() > 1);
        for chunk in &chunks[..chunks.len() - 1] {
            assert_eq!(ingest(chunk, later), [2; 10]);
        }
        assert_eq!(ingest(chunks.last().unwrap(), later), [2; 11]);
        let feed = hub.feed.lock().unwrap();
        let changes: Vec<_> = feed
            .ring
            .iter()
            .filter(|(id, _)| *id > cursor)
            .map(|(_, wire)| read(wire))
            .filter(|(_, name, _)| name == "class.warm")
            .collect();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].2["key"], class(10, Warm::Ready).key);
        assert_eq!(changes[0].2["from"], "absent");
        assert_eq!(changes[0].2["to"], "ready");
    }

    #[test]
    fn revocation_emits_a_removed_node_state() {
        let hub = Hub::default();
        let hb = super::super::tests::heartbeat(&SecretKey::from_bytes(&[4; 32]));
        let now = Instant::now();
        hub.update(std::iter::once(observation(&hb)), now, 0);
        hub.update(std::iter::empty(), now, 1);
        let feed = hub.feed.lock().unwrap();
        let (_, name, data) = read(&feed.ring.back().unwrap().1);
        assert_eq!(name, "node.state");
        assert_eq!(data["nodeId"], hb.node_id);
        assert_eq!(data["from"], "fresh");
        assert_eq!(data["to"], "removed");
    }

    #[test]
    fn snapshots_page_with_monotonic_ids_and_no_oversized_frame() {
        let mut feed = Feed::default();
        let key = SecretKey::from_bytes(&[4; 32]);
        let hb = super::super::tests::heartbeat(&key);
        let node = Node::from(observation(&hb));
        let node_id = node.node_id;
        feed.nodes.insert(node_id, node);
        for key in 0..900_u32 {
            let row = ClassRow {
                node_id,
                key: key.to_string(),
                image: "image".into(),
                role: "role".into(),
                runtime: Cap::Firecracker,
                cpu_milli: 1234,
                mib: 5678,
                warm: Warm::Ready,
                running: 2345,
            };
            feed.classes.insert((node_id, row.key.clone()), row);
        }
        let (cursor, frames) = feed.resume(None);
        assert!(frames.len() > 1);
        assert!(frames.iter().all(|frame| frame.len() <= LIMIT));
        let pages: Vec<_> = frames.iter().map(|frame| read(frame)).collect();
        let snapshot_id = pages[0].0.to_string();
        for (index, (id, name, data)) in pages.iter().enumerate() {
            assert_eq!(*id, feed.event_id(index as u64 + 1));
            assert_eq!(name, "fleet.snapshot");
            assert_eq!(data["snapshotId"], snapshot_id);
            assert_eq!(data["page"], index + 1);
            assert_eq!(data["pages"], pages.len());
            assert_eq!(data["last"], index + 1 == pages.len());
        }
        assert_eq!(
            pages
                .iter()
                .map(|(_, _, page)| page["classes"].as_array().unwrap().len())
                .sum::<usize>(),
            900
        );
        assert_eq!(pages.last().unwrap().0, cursor);
        assert_eq!(
            read(&feed.resume(Some(pages[0].0)).1[0]).1,
            "fleet.snapshot"
        );
        let oversized = Event::PlaceDecision {
            request_kind: RequestKind::App,
            chosen: None,
            asked: vec![node_id; 1000],
            refused: Vec::new(),
            terms: Terms {
                w: 0,
                a: 0,
                h: 0,
                p: 0,
                d: 0,
                t: 0,
            }
            .into(),
        };
        assert!(!feed.emit(oversized, Instant::now()));
    }

    #[test]
    fn rates_coalesce_and_sample_while_pool_counters_remain_exact() {
        let mut feed = Feed::default();
        let now = Instant::now();
        let key = SecretKey::from_bytes(&[4; 32]);
        let hb = super::super::tests::heartbeat(&key);
        let node = Node::from(observation(&hb));
        let node_id = node.node_id;
        let pool = &node.pools[0].pool;
        let room = Room {
            cpu_milli: 1,
            mem_mib: 1,
            instances: 1,
        };
        let heartbeat = || Event::Heartbeat(Box::new(node.clone()));
        assert!(feed.emit(heartbeat(), now));
        assert!(!feed.emit(heartbeat(), now + Duration::from_millis(999)));
        assert!(feed.emit(heartbeat(), now + Duration::from_secs(1)));
        let usage = || Event::PoolUsage {
            node_id,
            pool: pool.clone(),
            held: Some(room),
            free: room,
            queue: 1,
            restores_per_sec: 1,
            restore_p50_ms: 2,
            created: 0,
            destroyed: 0,
        };
        assert!(feed.emit(usage(), now + Duration::from_secs(1)));
        let burst = now + Duration::from_millis(1200);
        for index in 0..67 {
            let state = if index < 42 {
                Lifecycle::Booting
            } else {
                Lifecycle::Destroyed
            };
            let event = Event::InstanceLifecycle {
                node_id,
                pool: Id::of(pool),
                instance_id: Id::of(&index.to_string()),
                state,
                at_ms: 0,
                ram_mib: 0,
                boot_ms: 0,
            };
            assert_eq!(feed.emit(event, burst), index < 20);
        }
        assert!(!feed.emit(usage(), burst));
        assert!(feed.emit(usage(), now + Duration::from_secs(2)));
        let (_, event, json) = read(&feed.ring.back().unwrap().1);
        assert_eq!(event, "pool.usage");
        assert_eq!(json["created"], 42);
        assert_eq!(json["destroyed"], 25);
        assert!(feed.emit(usage(), now + Duration::from_secs(3)));
        let (_, _, json) = read(&feed.ring.back().unwrap().1);
        assert_eq!(json["created"], 0);
        assert_eq!(json["destroyed"], 0);
        for n in 0..11 {
            let vote = Event::PlaceDecision {
                request_kind: RequestKind::App,
                chosen: Some(node_id),
                asked: vec![node_id],
                refused: Vec::new(),
                terms: Terms {
                    w: 2,
                    a: 0,
                    h: 2,
                    p: 0,
                    d: 0,
                    t: 0,
                }
                .into(),
            };
            assert_eq!(feed.emit(vote, now + Duration::from_secs(3)), n < 10);
        }
    }

    #[test]
    fn coalescing_flushes_the_latest_heartbeat_and_pool_sample() {
        let hub = Hub::default();
        let key = SecretKey::from_bytes(&[4; 32]);
        let mut hb = super::super::tests::heartbeat(&key);
        let now = Instant::now();
        hub.update(std::iter::once(observation(&hb)), now, 0);
        hb.seq += 1;
        hb.pools[0].queue = 17;
        hub.update(
            std::iter::once(observation(&hb)),
            now + Duration::from_millis(999),
            0,
        );
        assert_eq!(hub.feed.lock().unwrap().ring.len(), 2);
        hub.update(std::iter::once(observation(&hb)), now + WINDOW, 0);
        let feed = hub.feed.lock().unwrap();
        assert_eq!(feed.ring.len(), 4);
        assert_eq!(read(&feed.ring[2].1).2["seq"], hb.seq);
        assert_eq!(read(&feed.ring[3].1).2["queue"], 17);
    }

    #[test]
    fn workload_bytes_cannot_reach_any_sse_frame() {
        let key = SecretKey::from_bytes(&[4; 32]);
        let mut hb = super::super::tests::heartbeat(&key);
        let forbidden = [
            "TENANT_proprietary_customer",
            "SECRET_private_key",
            "LOG_line_bytes",
            "REQUEST_body_bytes",
            "RESPONSE_body_bytes",
            "HANDLE_signed_session",
            "192.0.2.200:8810",
        ];
        hb.cluster_id = forbidden[0].into();
        hb.boot_id = forbidden[1].into();
        hb.classes_digest = forbidden[2].into();
        let class = Class {
            key: "0123456789abcdef".into(),
            image: "sha256:012345678abc".into(),
            role: "cx".into(),
            runtime: Cap::Firecracker,
            cpu_milli: 1,
            mib: 1,
            warm: Warm::Ready,
            running: 0,
        };
        let node = Node::from(observation(&hb));
        let [tenant, secret, log, request, response, handle, address] = forbidden.map(Id::of);
        let node_id = node.node_id;
        let room = Room {
            cpu_milli: 1,
            mem_mib: 1,
            instances: 1,
        };
        let event_id = EventId { epoch: 1, seq: 1 };
        let events = [
            Event::Snapshot {
                snapshot_id: event_id,
                page: 1,
                pages: 1,
                last: true,
                at_ms: 0,
                nodes: vec![node.clone()],
                classes: vec![ClassRow::from_class(node_id, &class)],
            },
            Event::Heartbeat(Box::new(node)),
            Event::NodeState {
                node_id,
                from: State::Live(Liveness::Fresh),
                to: State::Live(Liveness::Suspect),
                at_ms: 0,
            },
            Event::ClassWarm {
                node_id,
                key: class.key.clone(),
                image: class.image.clone(),
                role: class.role.clone(),
                from: Warm::Absent,
                to: Warm::Ready,
                at_ms: 0,
            },
            Event::PoolUsage {
                node_id,
                pool: "cx-default".into(),
                held: None,
                free: room,
                queue: 0,
                restores_per_sec: 0,
                restore_p50_ms: 0,
                created: 0,
                destroyed: 0,
            },
            Event::InstanceLifecycle {
                node_id,
                pool: tenant,
                instance_id: handle,
                state: Lifecycle::Running,
                at_ms: 0,
                boot_ms: 0,
                ram_mib: 0,
            },
            Event::PlaceDecision {
                request_kind: RequestKind::App,
                chosen: Some(node_id),
                asked: vec![node_id],
                refused: vec![node_id],
                terms: Terms {
                    w: 0,
                    a: 0,
                    h: 0,
                    p: 0,
                    d: 0,
                    t: 0,
                }
                .into(),
            },
            Event::Spill {
                from: node_id,
                to: Some(node_id),
                pool: tenant,
                reason: SpillReason::Capacity,
                outcome: Outcome::Refused,
            },
            Event::Lease {
                resource_id: secret,
                epoch: 0,
                holder_node_id: node_id,
                fence_target_node_id: Some(node_id),
                outcome: Outcome::Conflict,
            },
            Event::ImportProgress {
                wave: request,
                vm: response,
                lane: ImportLane::Live,
                step: Step::Copy,
                copied_mib: 1,
                total_mib: 2,
                outcome: Outcome::Started,
            },
            Event::OsUpdate {
                node_id,
                from: log,
                to: address,
                step: Step::Reboot,
                classes_ready: 0,
                classes_total: 1,
            },
        ];
        let names = [
            "fleet.snapshot",
            "node.heartbeat",
            "node.state",
            "class.warm",
            "pool.usage",
            "instance.lifecycle",
            "place.decision",
            "spill",
            "lease",
            "import.progress",
            "os.update",
        ];
        for (name, event) in names.into_iter().zip(events) {
            let wire = encode(event_id, &event).unwrap();
            let (_, event_name, data) = read(&wire);
            assert_eq!(event_name, name);
            for canary in forbidden {
                assert!(!std::str::from_utf8(&wire).unwrap().contains(canary));
            }
            if name == "node.heartbeat" {
                assert_eq!(data["name"], hb.name);
                assert_eq!(data["os"]["hostKernel"], hb.os.host_kernel);
                assert_eq!(data["vmm"]["firecracker"], "1.18.0");
                assert_eq!(data["tags"]["zone"], "dc1");
                assert_eq!(data["gpus"][0]["id"], hb.gpus[0].id);
                assert_eq!(data["gpus"][0]["model"], hb.gpus[0].model);
                assert_eq!(data["pools"][0]["pool"], hb.pools[0].pool);
            }
            if name == "fleet.snapshot" {
                assert_eq!(data["nodes"][0]["name"], hb.name);
                assert_eq!(data["classes"][0]["key"], class.key);
                assert_eq!(data["classes"][0]["image"], class.image);
                assert_eq!(data["classes"][0]["role"], class.role);
                assert_eq!(data["classes"][0]["runtime"], "mvm.fc");
            }
            if name == "instance.lifecycle" {
                assert_eq!(data["instanceId"], serde_json::to_value(handle).unwrap());
                assert_eq!(data.as_object().unwrap().len(), 7);
            }
        }
    }
}
