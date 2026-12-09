//! Canvas wire projection and replay. The encoder accepts only fleet telemetry DTOs.

use std::{
    collections::{BTreeMap, VecDeque},
    convert::Infallible,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use tokio::sync::watch;

use super::{
    heartbeat::{Cap, CapacityState, Class, Cpu, Engine, GpuMode, Mem, Vendor, Warm},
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
    name: Id,
    boot_id: Id,
    seq: u64,
    at_ms: u64,
    age_ms: u64,
    liveness: Liveness,
    state: CapacityState,
    os: Os,
    vmm: Vmm,
    caps: Vec<Cap>,
    tags: BTreeMap<Id, Id>,
    cpu: Cpu,
    mem: Mem,
    engine: Engine,
    gpus: Vec<Gpu>,
    gpu_count: Option<u32>,
    pools: Vec<Pool>,
    pool_count: Option<u32>,
    classes_digest: Id,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Os {
    line: Id,
    version: Id,
    host_kernel: Id,
    cpu_sig: Id,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Vmm {
    firecracker: Option<Id>,
    cloud_hypervisor: Option<Id>,
    youki: Option<Id>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Gpu {
    id: Id,
    vendor: Vendor,
    model: Id,
    mode: GpuMode,
    vram_mib: u64,
    vram_free_mib: u64,
    holders: u32,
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
struct Pool {
    pool: Id,
    #[serde(flatten)]
    free: Room,
    queue: u32,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassRow {
    node_id: NodeId,
    key: Id,
    image: Id,
    role: Id,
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
            key: Id::of(&class.key),
            image: Id::of(&class.image),
            role: Id::of(&class.role),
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
            name: Id::of(&hb.name),
            boot_id: Id::of(&hb.boot_id),
            seq: hb.seq,
            at_ms: hb.at_ms,
            age_ms: view.age.as_millis().try_into().unwrap_or(u64::MAX),
            liveness: view.liveness,
            state: hb.state,
            os: Os {
                line: Id::of(&hb.os.line),
                version: Id::of(&hb.os.version),
                host_kernel: Id::of(&hb.os.host_kernel),
                cpu_sig: Id::of(&hb.os.cpu_sig),
            },
            vmm: Vmm {
                firecracker: hb.vmm.firecracker.as_deref().map(Id::of),
                cloud_hypervisor: hb.vmm.cloud_hypervisor.as_deref().map(Id::of),
                youki: hb.vmm.youki.as_deref().map(Id::of),
            },
            caps: hb.caps.iter().copied().collect(),
            tags: hb
                .tags
                .iter()
                .map(|(key, value)| (Id::of(key), Id::of(value)))
                .collect(),
            cpu: hb.cpu.clone(),
            mem: hb.mem.clone(),
            engine: hb.engine.clone(),
            gpus: hb
                .gpus
                .iter()
                .map(|gpu| Gpu {
                    id: Id::of(&gpu.id),
                    vendor: gpu.vendor,
                    model: Id::of(&gpu.model),
                    mode: gpu.mode,
                    vram_mib: gpu.vram_mib,
                    vram_free_mib: gpu.vram_free_mib,
                    holders: gpu.holders,
                })
                .collect(),
            gpu_count: hb.gpu_count,
            pools: hb
                .pools
                .iter()
                .map(|pool| Pool {
                    pool: Id::of(&pool.pool),
                    free: Room {
                        cpu_milli: pool.free_cpu_milli,
                        mem_mib: pool.free_mem_mib,
                        instances: pool.free_instances,
                    },
                    queue: pool.queue,
                })
                .collect(),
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
        key: Id,
        image: Id,
        role: Id,
        from: Warm,
        to: Warm,
        at_ms: u64,
    },
    #[serde(rename = "pool.usage")]
    PoolUsage {
        node_id: NodeId,
        pool: Id,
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

fn encode(id: u64, event: &Event) -> Option<Bytes> {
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
    id: u64,
    dropped: u64,
    ring: VecDeque<(u64, Bytes)>,
    partial_snapshots: VecDeque<std::ops::Range<u64>>,
    windows: BTreeMap<Rate, VecDeque<Instant>>,
    totals: BTreeMap<(NodeId, Id), (u64, u64)>,
    nodes: BTreeMap<NodeId, Node>,
    heartbeat_versions: BTreeMap<NodeId, (Id, u64)>,
    pool_versions: BTreeMap<(NodeId, Id), (Id, u64)>,
    classes: BTreeMap<(NodeId, Id), ClassRow>,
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
                (*created, *destroyed) = self
                    .totals
                    .get(&(*node_id, *pool))
                    .copied()
                    .unwrap_or_default();
                Some((Rate::Usage(*node_id, *pool), 1))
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
        let Some(frame) = encode(id, &event) else {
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
        match &event {
            Event::Heartbeat(node) => {
                self.heartbeat_versions
                    .insert(node.node_id, (node.boot_id, node.seq));
            }
            Event::PoolUsage { node_id, pool, .. } => {
                if let Some(node) = self.nodes.get(node_id) {
                    self.pool_versions
                        .insert((*node_id, *pool), (node.boot_id, node.seq));
                }
            }
            _ => {}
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

    fn snapshot(&mut self, now: u64) -> Vec<Bytes> {
        // Each page gets its own ID. A reconnect from an incomplete snapshot starts a new snapshot.
        // Live replay retains only published events, independently of private snapshot pages.
        let mut pages = Vec::new();
        let mut rows = SnapshotPage::default();
        let mut size = 256;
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
                size = 256;
            }
            rows.nodes.extend(node.cloned());
            rows.classes.extend(class.cloned());
            size += row_size;
        }
        pages.push(rows);
        let first = self.id + 1;
        self.id += pages.len() as u64;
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
            .zip(first..=self.id)
            .map(|(rows, id)| {
                let event = Event::Snapshot {
                    at_ms: now,
                    nodes: rows.nodes,
                    classes: rows.classes,
                };
                encode(id, &event).expect("bounded snapshot projection")
            })
            .collect()
    }

    fn resume(&mut self, after: Option<u64>) -> (u64, Vec<Bytes>) {
        let frames = match after {
            Some(after)
                if self.dropped <= after
                    && after != 0
                    && after <= self.id
                    && !self
                        .partial_snapshots
                        .iter()
                        .any(|range| range.contains(&after)) =>
            {
                self.ring
                    .iter()
                    .filter(|(id, _)| *id > after)
                    .map(|(_, frame)| frame.clone())
                    .collect()
            }
            _ => self.snapshot(crate::handlers::now_ms()),
        };
        (self.id, frames)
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
            for pool in &node.pools {
                let key = (node_id, pool.pool);
                if feed.pool_versions.get(&key) != Some(&version) || feed.totals.contains_key(&key)
                {
                    events.push(Event::PoolUsage {
                        node_id,
                        pool: pool.pool,
                        held: None,
                        free: pool.free,
                        queue: pool.queue,
                        restores_per_sec: node.engine.restores_per_sec,
                        restore_p50_ms: node.engine.restore_p50_ms,
                        created: 0,
                        destroyed: 0,
                    });
                }
            }
            for class in observed.classes {
                let row = ClassRow::from_class(node_id, class);
                let key = (node_id, row.key);
                let from = feed.classes.get(&key).map_or(Warm::Absent, |old| old.warm);
                if from != row.warm {
                    events.push(Event::ClassWarm {
                        node_id,
                        key: row.key,
                        image: row.image,
                        role: row.role,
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
                    key: row.key,
                    image: row.image,
                    role: row.role,
                    from: row.warm,
                    to: Warm::Absent,
                    at_ms,
                });
            }
        }
        feed.heartbeat_versions
            .retain(|id, _| nodes.contains_key(id));
        feed.pool_versions.retain(|(id, pool), _| {
            nodes
                .get(id)
                .is_some_and(|node| node.pools.iter().any(|row| row.pool == *pool))
        });
        feed.nodes = nodes;
        feed.classes = classes;
        let mut updated = false;
        for event in events {
            updated |= feed.emit(event, now);
        }
        if updated {
            self.change.send_replace(());
        }
    }

    pub fn response(&self, headers: &HeaderMap) -> Response {
        let after = headers
            .get("last-event-id")
            .and_then(|header| header.to_str().ok())
            .and_then(|value| value.parse().ok());
        let change = self.change.subscribe();
        let feed = self.feed.clone();
        let (cursor, pending) = feed.lock().expect("fleet feed").resume(after);
        let events = futures_util::stream::unfold(
            (cursor, VecDeque::from(pending), feed, change),
            |(mut cursor, mut pending, feed, mut change)| async move {
                let frame = loop {
                    if let Some(frame) = pending.pop_front() {
                        break frame;
                    }
                    match tokio::time::timeout(KEEPALIVE, change.changed()).await {
                        Ok(Ok(())) => {
                            let (id, frames) =
                                feed.lock().expect("fleet feed").resume(Some(cursor));
                            cursor = id;
                            pending = frames.into();
                        }
                        Ok(Err(_)) => return None,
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

    fn read(frame: &[u8]) -> (u64, String, Value) {
        let text = std::str::from_utf8(frame).unwrap();
        let mut lines = text.lines();
        let id = lines
            .next()
            .unwrap()
            .strip_prefix("id: ")
            .unwrap()
            .parse()
            .unwrap();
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
        headers.insert("last-event-id", HeaderValue::from(cursor));
        let mut replay = hub.response(&headers).into_body().into_data_stream();
        let first = read(&replay.next().await.unwrap().unwrap());
        assert_eq!((first.0, first.1.as_str()), (cursor + 1, "os.update"));
        assert!(hub.emit(event(), Instant::now()));
        let mut gap = hub.response(&headers).into_body().into_data_stream();
        let snapshot = read(&gap.next().await.unwrap().unwrap());
        assert_eq!(snapshot.1, "fleet.snapshot");
        assert!(snapshot.0 > first.0);
        let start = tokio::time::Instant::now();
        assert_eq!(
            gap.next().await.unwrap().unwrap().as_ref(),
            b": keepalive\n\n"
        );
        assert_eq!(start.elapsed(), Duration::from_secs(15));
        assert!(hub.emit(event(), Instant::now()));
        let live = read(&gap.next().await.unwrap().unwrap());
        assert_eq!((live.0, live.1.as_str()), (snapshot.0 + 1, "os.update"));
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
                key: Id::of(&key.to_string()),
                image: Id::of("image"),
                role: Id::of("role"),
                runtime: Cap::Firecracker,
                cpu_milli: 1234,
                mib: 5678,
                warm: Warm::Ready,
                running: 2345,
            };
            feed.classes.insert((node_id, row.key), row);
        }
        let (cursor, frames) = feed.resume(None);
        assert!(frames.len() > 1);
        assert!(frames.iter().all(|frame| frame.len() <= LIMIT));
        let pages: Vec<_> = frames.iter().map(|frame| read(frame)).collect();
        assert!(pages.windows(2).all(|pair| pair[1].0 == pair[0].0 + 1));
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
        let pool = node.pools[0].pool;
        let room = node.pools[0].free;
        let heartbeat = || Event::Heartbeat(Box::new(node.clone()));
        assert!(feed.emit(heartbeat(), now));
        assert!(!feed.emit(heartbeat(), now + Duration::from_millis(999)));
        assert!(feed.emit(heartbeat(), now + Duration::from_secs(1)));
        let usage = || Event::PoolUsage {
            node_id,
            pool,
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
                pool,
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
        hb.name = forbidden[0].into();
        hb.os.line = forbidden[1].into();
        hb.os.version = forbidden[2].into();
        hb.os.host_kernel = forbidden[3].into();
        hb.vmm.firecracker = Some(forbidden[4].into());
        hb.gpus[0].id = forbidden[5].into();
        hb.gpus[0].model = forbidden[6].into();
        hb.pools[0].pool = forbidden[0].into();
        hb.tags = BTreeMap::from([(forbidden[1].into(), forbidden[6].into())]);
        let class = Class {
            key: forbidden[2].into(),
            image: forbidden[3].into(),
            role: forbidden[4].into(),
            runtime: Cap::Firecracker,
            cpu_milli: 1,
            mib: 1,
            warm: Warm::Ready,
            running: 0,
        };
        let node = Node::from(observation(&hb));
        let id = Id::of(forbidden[0]);
        let node_id = node.node_id;
        let room = node.pools[0].free;
        let events = [
            Event::Snapshot {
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
                key: id,
                image: id,
                role: id,
                from: Warm::Absent,
                to: Warm::Ready,
                at_ms: 0,
            },
            Event::PoolUsage {
                node_id,
                pool: id,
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
                pool: id,
                instance_id: id,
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
                pool: id,
                reason: SpillReason::Capacity,
                outcome: Outcome::Refused,
            },
            Event::Lease {
                resource_id: id,
                epoch: 0,
                holder_node_id: node_id,
                fence_target_node_id: Some(node_id),
                outcome: Outcome::Conflict,
            },
            Event::ImportProgress {
                wave: id,
                vm: id,
                lane: ImportLane::Live,
                step: Step::Copy,
                copied_mib: 1,
                total_mib: 2,
                outcome: Outcome::Started,
            },
            Event::OsUpdate {
                node_id,
                from: id,
                to: id,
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
            let wire = encode(1, &event).unwrap();
            assert_eq!(read(&wire).1, name);
            for canary in forbidden {
                assert!(!std::str::from_utf8(&wire).unwrap().contains(canary));
            }
        }
    }
}
