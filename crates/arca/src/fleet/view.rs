//! Single-writer directory. Ordering comes from signed boot generations and sequences.
//! Liveness uses the receiver's monotonic clock, independent of a peer's wall clock.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use iroh::EndpointId;
use serde::Serialize;

use super::heartbeat::{self, Class, ClassChunk, Classes, Heartbeat, Message, Rejection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    pub suspect: Duration,
    pub silent: Duration,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            suspect: Duration::from_secs(6),
            silent: Duration::from_secs(15),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Liveness {
    Fresh,
    Suspect,
    Silent,
}

#[derive(Debug)]
struct Entry {
    heartbeat: Heartbeat,
    received: Instant,
    classes: Option<Classes>,
    classes_seq: u64,
    admitted: bool,
}

#[derive(Debug)]
struct Pending {
    boot: String,
    seq: u64,
    at_ms: u64,
    count: u16,
    chunks: BTreeMap<u16, Vec<Class>>,
    rows: usize,
}

#[derive(Debug)]
pub struct Directory {
    cluster: String,
    thresholds: Thresholds,
    nodes: BTreeMap<EndpointId, Entry>,
    pending: BTreeMap<EndpointId, Pending>,
}

#[derive(Debug, Clone, Copy)]
pub struct Observed<'a> {
    pub heartbeat: &'a Heartbeat,
    pub liveness: Liveness,
    pub age: Duration,
    pub classes: &'a [Class],
}

impl Directory {
    pub fn new(cluster: String, thresholds: Thresholds) -> Self {
        Self {
            cluster,
            thresholds,
            nodes: BTreeMap::new(),
            pending: BTreeMap::new(),
        }
    }

    pub fn observe(&self, now: Instant) -> impl Iterator<Item = Observed<'_>> {
        self.nodes
            .values()
            .filter(|entry| entry.admitted)
            .map(move |entry| {
                let age = now.saturating_duration_since(entry.received);
                let liveness = if age >= self.thresholds.silent {
                    Liveness::Silent
                } else if age >= self.thresholds.suspect {
                    Liveness::Suspect
                } else {
                    Liveness::Fresh
                };
                Observed {
                    heartbeat: &entry.heartbeat,
                    liveness,
                    age,
                    classes: entry
                        .classes
                        .as_ref()
                        .map_or(&[], |classes| &classes.classes),
                }
            })
    }

    pub fn retain(&mut self, ids: &BTreeSet<EndpointId>) {
        self.pending.retain(|id, _| ids.contains(id));
        // Keep the version watermark until process shutdown, including when a member is re-paired.
        // Revocation makes its observations disappear immediately.
        for (id, entry) in &mut self.nodes {
            if !ids.contains(id) {
                entry.admitted = false;
                entry.classes = None;
            }
        }
    }

    pub fn receive(
        &mut self,
        wire: &[u8],
        paired: &BTreeSet<EndpointId>,
        delivered: EndpointId,
        direct: bool,
        limit: usize,
        now: Instant,
    ) -> Result<(), Rejection> {
        let (signer, message) =
            heartbeat::verify(wire, &self.cluster, paired, delivered, direct, limit)?;
        match message {
            Message::Heartbeat(heartbeat) => self.heartbeat(signer, *heartbeat, now)?,
            Message::Classes(chunk) => self.chunk(signer, chunk)?,
        }
        self.complete(signer);
        Ok(())
    }

    fn heartbeat(
        &mut self,
        signer: EndpointId,
        heartbeat: Heartbeat,
        now: Instant,
    ) -> Result<(), Rejection> {
        let mut classes = None;
        let mut classes_seq = 0;
        if let Some(previous) = self.nodes.get_mut(&signer) {
            let old = &previous.heartbeat;
            if (heartbeat.boot_id.as_str(), heartbeat.seq) <= (old.boot_id.as_str(), old.seq) {
                return Err(Rejection::Replay);
            }
            if heartbeat.boot_id == old.boot_id {
                classes_seq = previous.classes_seq;
                if heartbeat.classes_digest == old.classes_digest {
                    classes = previous.classes.take();
                }
            }
        }
        if self
            .pending
            .get(&signer)
            .is_some_and(|pending| pending.boot < heartbeat.boot_id)
        {
            self.pending.remove(&signer);
        }
        self.nodes.insert(
            signer,
            Entry {
                heartbeat,
                received: now,
                classes,
                classes_seq,
                admitted: true,
            },
        );
        Ok(())
    }

    fn chunk(&mut self, signer: EndpointId, chunk: ClassChunk) -> Result<(), Rejection> {
        if let Some(entry) = self.nodes.get(&signer)
            && (chunk.boot_id < entry.heartbeat.boot_id
                || (chunk.boot_id == entry.heartbeat.boot_id
                    && chunk.body.seq <= entry.classes_seq))
        {
            return Err(Rejection::Replay);
        }
        let pending = self
            .pending
            .entry(signer)
            .or_insert_with(|| Pending::new(&chunk));
        match (chunk.boot_id.as_str(), chunk.body.seq).cmp(&(pending.boot.as_str(), pending.seq)) {
            std::cmp::Ordering::Less => return Err(Rejection::Replay),
            std::cmp::Ordering::Greater => *pending = Pending::new(&chunk),
            std::cmp::Ordering::Equal => {}
        }
        if pending.count != chunk.count || pending.at_ms != chunk.body.at_ms {
            return Err(Rejection::Schema);
        }
        if pending.chunks.contains_key(&chunk.index) {
            return Err(Rejection::Replay);
        }
        let rows = pending.rows + chunk.body.classes.len();
        if rows > heartbeat::MAX_CLASSES {
            return Err(Rejection::Size);
        }
        pending.rows = rows;
        pending.chunks.insert(chunk.index, chunk.body.classes);
        Ok(())
    }

    fn complete(&mut self, signer: EndpointId) {
        let Some(entry) = self.nodes.get_mut(&signer) else {
            return;
        };
        let Some(pending) = self.pending.get(&signer) else {
            return;
        };
        if pending.boot != entry.heartbeat.boot_id
            || pending.chunks.len() != usize::from(pending.count)
        {
            return;
        }
        let classes: Vec<_> = pending.chunks.values().flatten().cloned().collect();
        // The heartbeat and chunks may arrive out of order. Wait for the corresponding digest.
        if class_digest(&classes) != entry.heartbeat.classes_digest {
            return;
        }
        let pending = self.pending.remove(&signer).expect("checked pending");
        entry.classes_seq = pending.seq;
        entry.classes = Some(Classes {
            v: 1,
            node_id: signer.to_string(),
            seq: pending.seq,
            at_ms: pending.at_ms,
            classes,
        });
    }
}

impl Pending {
    fn new(chunk: &ClassChunk) -> Self {
        Self {
            boot: chunk.boot_id.clone(),
            seq: chunk.body.seq,
            at_ms: chunk.body.at_ms,
            count: chunk.count,
            chunks: BTreeMap::new(),
            rows: 0,
        }
    }
}

pub(super) fn class_digest(classes: &[Class]) -> String {
    heartbeat::digest(&serde_json::to_vec(classes).expect("class wire fields serialize"))
}
