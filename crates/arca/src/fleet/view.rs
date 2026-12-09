//! Single-writer directory. Ordering comes from signed boot generations and sequences.
//! Liveness uses the receiver's monotonic clock, independent of a peer's wall clock.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use iroh::EndpointId;
use serde::Serialize;

use super::heartbeat::{
    self, Class, ClassChunk, Classes, Gpu, Heartbeat, Message, Pool, Rejection,
};

const SILENT_AFTER: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    pub suspect: Duration,
    pub silent: Duration,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            suspect: Duration::from_secs(6),
            silent: SILENT_AFTER,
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
    classes: Option<Committed>,
    classes_seq: u64,
    admitted: bool,
}

#[derive(Debug)]
struct Committed {
    digest: String,
    directory: Classes,
}

#[derive(Debug)]
struct Pending {
    boot: String,
    seq: u64,
    at_ms: u64,
    count: u16,
    chunks: BTreeMap<u16, Classes>,
    rows: usize,
    pools: usize,
    gpus: usize,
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
    pub overflow: Option<&'a Classes>,
}

impl<'a> Observed<'a> {
    pub fn pools(self) -> impl Iterator<Item = &'a Pool> {
        self.heartbeat.pools.iter().chain(
            self.overflow
                .into_iter()
                .flat_map(|directory| &directory.pools),
        )
    }

    pub fn gpus(self) -> impl Iterator<Item = &'a Gpu> {
        self.heartbeat.gpus.iter().chain(
            self.overflow
                .into_iter()
                .flat_map(|directory| &directory.gpus),
        )
    }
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
                let liveness = if age > self.thresholds.silent {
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
                        .map_or(&[], |classes| &classes.directory.classes),
                    overflow: entry.classes.as_ref().and_then(|committed| {
                        (committed.digest == entry.heartbeat.classes_digest)
                            .then_some(&committed.directory)
                    }),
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
                classes = previous.classes.take();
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
        let pools = pending.pools + chunk.body.pools.len();
        let gpus = pending.gpus + chunk.body.gpus.len();
        if rows > heartbeat::MAX_CLASSES
            || pools > heartbeat::MAX_INVENTORY
            || gpus > heartbeat::MAX_INVENTORY
        {
            return Err(Rejection::Size);
        }
        pending.rows = rows;
        pending.pools = pools;
        pending.gpus = gpus;
        pending.chunks.insert(chunk.index, chunk.body);
        Ok(())
    }

    fn complete(&mut self, signer: EndpointId) {
        let Some(entry) = self.nodes.get_mut(&signer) else {
            return;
        };
        let Some(pending) = self.pending.get(&signer) else {
            return;
        };
        if !entry.admitted
            || pending.boot != entry.heartbeat.boot_id
            || pending.chunks.len() != usize::from(pending.count)
        {
            return;
        }
        let heartbeat = &entry.heartbeat;
        // Older senders can report counts without supplying inventory in their directory.
        if (pending.pools != 0
            && heartbeat.pool_count.map(|n| n as usize)
                != Some(heartbeat.pools.len() + pending.pools))
            || (pending.gpus != 0
                && heartbeat.gpu_count.map(|n| n as usize)
                    != Some(heartbeat.gpus.len() + pending.gpus))
        {
            return;
        }
        let mut directory = Classes {
            v: 1,
            node_id: signer.to_string(),
            seq: pending.seq,
            at_ms: pending.at_ms,
            classes: Vec::with_capacity(pending.rows),
            pools: Vec::with_capacity(pending.pools),
            gpus: Vec::with_capacity(pending.gpus),
        };
        for chunk in pending.chunks.values() {
            directory.classes.extend_from_slice(&chunk.classes);
            directory.pools.extend_from_slice(&chunk.pools);
            directory.gpus.extend_from_slice(&chunk.gpus);
        }
        // The heartbeat and chunks may arrive out of order. Wait for the corresponding digest.
        let digest = directory.digest();
        if digest != heartbeat.classes_digest {
            return;
        }
        self.pending.remove(&signer);
        entry.classes_seq = directory.seq;
        entry.classes = Some(Committed { digest, directory });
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
            pools: 0,
            gpus: 0,
        }
    }
}
