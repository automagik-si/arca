//! Fleet wire values. Struct field order and sorted map/set keys define canonical JSON.

use std::collections::{BTreeMap, BTreeSet};

use iroh::{EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};

pub const HEARTBEAT_LIMIT: usize = 2048;
pub const MAX_CLASSES: usize = 4096;
pub const MAX_CHUNKS: u16 = 256;

macro_rules! wire_enum {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $wire)] $variant),+
        }
    };
}
wire_enum!(CapacityState {
    Admitting => "admitting", Draining => "draining", Drained => "drained", Updating => "updating",
});
wire_enum!(Cap {
    Firecracker => "mvm.fc", CloudHypervisor => "mvm.ch", Nvidia => "oci.gpu.nvidia",
    Amd => "oci.gpu.amd", Qemu => "compat.qemu", Vfio => "vfio", Rbd => "storage.rbd",
    Drbd => "storage.drbd", Local => "storage.local", Fabric => "net.fabric", Incus => "substrate.incus",
});
wire_enum!(GpuMode { Oci => "oci", Vfio => "vfio" });
wire_enum!(Vendor { Nvidia => "nvidia", Amd => "amd" });
wire_enum!(Warm { Ready => "ready", Building => "building", Absent => "absent", Stale => "stale" });

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Heartbeat {
    pub v: u8,
    pub cluster_id: String,
    pub node_id: String,
    pub name: String,
    pub boot_id: String,
    pub seq: u64,
    pub at_ms: u64,
    pub state: CapacityState,
    pub os: Os,
    pub vmm: Vmm,
    pub caps: BTreeSet<Cap>,
    pub tags: BTreeMap<String, String>,
    pub cpu: Cpu,
    pub mem: Mem,
    pub engine: Engine,
    pub gpus: Vec<Gpu>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    pub pools: Vec<Pool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_count: Option<u32>,
    pub classes_digest: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Os {
    pub line: String,
    pub version: String,
    pub host_kernel: String,
    pub cpu_sig: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Vmm {
    pub firecracker: Option<String>,
    pub cloud_hypervisor: Option<String>,
    pub youki: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cpu {
    pub logical: u32,
    pub free_milli: u64,
    pub psi_some10: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Mem {
    pub total_mib: u64,
    pub free_mib: u64,
    pub psi_some10: u16,
    pub psi_full10: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Engine {
    pub jail_free_mib: u64,
    pub reflink: bool,
    pub slots_free: u64,
    pub restore_p50_ms: u32,
    pub restores_per_sec: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Gpu {
    pub id: String,
    pub vendor: Vendor,
    pub model: String,
    pub mode: GpuMode,
    pub vram_mib: u64,
    pub vram_free_mib: u64,
    pub holders: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pool {
    pub pool: String,
    pub free_cpu_milli: u64,
    pub free_mem_mib: u64,
    pub free_instances: u64,
    pub queue: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Class {
    pub key: String,
    pub image: String,
    pub role: String,
    pub runtime: Cap,
    pub cpu_milli: u64,
    pub mib: u64,
    pub warm: Warm,
    pub running: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Classes {
    pub v: u8,
    pub node_id: String,
    pub seq: u64,
    pub at_ms: u64,
    pub classes: Vec<Class>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ClassChunk {
    cluster_id: String,
    pub boot_id: String,
    pub index: u16,
    pub count: u16,
    pub body: Classes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body", deny_unknown_fields)]
pub(crate) enum Message {
    #[serde(rename = "hb/1")]
    Heartbeat(Box<Heartbeat>),
    #[serde(rename = "classes/1")]
    Classes(ClassChunk),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    signer: String,
    message: Message,
    signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    Size,
    Schema,
    Unpaired,
    Identity,
    Cluster,
    Signature,
    Replay,
}

pub(crate) fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn digest(value: &[u8]) -> String {
    hex::encode(&blake3::hash(value).as_bytes()[..8])
}

impl Heartbeat {
    /// Select the busiest entries before signing. Ties use the inventory key.
    pub fn bound_inventory(&mut self) {
        self.gpus.sort_by_key(|gpu| {
            (
                std::cmp::Reverse((gpu.holders, gpu.vram_mib.saturating_sub(gpu.vram_free_mib))),
                gpu.id.clone(),
            )
        });
        self.pools.sort_by_key(|pool| {
            (
                std::cmp::Reverse(pool.queue),
                pool.free_instances,
                pool.pool.clone(),
            )
        });
        if self.gpus.len() > 8 {
            self.gpu_count = Some(self.gpus.len().try_into().unwrap_or(u32::MAX));
            self.gpus.truncate(8);
        }
        if self.pools.len() > 8 {
            self.pool_count = Some(self.pools.len().try_into().unwrap_or(u32::MAX));
            self.pools.truncate(8);
        }
    }

    fn valid(&self) -> bool {
        self.v == 1
            && self.seq != 0
            && lower_hex(&self.boot_id, 16)
            && lower_hex(&self.os.cpu_sig, 16)
            && lower_hex(&self.classes_digest, 16)
            && self.tags.len() <= 16
            && self.gpus.len() <= 8
            && self.pools.len() <= 8
            && self.gpu_count.is_none_or(|n| n as usize > self.gpus.len())
            && self
                .pool_count
                .is_none_or(|n| n as usize > self.pools.len())
            && self.cpu.free_milli <= u64::from(self.cpu.logical) * 1000
            && self.mem.free_mib <= self.mem.total_mib
            && self
                .gpus
                .iter()
                .all(|gpu| gpu.vram_free_mib <= gpu.vram_mib)
    }

    /// Keep the busiest observations when the two inventories together exceed the wire budget.
    pub(super) fn fit(&mut self, key: &SecretKey) -> Result<Vec<u8>, Rejection> {
        self.bound_inventory();
        loop {
            match self.signed(key) {
                Err(Rejection::Size) if !self.gpus.is_empty() || !self.pools.is_empty() => {
                    if self.gpus.len() >= self.pools.len() {
                        self.gpu_count.get_or_insert(self.gpus.len() as u32);
                        self.gpus.pop();
                    } else {
                        self.pool_count.get_or_insert(self.pools.len() as u32);
                        self.pools.pop();
                    }
                }
                result => return result,
            }
        }
    }

    pub fn signed(&self, key: &SecretKey) -> Result<Vec<u8>, Rejection> {
        sign(
            Message::Heartbeat(Box::new(self.clone())),
            key,
            HEARTBEAT_LIMIT - 1,
        )
    }
}

impl Class {
    fn valid(&self) -> bool {
        lower_hex(&self.key, 16)
            && self
                .image
                .strip_prefix("sha256:")
                .is_some_and(|image| lower_hex(image, 12))
    }
}

impl Classes {
    /// Chunks are independently authenticated and committed as one version by the receiver.
    pub fn signed_chunks(
        &self,
        key: &SecretKey,
        cluster: &str,
        boot: &str,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, Rejection> {
        if self.classes.len() > MAX_CLASSES || self.classes.iter().any(|row| !row.valid()) {
            return Err(Rejection::Schema);
        }
        let mut chunk = ClassChunk {
            cluster_id: cluster.to_owned(),
            boot_id: boot.to_owned(),
            index: MAX_CHUNKS - 1,
            count: MAX_CHUNKS,
            body: Self {
                classes: Vec::new(),
                ..self.clone()
            },
        };
        // Reserve the longest possible chunk header and the fixed-length hex signature.
        let overhead = encode(&Envelope {
            signer: key.public().to_string(),
            signature: "0".repeat(128),
            message: Message::Classes(chunk.clone()),
        })?
        .len();
        let mut parts = vec![Vec::new()];
        let mut used = overhead;
        for row in &self.classes {
            let size = encode(row)?.len();
            if overhead + size > limit {
                return Err(Rejection::Size);
            }
            let mut part = parts.last_mut().expect("at least one chunk");
            if used + size + usize::from(!part.is_empty()) > limit {
                parts.push(Vec::new());
                part = parts.last_mut().expect("new chunk");
                used = overhead;
            }
            used += size + usize::from(!part.is_empty());
            part.push(row.clone());
        }
        chunk.count = u16::try_from(parts.len()).map_err(|_| Rejection::Size)?;
        if chunk.count > MAX_CHUNKS {
            return Err(Rejection::Size);
        }
        parts
            .into_iter()
            .enumerate()
            .map(|(index, rows)| {
                chunk.index = index as u16;
                chunk.body.classes = rows;
                sign(Message::Classes(chunk.clone()), key, limit)
            })
            .collect()
    }
}

impl Message {
    fn fields(&self) -> (&str, &str) {
        match self {
            Self::Heartbeat(hb) => (&hb.node_id, &hb.cluster_id),
            Self::Classes(chunk) => (&chunk.body.node_id, &chunk.cluster_id),
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::Heartbeat(hb) => hb.valid(),
            Self::Classes(chunk) => {
                chunk.body.v == 1
                    && chunk.body.seq != 0
                    && lower_hex(&chunk.boot_id, 16)
                    && chunk.count <= MAX_CHUNKS
                    && chunk.index < chunk.count
                    && chunk.body.classes.len() <= MAX_CLASSES
                    && chunk.body.classes.iter().all(Class::valid)
            }
        }
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, Rejection> {
        let domain = match self {
            Self::Heartbeat(_) => b"arca-fleet-hb-v1".as_slice(),
            Self::Classes(_) => b"arca-fleet-classes-v1".as_slice(),
        };
        let mut bytes = domain.to_vec();
        bytes.push(0);
        bytes.extend(encode(self)?);
        Ok(bytes)
    }
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, Rejection> {
    serde_json::to_vec(value).map_err(|_| Rejection::Schema)
}

fn sign(message: Message, key: &SecretKey, limit: usize) -> Result<Vec<u8>, Rejection> {
    let signer = key.public().to_string();
    if signer != message.fields().0 || !message.valid() {
        return Err(Rejection::Schema);
    }
    let signature = hex::encode(key.sign(&message.signing_bytes()?).to_bytes());
    let wire = encode(&Envelope {
        signer,
        message,
        signature,
    })?;
    if wire.len() > limit {
        return Err(Rejection::Size);
    }
    Ok(wire)
}

pub(crate) fn verify(
    wire: &[u8],
    cluster: &str,
    paired: &BTreeSet<EndpointId>,
    delivered: EndpointId,
    direct: bool,
    limit: usize,
) -> Result<(EndpointId, Message), Rejection> {
    if wire.len() > limit {
        return Err(Rejection::Size);
    }
    if !paired.contains(&delivered) {
        return Err(Rejection::Unpaired);
    }
    let envelope: Envelope = serde_json::from_slice(wire).map_err(|_| Rejection::Schema)?;
    let (node, message_cluster) = envelope.message.fields();
    let signer: EndpointId = envelope.signer.parse().map_err(|_| Rejection::Identity)?;
    if !lower_hex(&envelope.signer, 64)
        || node != envelope.signer
        || (direct && delivered != signer)
    {
        return Err(Rejection::Identity);
    }
    if !paired.contains(&signer) {
        return Err(Rejection::Unpaired);
    }
    if message_cluster != cluster {
        return Err(Rejection::Cluster);
    }
    if matches!(envelope.message, Message::Heartbeat(_)) && wire.len() >= HEARTBEAT_LIMIT {
        return Err(Rejection::Size);
    }
    if !envelope.message.valid() || encode(&envelope)? != wire {
        return Err(Rejection::Schema);
    }
    let mut signature = [0; Signature::LENGTH];
    hex::decode_to_slice(&envelope.signature, &mut signature).map_err(|_| Rejection::Signature)?;
    signer
        .verify(
            &envelope.message.signing_bytes()?,
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| Rejection::Signature)?;
    Ok((signer, envelope.message))
}
