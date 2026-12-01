//! Kernel-marked block volumes: the Incus custom volume of content type `block` that keeps one workspace's data, made and
//! read only as the writer's entry's own (OWNERSHIP Rule 83). This module makes and reads; it never changes or removes one.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::FileTypeExt;
use std::path::PathBuf;
use std::time::Duration;

use arca_kernel::desired::EntryId;
use arca_kernel::ownership::{
    IncusKind, KERNEL_ENTRY_KEY, KERNEL_RETIRING_KEY, ObjectRef, OwnerClass,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};

use crate::read::{IncusError, Kept, TIMEOUT, Target, Unanswered, strict_envelope};
use crate::snapshot::plain_name;
use crate::write::{UnixIncusWriter, own_config};

/// The content type of every volume this writer makes and reads.
pub const BLOCK: &str = "block";
/// The key that carries a volume's incarnation, the last part of its name. Incus gives a volume no uuid.
pub const INCARNATION_KEY: &str = "user.arcakernel.incarnation";
/// The description every made volume carries, for an operator who finds it in Incus.
pub const DESCRIPTION: &str = "Arca workspace data. Arca maps it to one microVM: do not attach, copy, change or delete it by hand.";
/// The local Incus daemon's own socket: the only endpoint a kernel volume is written through.
pub const INCUS_SOCKET: &str = "/var/lib/incus/unix.socket";
/// Past this long, an unsettled create is worth an alert. Time never settles one.
pub const UNSETTLED_ALERT: Duration = Duration::from_secs(15 * 60);
/// The cap on the one POST of a create.
const POST_TIMEOUT: Duration = Duration::from_secs(600);
/// The project feature that gives a project its own custom volumes. Without it, Incus answers a project's volume calls
/// from the default project's store.
const OWN_VOLUMES: &str = "features.storage.volumes";
/// The Ceph pool and cluster the hosts map workspace images from.
const OSD_POOL: &str = "incus";
const CLUSTER: &str = "ceph";

/// The lowercase RFC 4648 base32 alphabet an incarnation is written in.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A workspace volume's name, the only one this writer makes or reads: `ws-`, the 32 lowercase hex characters of the
/// service id, `-`, and the incarnation, 16 random bytes as 26 lowercase unpadded base32 characters. 62 bytes, under
/// Incus's 64-byte name cap, and both parts keep all 128 bits. It is made once per incarnation, kept in the caller's record
/// before any request names it, and read back from there; [`VolumeName::parse`] is its one parser.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VolumeName(String);

impl VolumeName {
    /// A name for a new incarnation of the service `svc` (32 lowercase hex characters), from the kernel's random source.
    pub fn fresh(svc: &str) -> Result<Self, IncusError> {
        if !lower_hex(svc) {
            return Err(refused("a service id is 32 lowercase hex characters"));
        }
        let mut bytes = [0u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut bytes))
            .map_err(|error| IncusError::Io(format!("no random incarnation: {error}")))?;
        Ok(Self(format!("ws-{svc}-{}", base32(&bytes))))
    }

    /// The name `text`, when it is one: it is decoded and encoded again, and must come out the same.
    pub fn parse(text: &str) -> Option<Self> {
        let (svc, incarnation) = text.strip_prefix("ws-")?.split_once('-')?;
        let bytes = unbase32(incarnation)?;
        (lower_hex(svc) && base32(&bytes) == incarnation).then(|| Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The incarnation part, as the volume's `user.arcakernel.incarnation` carries it.
    pub fn incarnation(&self) -> &str {
        &self.0[36..]
    }
}

fn lower_hex(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn base32(bytes: &[u8; 16]) -> String {
    let (mut text, mut bits, mut held) = (String::with_capacity(26), 0u32, 0u32);
    for &byte in bytes {
        held = (held << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(BASE32[((held >> bits) & 31) as usize]));
        }
        held &= (1 << bits) - 1;
    }
    text.push(char::from(BASE32[((held << (5 - bits)) & 31) as usize]));
    text
}

/// The 16 bytes of 26 base32 characters. The two bits left over are checked by the caller's encoding again.
fn unbase32(text: &str) -> Option<[u8; 16]> {
    if text.len() != 26 {
        return None;
    }
    let (mut bytes, mut at, mut bits, mut held) = ([0u8; 16], 0, 0u32, 0u32);
    for letter in text.bytes() {
        let value = BASE32.iter().position(|known| *known == letter)?;
        held = (held << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *bytes.get_mut(at)? = (held >> bits) as u8;
            at += 1;
            held &= (1 << bits) - 1;
        }
    }
    Some(bytes)
}

impl std::fmt::Debug for VolumeName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for VolumeName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for VolumeName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).ok_or_else(|| serde::de::Error::custom("not a workspace volume name"))
    }
}

/// Where one incarnation's create stands, as the caller's record keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Create {
    /// [`KernelVolumes::begin`] read the daemon's pid on the connection its POST will use. Only that [`Begun`] posts: a
    /// plan read back from a record never does.
    Planned { name: VolumeName, pid: u64 },
    /// Nothing of the POST was written. The name is never posted, and a new incarnation may be planned.
    NotSent { name: VolumeName },
    /// The daemon answered the POST with success on its connection, so its handler returned with the storage made; the
    /// read-back decides.
    Made { name: VolumeName },
    /// The daemon answered the POST with its own error envelope, so its handler returned; a read decides.
    EndedErr { name: VolumeName, code: u16 },
    /// No answer of the daemon's was read: a timeout, a reset, an answer that is not its envelope, or a plan read back from
    /// a record. Nothing names the volume again while the daemon of pid `pid` runs; time only raises an alert.
    Unsettled { name: VolumeName, pid: u64 },
    /// The read-back is the volume the create sent. Only a live volume is read for use.
    Live { name: VolumeName },
    /// Incus answered with its own 404 for the volume, under a passing boundary: it holds no row at the name. That says
    /// nothing of RBD storage a failed create's discarded revert or a surviving child may have left; the name is never
    /// posted again.
    Gone { name: VolumeName },
    /// A row is there that no confirmed create made live: it is retired, never used.
    Retiring { name: VolumeName },
    /// Something an operator looks at: no request is sent for it again.
    Anomaly { name: VolumeName, why: Anomaly },
}

/// Why a create is an anomaly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Anomaly {
    /// The create's read-back is not the volume it sent.
    ReadBack,
    /// Incus answered the POST at a fresh name with 409: something else holds the name.
    NameTaken,
}

/// Where a volume lives and how large it is made: the tenant's project, the pool and the size in bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub project: String,
    pub pool: String,
    pub size: u64,
}

/// What [`KernelVolumes::advance`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settle {
    pub state: Create,
    pub alert: bool,
}

/// A live volume as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVolume {
    pub target: Target,
    pub entry: EntryId,
    pub size: Option<String>,
    pub used_by: Vec<String>,
}

/// The writer of one entry's block volumes.
#[derive(Debug, Clone)]
pub struct KernelVolumes {
    writer: UnixIncusWriter,
}

impl KernelVolumes {
    /// A writer for the entry `writer` writes for. `local` is the configured `incus.local`. The writer's socket must be
    /// the local daemon's own, [`INCUS_SOCKET`], a socket itself and not a link to one, and not configured as remote;
    /// any other is refused before any request. The daemon there must then say it is Incus, not a cluster member, and
    /// name its pid: a create's settling rests on that daemon's pid, and on the hosts mapping from the pool it writes.
    pub fn new(writer: UnixIncusWriter, local: Option<bool>) -> Result<Self, IncusError> {
        if local == Some(false) {
            return Err(refused("the Incus endpoint is configured as not local"));
        }
        if writer.socket != local_socket() {
            return Err(refused(
                "the Incus endpoint is not the local daemon's own socket",
            ));
        }
        let kind = fs::symlink_metadata(&writer.socket)
            .map_err(|_| refused("the local daemon's socket is not there"))?
            .file_type();
        if !kind.is_socket() {
            return Err(refused("the local daemon's socket path is not a socket"));
        }
        let volumes = Self { writer };
        let server = volumes.get("/1.0")?;
        let environment = &server["environment"];
        if environment["server"] != "incus"
            || environment["server_clustered"] != Value::Bool(false)
            || !environment["server_pid"].is_u64()
        {
            return Err(refused("the daemon is not a lone Incus that names its pid"));
        }
        Ok(volumes)
    }

    /// Plans the create of `name` as `spec` says.
    pub fn begin(&self, spec: &Spec, name: &VolumeName) -> Result<Begun, IncusError> {
        if spec.size == 0 {
            return Err(refused("a volume has a size"));
        }
        self.boundary(spec, name)?;
        let mut connection = Kept::open(&self.writer.socket)?;
        let read = self.writer.request_bytes("GET", "/1.0", None, None, true)?;
        let framed = connection.ask(&read, self.writer.request_timeout(TIMEOUT))?;
        let server = strict_envelope(&framed.into_raw())?;
        let pid = server["metadata"]["environment"]["server_pid"]
            .as_u64()
            .ok_or_else(|| refused("the Incus daemon names no pid"))?;
        let body = json!({
            "name": name.as_str(),
            "type": "custom",
            "content_type": BLOCK,
            "description": DESCRIPTION,
            "config": {
                "size": format!("{}B", spec.size),
                KERNEL_ENTRY_KEY: self.writer.entry().0,
                INCARNATION_KEY: name.incarnation(),
            },
        });
        let url = format!(
            "/1.0/storage-pools/{}/volumes/custom?project={}",
            spec.pool, spec.project
        );
        Ok(Begun {
            state: Create::Planned {
                name: name.clone(),
                pid,
            },
            request: self
                .writer
                .request_bytes("POST", &url, None, Some(&body), false)?,
            connection,
            writer: self.writer.clone(),
        })
    }

    /// The next state of a recorded create, from reads alone: a plan read back from a record is unsettled; a made create
    /// is live when its read-back is the volume it sent and an anomaly otherwise; an ended or unsettled create whose daemon
    /// is gone is [`Create::Gone`] on Incus's own 404 and [`Create::Retiring`] when a row is there. An unsettled create
    /// whose daemon still runs stays; `waited`, the time since its POST, only raises `alert`. Every other state stays,
    /// with no request. A read that fails leaves the state as it was, as an error.
    pub fn advance(
        &self,
        spec: &Spec,
        state: &Create,
        waited: Duration,
    ) -> Result<Settle, IncusError> {
        let mut alert = false;
        let next = match state {
            Create::Planned { name, pid } => Create::Unsettled {
                name: name.clone(),
                pid: *pid,
            },
            Create::Made { name } => {
                self.boundary(spec, name)?;
                let document = self.get(&volume_url(spec, name))?;
                match self.owned(spec, name, &document, true) {
                    Ok(_) => Create::Live { name: name.clone() },
                    Err(_) => Create::Anomaly {
                        name: name.clone(),
                        why: Anomaly::ReadBack,
                    },
                }
            }
            Create::EndedErr { name, code: 409 } => Create::Anomaly {
                name: name.clone(),
                why: Anomaly::NameTaken,
            },
            Create::EndedErr { name, .. } => self.absence(spec, name)?,
            Create::Unsettled { name, pid } => {
                if self.daemon_pid()? == *pid {
                    alert = waited >= UNSETTLED_ALERT;
                    state.clone()
                } else {
                    self.absence(spec, name)?
                }
            }
            other => other.clone(),
        };
        Ok(Settle { state: next, alert })
    }

    /// Whether a create whose handler is known to have returned left a row: Incus's own 404, met by a boundary read again
    /// after it, is gone; a row is retiring.
    fn absence(&self, spec: &Spec, name: &VolumeName) -> Result<Create, IncusError> {
        self.boundary(spec, name)?;
        match self.get(&volume_url(spec, name)) {
            Ok(_) => Ok(Create::Retiring { name: name.clone() }),
            Err(IncusError::Status { code: 404, .. }) => {
                self.boundary(spec, name)?;
                Ok(Create::Gone { name: name.clone() })
            }
            Err(error) => Err(error),
        }
    }

    /// Refuses, before any request names the volume: a pool name that is not plain and a project outside the writer's
    /// family, before any request at all; then a project whose own config does not set `features.storage.volumes` to
    /// `"true"`, and a pool that is not the Ceph RBD pool the hosts map from (driver `ceph`, OSD pool `incus`, cluster
    /// `ceph`) through the kernel's RBD client (`ceph.rbd.backend` unset or `krbd`). Each is a GET within the writer's budget.
    fn boundary(&self, spec: &Spec, name: &VolumeName) -> Result<(), IncusError> {
        if !plain_name(&spec.pool) {
            return Err(refused("the pool name is not plain"));
        }
        self.writer.allow_target(&volume(spec, name))?;
        let project = self.get(&format!("/1.0/projects/{}", spec.project))?;
        if project["config"][OWN_VOLUMES] != "true" {
            return Err(refused("the project does not keep its own volumes"));
        }
        let pool = self.get(&format!("/1.0/storage-pools/{}", spec.pool))?;
        let config = &pool["config"];
        if pool["driver"] != "ceph" {
            return Err(refused("the pool is not a Ceph RBD pool"));
        }
        if config["ceph.osd.pool_name"] != OSD_POOL || config["ceph.cluster_name"] != CLUSTER {
            return Err(refused("the pool is not the Ceph pool the hosts map from"));
        }
        if config.get("ceph.rbd.backend").is_some() && config["ceph.rbd.backend"] != "krbd" {
            return Err(refused(
                "the pool does not map through the kernel's RBD client",
            ));
        }
        Ok(())
    }

    /// The pid of the daemon that answers a fresh connection.
    fn daemon_pid(&self) -> Result<u64, IncusError> {
        self.get("/1.0")?["environment"]["server_pid"]
            .as_u64()
            .ok_or_else(|| refused("the Incus daemon names no pid"))
    }

    /// Reads a live create's volume, with what Incus names as using it. Any other state is refused before any request,
    /// and so is a volume that is not the entry's own block volume of that incarnation in the tenant's own store, or that
    /// carries a retiring mark.
    pub fn read(&self, spec: &Spec, state: &Create) -> Result<KernelVolume, IncusError> {
        let Create::Live { name } = state else {
            return Err(refused("only a live create's volume is read"));
        };
        self.boundary(spec, name)?;
        let document = self.get(&volume_url(spec, name))?;
        self.owned(spec, name, &document, false).map_err(refused)
    }

    /// The volume `document` read at `name`, when it is the entry's own block volume of that incarnation. A create's
    /// read-back (`made`) must also show the size and the description it sent.
    fn owned(
        &self,
        spec: &Spec,
        name: &VolumeName,
        document: &Value,
        made: bool,
    ) -> Result<KernelVolume, &'static str> {
        let target = volume(spec, name);
        let config = own_config(document).map_err(|_| "the volume's config is not text")?;
        let owner = OwnerClass::Kernel {
            entry: self.writer.entry().clone(),
        };
        if self.writer.owner_class(&target, &config) != owner {
            return Err("the volume is not the entry's own");
        }
        if config.get(INCARNATION_KEY).map(String::as_str) != Some(name.incarnation()) {
            return Err("the volume is another incarnation");
        }
        if document["content_type"] != BLOCK {
            return Err("the volume is not a block volume");
        }
        // Incus names the store that answered: another project's when the tenant's stopped keeping its own volumes.
        if document["project"] != spec.project.as_str() {
            return Err("the volume was read from another project's store");
        }
        if config.contains_key(KERNEL_RETIRING_KEY) {
            return Err("the volume carries a retiring mark");
        }
        let used_by = match document.get("used_by") {
            None | Some(Value::Null) => Vec::new(),
            Some(users) => serde_json::from_value(users.clone())
                .map_err(|_| "the volume's used_by is not a list of text")?,
        };
        let size = config.get("size").cloned();
        if made
            && (size.as_deref() != Some(format!("{}B", spec.size).as_str())
                || document["description"] != DESCRIPTION)
        {
            return Err("the volume is not what the create sent");
        }
        Ok(KernelVolume {
            target,
            entry: self.writer.entry().clone(),
            size,
            used_by,
        })
    }

    fn get(&self, url: &str) -> Result<Value, IncusError> {
        let framed = self.writer.send_checked("GET", url, None, None, TIMEOUT)?;
        Ok(strict_envelope(&framed.into_raw())?["metadata"].clone())
    }
}

/// A create that read the daemon's pid on its connection and has not sent its POST. It posts once, on that connection.
pub struct Begun {
    state: Create,
    connection: Kept,
    request: Vec<u8>,
    writer: UnixIncusWriter,
}

impl Begun {
    /// The state the caller records, durably, before [`Begun::post`].
    pub fn state(&self) -> &Create {
        &self.state
    }

    /// Sends the one POST on the connection that read the pid, once `recorded`, the state the caller read back from its
    /// record, is this plan; any other is refused before any byte is written.
    pub fn post(self, recorded: &Create) -> Result<Create, IncusError> {
        if *recorded != self.state {
            return Err(refused("the record does not hold this create's plan"));
        }
        let Create::Planned { name, pid } = self.state else {
            return Err(refused("not a plan"));
        };
        let timeout = self.writer.request_timeout(POST_TIMEOUT);
        let framed = match self.connection.last(&self.request, timeout) {
            Ok(framed) => framed,
            Err(Unanswered::NotSent) => return Ok(Create::NotSent { name }),
            Err(Unanswered::MaybeSent) => return Ok(Create::Unsettled { name, pid }),
        };
        Ok(match strict_envelope(&framed.into_raw()) {
            Ok(_) => Create::Made { name },
            Err(IncusError::Status { code: 409, .. }) => Create::Anomaly {
                name,
                why: Anomaly::NameTaken,
            },
            Err(IncusError::Status { code, .. }) => Create::EndedErr { name, code },
            Err(_) => Create::Unsettled { name, pid },
        })
    }
}

/// The local daemon's own socket, as tests stand it in.
#[cfg(not(test))]
fn local_socket() -> PathBuf {
    PathBuf::from(INCUS_SOCKET)
}

/// The local daemon's own socket, as tests stand it in.
#[cfg(test)]
fn local_socket() -> PathBuf {
    tests::LOCAL
        .with(|local| local.borrow().clone())
        .unwrap_or_else(|| PathBuf::from(INCUS_SOCKET))
}

fn volume(spec: &Spec, name: &VolumeName) -> Target {
    ObjectRef {
        kind: IncusKind::Volume,
        project: spec.project.clone(),
        parent: Some(spec.pool.clone()),
        name: name.as_str().to_string(),
        uuid: None,
    }
}

fn volume_url(spec: &Spec, name: &VolumeName) -> String {
    format!(
        "/1.0/storage-pools/{}/volumes/custom/{}?project={}",
        spec.pool,
        name.as_str(),
        spec.project
    )
}

fn refused(reason: &str) -> IncusError {
    IncusError::Refused(reason.to_string())
}

#[cfg(test)]
mod tests;
