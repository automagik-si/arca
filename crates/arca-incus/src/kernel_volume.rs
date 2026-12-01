//! Kernel-marked block volumes: one Incus custom volume of content type `block` whose own config carries the kernel's
//! entry mark (`user.arcakernel.entry`), so the ownership classifier names it `Kernel { entry }`.
//!
//! The writer sits on the journal writer ([`UnixIncusWriter`]) and adds nothing to what that writer may reach: the project
//! family, the classifier and the free-name check gate every create, the volume's project must keep its own volumes
//! (`features.storage.volumes`) and its pool must report the Ceph RBD driver before a create, a read or a delete, a read returns a volume only when it classes as the
//! writer's entry's own and is of content type `block`, and a delete is refused while Incus names anything in the volume's
//! `used_by`, and is otherwise that writer's retiring mark followed by its checked DELETE. What it sends: a POST
//! of the volume (its size and the mark, nothing else), a PATCH that adds the retiring mark and a DELETE. Every read is a
//! GET. The volume's `used_by` is read with it.

use arca_kernel::canon::Digest;
use arca_kernel::desired::EntryId;
use arca_kernel::ownership::{IncusKind, KERNEL_ENTRY_KEY, ObjectRef};
use serde_json::{Value, json};

use crate::read::{IncusError, IncusRead, Target, Unconfirmed, UnixIncus};
use crate::snapshot::plain_name;
use crate::write::{Owned, UnixIncusWriter};

/// The content type of every volume this writer makes and reads.
pub const BLOCK: &str = "block";
/// The driver of the only pool a kernel volume lives in: Ceph RBD, so the volume is an RBD image a host can map.
pub const CEPH: &str = "ceph";
/// The project feature that gives a project its own custom volumes. Without it, Incus answers a project's volume calls
/// from the default project's store.
const OWN_VOLUMES: &str = "features.storage.volumes";

/// A block volume read as the writer's entry's own, with what Incus said uses it at that read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVolume {
    owned: Owned,
    size: Option<String>,
    used_by: Vec<String>,
}

impl KernelVolume {
    pub fn target(&self) -> &Target {
        self.owned.target()
    }

    /// The entry whose mark the volume carries.
    pub fn entry(&self) -> &EntryId {
        self.owned.entry()
    }

    /// The volume's `size` config key, as Incus keeps it.
    pub fn size(&self) -> Option<&str> {
        self.size.as_deref()
    }

    /// The objects Incus names as using the volume (an instance or a profile that has it as a disk), as its paths.
    pub fn used_by(&self) -> &[String] {
        &self.used_by
    }
}

/// The writer of one entry's block volumes.
#[derive(Debug, Clone)]
pub struct KernelVolumes {
    writer: UnixIncusWriter,
}

impl KernelVolumes {
    /// A writer for the entry `writer` writes for, within its project family.
    pub fn new(writer: UnixIncusWriter) -> Self {
        Self { writer }
    }

    /// Makes the block volume `name` of `size` bytes in `pool` of `project`, carrying this entry's mark and nothing
    /// else, and reads it back. The name must be free and the size above zero.
    pub fn create(
        &self,
        project: &str,
        pool: &str,
        name: &str,
        size: u64,
    ) -> Result<KernelVolume, IncusError> {
        if size == 0 {
            return Err(IncusError::Refused("a volume has a size".to_string()));
        }
        let target = volume(project, pool, name);
        self.boundary(&target)?;
        let body = json!({
            "content_type": BLOCK,
            "config": { "size": size.to_string(), KERNEL_ENTRY_KEY: self.writer.entry().0 },
        });
        self.writer.create(&target, &body)?;
        // The create landed, so whatever the read finds is said as a write that landed, never as one refused.
        self.read_target(&target).map_err(|error| {
            IncusError::AppliedUnconfirmed(Box::new(Unconfirmed {
                target: target.clone(),
                uuid: None,
                owner: None,
                reason: format!("the read-back is not this entry's block volume: {error}"),
            }))
        })
    }

    /// Reads the volume `name` of `pool` in `project`. One that is not this entry's own, or not a block volume, is refused.
    pub fn read(&self, project: &str, pool: &str, name: &str) -> Result<KernelVolume, IncusError> {
        let target = volume(project, pool, name);
        self.boundary(&target)?;
        self.read_target(&target)
    }

    /// Deletes a volume this entry owns. It is read again first, and one that Incus names as used by anything is refused
    /// before any write. It is then marked as retiring with `removal` (the digest the caller keeps for this removal, so a
    /// removal that stopped half way finishes with the same digest and no other) and deleted through the journal writer's
    /// checked DELETE, then read once more: only a 404 is done, and any other answer is a write that landed unconfirmed.
    /// A volume already gone at the first read is done too, with nothing sent, so a removal replayed after its DELETE
    /// landed finishes as that last read does.
    pub fn delete(&self, volume: &KernelVolume, removal: &Digest) -> Result<(), IncusError> {
        self.boundary(volume.target())?;
        let fresh = match self.read_target(volume.target()) {
            Err(IncusError::Status { code: 404, .. }) => return Ok(()),
            other => other?,
        };
        if !fresh.used_by.is_empty() {
            return Err(IncusError::Refused(
                "the volume is in use by an Incus instance or profile".to_string(),
            ));
        }
        let retiring = self.writer.tombstone(&fresh.owned, removal)?;
        self.writer.delete(&retiring)?;
        let landed = |reason: String| {
            IncusError::AppliedUnconfirmed(Box::new(Unconfirmed {
                target: volume.target().clone(),
                uuid: None,
                owner: None,
                reason,
            }))
        };
        match self.writer.get_etag(volume.target()) {
            Err(IncusError::Status { code: 404, .. }) => Ok(()),
            Ok(_) => Err(landed("the volume still reads back".to_string())),
            Err(error) => Err(landed(format!("the read-back failed: {error}"))),
        }
    }

    /// Refuses, before any call on the volume, a target whose project does not set `features.storage.volumes` to
    /// `"true"` in its own config, and one whose pool does not report the Ceph RBD driver. Both are read with a GET.
    fn boundary(&self, target: &Target) -> Result<(), IncusError> {
        let project = ObjectRef {
            kind: IncusKind::Project,
            project: target.project.clone(),
            parent: None,
            name: target.project.clone(),
            uuid: None,
        };
        let (metadata, _) = self.writer.get_etag(&project)?;
        if metadata["config"][OWN_VOLUMES].as_str() != Some("true") {
            return Err(IncusError::Refused(
                "the project does not keep its own volumes".to_string(),
            ));
        }
        let pool = target
            .parent
            .as_deref()
            .filter(|pool| plain_name(pool))
            .ok_or_else(|| IncusError::Refused("the pool name is not plain".to_string()))?;
        let found = UnixIncus::new(self.writer.socket.clone())
            .get(&format!("/1.0/storage-pools/{pool}"))?;
        if found.get("driver").and_then(Value::as_str) != Some(CEPH) {
            return Err(IncusError::Refused(
                "the pool is not a Ceph RBD pool".to_string(),
            ));
        }
        Ok(())
    }

    fn read_target(&self, target: &Target) -> Result<KernelVolume, IncusError> {
        let owned = self.writer.read_owned(target)?;
        let (metadata, etag) = self.writer.get_etag(target)?;
        if etag != owned.etag() {
            return Err(IncusError::Refused(
                "the volume changed while it was read".to_string(),
            ));
        }
        if metadata.get("content_type").and_then(Value::as_str) != Some(BLOCK) {
            return Err(IncusError::Refused(
                "the volume is not a block volume".to_string(),
            ));
        }
        let used_by = match metadata.get("used_by") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(users)) => users
                .iter()
                .map(|user| user.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| IncusError::Decode("a used_by item is not text".to_string()))?,
            Some(_) => {
                return Err(IncusError::Decode("used_by is not a list".to_string()));
            }
        };
        Ok(KernelVolume {
            size: owned.config().get("size").cloned(),
            owned,
            used_by,
        })
    }
}

fn volume(project: &str, pool: &str, name: &str) -> Target {
    ObjectRef {
        kind: IncusKind::Volume,
        project: project.to_string(),
        parent: Some(pool.to_string()),
        name: name.to_string(),
        uuid: None,
    }
}
