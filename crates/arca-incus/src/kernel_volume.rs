//! Kernel-marked block volumes: an Incus custom volume of content type `block` in a Ceph RBD pool whose own config
//! carries the kernel's entry mark, so the ownership classifier names it `Kernel { entry }`.
//!
//! The writer sits on the journal writer and adds nothing to what that writer may reach: the project family, the
//! classifier at every write and a free name at a create (OWNERSHIP Rule 83). Every call checks the volume's project
//! (the family before any request, then its own `features.storage.volumes`) and its pool (Ceph RBD) before it names the
//! volume. It sends a POST of the volume, a PATCH of its retiring mark under the ETag it verified, and a DELETE; every
//! other request is a GET.

use std::fs::File;
use std::io::Read;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use arca_kernel::canon::Digest;
use arca_kernel::desired::EntryId;
use arca_kernel::ownership::{IncusKind, KERNEL_ENTRY_KEY, KERNEL_RETIRING_KEY, ObjectRef};
use serde_json::{Value, json};

use crate::read::{IncusError, TIMEOUT, Target, Unconfirmed, checked_envelope};
use crate::snapshot::plain_name;
use crate::write::{Owned, UnixIncusWriter};

/// The content type of every volume this writer makes and reads.
pub const BLOCK: &str = "block";
/// The key that names one volume's incarnation: 16 random bytes as hex, set at its create and never changed, so a volume
/// made again at the same address, even with the same size and mark, is another volume. Incus gives a volume no uuid.
pub const INCARNATION_KEY: &str = "user.arcakernel.incarnation";
/// The driver of the only pool a kernel volume lives in: Ceph RBD, so the volume is an RBD image a host can map.
const CEPH: &str = "ceph";
/// The project feature that gives a project its own custom volumes. Without it, Incus answers a project's volume calls
/// from the default project's store.
const OWN_VOLUMES: &str = "features.storage.volumes";

/// A block volume read as the writer's entry's own, with what Incus said uses it at that read.
#[derive(Clone, PartialEq, Eq)]
pub struct KernelVolume {
    owned: Owned,
    /// The volume's document as read under the owner read's ETag, less `used_by`, which Incus works out from other
    /// objects: every field Incus stores for the volume, its config with the incarnation, and its description.
    stored: Value,
    used_by: Vec<String>,
}

impl std::fmt::Debug for KernelVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelVolume")
            .field("target", self.target())
            .field("used_by", &self.used_by)
            .finish_non_exhaustive()
    }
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
        self.owned.config().get("size").map(String::as_str)
    }

    /// What Incus names as using the volume (an instance or a profile that has it as a disk), as paths.
    pub fn used_by(&self) -> &[String] {
        &self.used_by
    }
}

/// The writer of one entry's block volumes.
#[derive(Debug, Clone)]
pub struct KernelVolumes {
    writer: UnixIncusWriter,
    /// The turn of this entry's writes, one at a time, shared by every clone: a create, or a delete from its first read
    /// through its DELETE and the read that shows it done.
    turn: Arc<Mutex<()>>,
}

impl KernelVolumes {
    /// A writer for the entry `writer` writes for, within its project family.
    pub fn new(writer: UnixIncusWriter) -> Self {
        Self {
            writer,
            turn: Arc::default(),
        }
    }

    /// Takes the turn of this entry's writes. One that another call holds is refused before any request: no second
    /// removal or create at a volume's address runs between a removal's last read and its DELETE.
    fn turn(&self) -> Result<MutexGuard<'_, ()>, IncusError> {
        match self.turn.try_lock() {
            Ok(turn) => Ok(turn),
            // A call that panicked left nothing in memory to repair: the next one reads Incus again.
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => Err(refused(
                "another write of this entry's volumes is in flight",
            )),
        }
    }

    /// Makes the block volume `name` of `size` bytes (above zero) in `pool` of `project`, carrying this entry's mark and
    /// a new incarnation and nothing else, and reads it back with that incarnation. It runs in the entry's turn.
    pub fn create(
        &self,
        project: &str,
        pool: &str,
        name: &str,
        size: u64,
    ) -> Result<KernelVolume, IncusError> {
        if size == 0 {
            return Err(refused("a volume has a size"));
        }
        let _turn = self.turn()?;
        let target = volume(project, pool, name);
        self.boundary(&target)?;
        let incarnation = new_incarnation()?;
        let config = json!({
            "size": format!("{size}B"),
            KERNEL_ENTRY_KEY: self.writer.entry().0,
            INCARNATION_KEY: incarnation,
        });
        let body = json!({ "content_type": BLOCK, "config": config });
        self.writer.create(&target, &body)?;
        // The create landed, so whatever the read finds is a write that landed, never one refused.
        self.read_volume(&target)
            .and_then(|made| match made.owned.config().get(INCARNATION_KEY) {
                Some(found) if *found == incarnation => Ok(made),
                _ => Err(refused("another incarnation")),
            })
            .map_err(|error| {
                landed(
                    &target,
                    format!("the read-back is not this create's: {error}"),
                )
            })
    }

    /// Reads the volume `name` of `pool` in `project`. One that is not this entry's own block volume is refused.
    pub fn read(&self, project: &str, pool: &str, name: &str) -> Result<KernelVolume, IncusError> {
        let target = volume(project, pool, name);
        self.boundary(&target)?;
        self.read_volume(&target)
    }

    /// Deletes a volume this entry owns, as the removal `removal`. A handle read for another entry is refused before any
    /// request. The rest runs in the entry's turn. The volume is read again: a volume already gone is done, and
    /// one that is not the volume the handle read (every stored field, save this removal's own retiring mark), or that
    /// Incus names anything in the `used_by` of, is refused before any write. It is then marked as retiring with `removal`
    /// under the ETag of that read, deleted through the journal writer, which reads it again immediately before its
    /// DELETE and requires that mark, and read once more: only a 404 is done.
    pub fn delete(&self, volume: &KernelVolume, removal: &Digest) -> Result<(), IncusError> {
        if volume.entry() != self.writer.entry() {
            return Err(refused("the volume was read for another entry"));
        }
        let _turn = self.turn()?;
        let target = volume.target();
        self.boundary(target)?;
        // A volume already gone is done, as the last read below rules, so a removal replayed after its DELETE finishes.
        let fresh = match self.read_volume(target) {
            Err(IncusError::Status { code: 404, .. }) => return Ok(()),
            read => read?,
        };
        if !same_volume(volume, &fresh, removal) {
            return Err(refused("the volume is not the one the handle read"));
        }
        if !fresh.used_by.is_empty() {
            return Err(refused(
                "the volume is in use by an Incus instance or profile",
            ));
        }
        let retiring = self.retire(&fresh, removal)?;
        self.writer.delete(&retiring)?;
        match self.writer.get_etag(target) {
            Err(IncusError::Status { code: 404, .. }) => Ok(()),
            Ok(_) => Err(landed(target, "the volume still reads back".to_string())),
            Err(error) => Err(landed(target, format!("the read-back failed: {error}"))),
        }
    }

    /// Marks `fresh` as retiring with `removal` under the ETag of the read that compared it, and reads the mark back with
    /// every other stored field unchanged. Incus 7.6 decodes a volume's PATCH into a struct whose description is a plain
    /// string and stores it as sent, so the PATCH names the description that read showed; it merges only the config.
    fn retire(&self, fresh: &KernelVolume, removal: &Digest) -> Result<Owned, IncusError> {
        let mark = removal.to_hex();
        match fresh.owned.tombstone() {
            Some(own) if own == mark => return Ok(fresh.owned.clone()),
            Some(_) => return Err(refused("the volume carries another removal's mark")),
            None => {}
        }
        let target = fresh.target();
        let (project, name) = (target.project.as_str(), target.name.as_str());
        let pool = target.parent.as_deref().unwrap_or_default();
        if ![project, pool, name].into_iter().all(plain_name) {
            return Err(refused("a volume name is not plain"));
        }
        let url = format!("/1.0/storage-pools/{pool}/volumes/custom/{name}?project={project}");
        let mut body = json!({ "config": { KERNEL_RETIRING_KEY: mark } });
        if let Some(description) = fresh.stored.get("description") {
            body["description"] = description.clone();
        }
        let etag = Some(fresh.owned.etag());
        let framed = self
            .writer
            .send_checked("PATCH", &url, etag, Some(&body), TIMEOUT)?;
        checked_envelope(&framed.into_raw())?;
        let marked = self
            .read_volume(target)
            .map_err(|error| landed(target, format!("the read-back failed: {error}")))?;
        if marked.owned.tombstone() != Some(mark.as_str()) || !same_volume(fresh, &marked, removal)
        {
            return Err(landed(
                target,
                "the read-back is not the volume with its retiring mark".to_string(),
            ));
        }
        Ok(marked.owned)
    }

    /// Refuses a volume whose project is outside the writer's family, before any request, or does not set
    /// `features.storage.volumes` to `"true"` in its own config, and one whose pool's document does not name the Ceph RBD
    /// driver. The project and the pool are each read with a GET, within the writer's budget. Nothing of the volume is
    /// asked first.
    fn boundary(&self, target: &Target) -> Result<(), IncusError> {
        let project = ObjectRef {
            kind: IncusKind::Project,
            project: target.project.clone(),
            parent: None,
            name: target.project.clone(),
            uuid: None,
        };
        // `read_class` checks the family before it sends anything, as every read of the journal writer does.
        let own = self
            .writer
            .read_class(&project)?
            .config
            .get(OWN_VOLUMES)
            .cloned();
        if own.as_deref() != Some("true") {
            return Err(refused("the project does not keep its own volumes"));
        }
        let pool = target.parent.as_deref().filter(|pool| plain_name(pool));
        let pool = pool.ok_or_else(|| refused("the pool name is not plain"))?;
        let url = format!("/1.0/storage-pools/{pool}");
        let framed = self.writer.send_checked("GET", &url, None, None, TIMEOUT)?;
        if checked_envelope(&framed.into_raw())?["metadata"]["driver"] != CEPH {
            return Err(refused("the pool is not a Ceph RBD pool"));
        }
        Ok(())
    }

    /// Reads a volume: its owner first, then its document under the same ETag, which must be a block volume with an
    /// incarnation.
    fn read_volume(&self, target: &Target) -> Result<KernelVolume, IncusError> {
        let owned = self.writer.read_owned(target)?;
        let (mut stored, etag) = self.writer.get_etag(target)?;
        if etag != owned.etag() {
            return Err(refused("the volume changed while it was read"));
        }
        if stored["content_type"] != BLOCK {
            return Err(refused("the volume is not a block volume"));
        }
        if owned
            .config()
            .get(INCARNATION_KEY)
            .is_none_or(String::is_empty)
        {
            return Err(refused("the volume carries no incarnation"));
        }
        let used_by = match stored
            .as_object_mut()
            .and_then(|fields| fields.remove("used_by"))
        {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(users)) => users
                .iter()
                .map(|user| user.as_str().map(str::to_string))
                .collect::<Option<_>>()
                .ok_or_else(|| IncusError::Decode("a used_by item is not text".to_string()))?,
            Some(_) => return Err(IncusError::Decode("used_by is not a list".to_string())),
        };
        Ok(KernelVolume {
            owned,
            stored,
            used_by,
        })
    }
}

/// Whether `fresh` is the volume `handle` read: every stored field the same, the incarnation and the description
/// included, save this removal's own retiring mark, which `fresh` may carry when `handle` was read before it. The
/// description is compared here because Incus's volume ETag covers only the name, the type and the config.
fn same_volume(handle: &KernelVolume, fresh: &KernelVolume, removal: &Digest) -> bool {
    let mut seen = fresh.stored.clone();
    let own_mark = fresh.owned.tombstone() == Some(removal.to_hex().as_str());
    if handle.owned.tombstone().is_none()
        && own_mark
        && let Some(config) = seen["config"].as_object_mut()
    {
        config.remove(KERNEL_RETIRING_KEY);
    }
    seen == handle.stored
}

/// A new incarnation: 16 random bytes from the kernel's random source, as hex.
fn new_incarnation() -> Result<String, IncusError> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|error| IncusError::Io(format!("no random incarnation: {error}")))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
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

fn refused(reason: &str) -> IncusError {
    IncusError::Refused(reason.to_string())
}

/// A write that landed and whose read-back did not confirm it.
fn landed(target: &Target, reason: String) -> IncusError {
    IncusError::AppliedUnconfirmed(Box::new(Unconfirmed {
        target: target.clone(),
        uuid: None,
        owner: None,
        reason,
    }))
}
