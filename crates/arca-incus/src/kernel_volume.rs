//! Kernel-marked block volumes: an Incus custom volume of content type `block` in a Ceph RBD pool whose own config
//! carries the kernel's entry mark, so the ownership classifier names it `Kernel { entry }`.

use arca_kernel::canon::Digest;
use arca_kernel::desired::EntryId;

use crate::read::{IncusError, Target};
use crate::write::{Owned, UnixIncusWriter};

/// The content type of every volume this writer makes and reads.
pub const BLOCK: &str = "block";

/// A block volume read as the writer's entry's own, with what Incus said uses it at that read.
#[derive(Clone, PartialEq, Eq)]
pub struct KernelVolume {
    owned: Owned,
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
}

impl KernelVolumes {
    /// A writer for the entry `writer` writes for, within its project family.
    pub fn new(writer: UnixIncusWriter) -> Self {
        Self { writer }
    }

    /// Makes the block volume `name` of `size` bytes in `pool` of `project`.
    pub fn create(
        &self,
        project: &str,
        pool: &str,
        name: &str,
        size: u64,
    ) -> Result<KernelVolume, IncusError> {
        let _ = (&self.writer, project, pool, name, size);
        Err(not_built())
    }

    /// Reads the volume `name` of `pool` in `project`.
    pub fn read(&self, project: &str, pool: &str, name: &str) -> Result<KernelVolume, IncusError> {
        let _ = (project, pool, name);
        Err(not_built())
    }

    /// Deletes a volume this entry owns, as the removal `removal`.
    pub fn delete(&self, volume: &KernelVolume, removal: &Digest) -> Result<(), IncusError> {
        let _ = (volume, removal);
        Err(not_built())
    }
}

fn not_built() -> IncusError {
    IncusError::Io("the kernel volume writer is not built yet".to_string())
}
