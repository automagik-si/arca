//! Arca's Incus access. The read client sends only GET. The journal writer changes kernel-family objects under ownership
//! checks. The adoption writer has its separate closed migration table. The device assigner changes only one existing
//! instance's `devices` map, only for a kernel-family instance after the owner approved an action proposal; it is not part
//! of the desired-state journal. The import writer sets or clears one key, the kernel's entry mark, on an instance the
//! configuration allowlists in another manager's project, and sends nothing else. The state changer starts, gracefully stops or gracefully restarts one existing kernel-family
//! instance, and takes, restores and removes the Incus snapshots of a service's instance and of its custom volumes. The snapshot writer adds snapshot pools and copies apps and data volumes into its own
//! `arcak-snapshots` project after the owner approved it (a host folder through a short-lived copy helper container
//! there), and writes nowhere else. The
//! service exec module adds only closed commands, fixed file destinations and exact recording cleanup; it is called by
//! serve's audited seam, never by Provider or plugins. The kernel volume writer makes and reads a workspace's block data
//! volume through the local daemon's own socket, settling each create only by the daemon's answer or a new daemon; the
//! journal writer refuses to write one.
//! The recording shim refuses every method except GET. The fake serves fixtures and accepts writes only in memory.

#[cfg(feature = "write")]
pub mod adopt;
#[cfg(feature = "write")]
pub mod assign;
#[cfg(feature = "write")]
pub mod exec;
pub mod fake;
pub mod fake_storage;
#[cfg(feature = "write")]
pub mod folder;
/// One run of a function: the start, the stop and the console log of a function's own instance.
#[cfg(feature = "write")]
pub mod function_run;
#[cfg(feature = "write")]
pub mod image;
#[cfg(feature = "write")]
pub mod import;
/// Kernel-marked block volumes: a workspace's data volume, made and read only as the writer's entry's own.
#[cfg(feature = "write")]
pub mod kernel_volume;
#[cfg(feature = "write")]
pub mod lifecycle;
/// The move writer: the migration push between two Incus daemons, the start, stop and delete a move needs, and nothing else.
#[cfg(feature = "write")]
pub mod migrate;
pub mod read;
/// A container service's `/run` in memory: the image's `/run` emptied on the root disk, and the mount read back.
#[cfg(feature = "write")]
pub mod run_dir;
/// The per-job runner machines of a CI runner pool: created, written into, run and deleted, only with the pool's mark.
#[cfg(feature = "write")]
pub mod runner_vm;
pub mod shim;
#[cfg(feature = "write")]
pub mod snapshot;
/// The writer of an instance import: one virtual machine moved in from an outside hypervisor, with its volumes and ACLs.
#[cfg(feature = "write")]
pub mod vm_import;
#[cfg(feature = "write")]
pub mod write;

#[cfg(feature = "write")]
pub use adopt::{
    ADOPT_ENTRY_PREFIX, AdoptRequest, AdoptStep, AdoptTarget, AdoptWriter, Allowances, Device,
    Devices, Expect, ExpectClass, NETWORKS_ACCESS, NIC_KEPT_KEYS, Needed, PIN_KEYS, Pin, PreImage,
    Side, StepOutcome, adoption_project_body, needed_allowances, pin_patch,
};
#[cfg(feature = "write")]
pub use assign::{DeviceAssigner, GpuChange, InstanceDevices, device_name, normalize_pci};
pub use fake::{Appears, OpId, PushPlan};
pub use fake::{
    FakeIncus, FakeState, LxcSplit, RecordedRequest, WriteRecord, lxc_execute_argv,
    oci_entrypoint_args,
};
#[cfg(feature = "write")]
pub use import::{ImportRead, ImportTarget, ImportWriter, import_allowance};
#[cfg(feature = "write")]
pub use kernel_volume::{
    Anomaly, BLOCK, Begun, Create, DESCRIPTION, INCARNATION_KEY, INCUS_SOCKET, KernelVolume,
    KernelVolumes, Settle, Spec, UNSETTLED_ALERT, VolumeName,
};
#[cfg(feature = "write")]
pub use lifecycle::{
    CALL_BUDGET, ChangeFailure, FetchedImage, GRACE_SECONDS, InstanceSnapshot, InstanceState,
    NotTaken, OperationEnd, PartFailure, SnapshotPart, StateAction, StateChanger, TakenPart,
    Unfinished,
};
#[cfg(feature = "write")]
pub use migrate::{MOVE_SNAPSHOT_PREFIX, MoveWriter, OpState, PushTarget, Receive, Snapshot};
pub use read::{IncusError, IncusRead, Target, Unconfirmed, UnixIncus};
pub use read::{
    OPERATIONS_PATH, RunningOp, SESSION_DESCRIPTIONS, TOKEN_CLASS, operation_names, running_on,
    running_operations, wait_operation, writing_on,
};
pub use shim::{RecordingShim, ShimHandle, ShimSummary};
#[cfg(feature = "write")]
pub use snapshot::{
    FS_UUID_KEY, LateReport, PoolSource, Progress, SNAPSHOT_POOL_DESCRIPTION, SNAPSHOT_PROJECT,
    SNAPSHOT_STORAGE_KEY, SnapshotWriter, VERIFIED_KEY,
};
#[cfg(feature = "write")]
pub use vm_import::{IMPORT_ACL_PREFIX, IMPORT_KEY, VmImportWriter, import_marked};
#[cfg(feature = "write")]
pub use write::{
    Owned, ProjectFamily, Reading, RegistryCredential, UnixIncusWriter, acl_rules_match,
    address_holds_credential, canonical_acl_rules,
};
