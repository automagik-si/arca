//! Consolidated integration tests for `arca-incus`.

#[path = "suite/boundary.rs"]
mod boundary;
#[path = "suite/get_only.rs"]
mod get_only;
#[path = "suite/operations.rs"]
mod operations;

#[cfg(feature = "write")]
#[path = "suite/adopt.rs"]
mod adopt;
#[cfg(feature = "write")]
#[path = "suite/function_run.rs"]
mod function_run;
#[cfg(feature = "write")]
#[path = "suite/os_update.rs"]
mod os_update;
#[cfg(feature = "write")]
#[path = "suite/runner_vm.rs"]
mod runner_vm;
#[cfg(feature = "write")]
#[path = "suite/service_exec.rs"]
mod service_exec;
#[cfg(feature = "write")]
#[path = "suite/service_snapshot_real_incus.rs"]
mod service_snapshot_real_incus;
#[cfg(feature = "write")]
#[path = "suite/service_snapshots.rs"]
mod service_snapshots;
#[cfg(feature = "write")]
#[path = "suite/vm_import.rs"]
mod vm_import;
#[cfg(feature = "write")]
#[path = "suite/write.rs"]
mod write;
