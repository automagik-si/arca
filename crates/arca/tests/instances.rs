//! Consolidated adoption, import, migration, snapshot, function, and bridged-service integration tests.

mod common;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

#[path = "instances/adopt_apply.rs"]
mod adopt_apply;
#[path = "instances/adopt_release.rs"]
mod adopt_release;
#[path = "instances/folder_snapshot_real_incus.rs"]
mod folder_snapshot_real_incus;
#[path = "instances/functions.rs"]
mod functions;
#[path = "instances/gpu_assign.rs"]
mod gpu_assign;
#[path = "instances/host_network.rs"]
mod host_network;
#[path = "instances/instance_import.rs"]
mod instance_import;
#[path = "instances/instance_move.rs"]
mod instance_move;
#[path = "instances/instance_move_live.rs"]
mod instance_move_live;
#[path = "instances/instance_move_preflight.rs"]
mod instance_move_preflight;
#[path = "instances/os2_update.rs"]
mod os2_update;
#[path = "instances/os_update.rs"]
mod os_update;
#[path = "instances/services_bridged.rs"]
mod services_bridged;
#[path = "instances/snapshot_real_incus.rs"]
mod snapshot_real_incus;
#[path = "instances/snapshots.rs"]
mod snapshots;
