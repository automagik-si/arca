//! Builds a tenant-free workspace template and restores it with a promoted data disk.

use std::path::{Path, PathBuf};
use std::time::Duration;

use arca_fc_agent::Request;
use arca_runners::firecracker::helper::{
    API_SOCKET, Command, DATA_DISK, Helper, SNAPSHOT_MEMORY, SNAPSHOT_STATE, WorkspaceCommand,
    workspace_tap,
};
use arca_runners::firecracker::{api, cold_boot_with};
use arca_runners::launcher::LaunchError;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// The helper's 16-digit lowercase hexadecimal snapshot key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoldenSnapshotKey(String);

impl GoldenSnapshotKey {
    pub fn new(kernel: &str, rootfs: &str, rootfs_digest: &str, vcpu: u32, mem_mib: u64) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"arca-workspace-snapshot-v1\0");
        for field in [kernel, rootfs, rootfs_digest] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        hash.update(vcpu.to_be_bytes());
        hash.update(mem_mib.to_be_bytes());
        Self(format!(
            "{:016x}",
            u64::from_be_bytes(hash.finalize()[..8].try_into().expect("SHA-256 prefix"))
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub struct GoldenSnapshotSpec<'a> {
    pub kernel: &'a str,
    pub rootfs: &'a str,
    pub rootfs_digest: &'a str,
    pub vcpu: u32,
    pub mem_mib: u64,
}

pub trait FirecrackerApi {
    fn wait(&self, root: &Path) -> Result<(), LaunchError>;

    fn call(&self, root: &Path, method: &str, path: &str, body: Value) -> Result<(), LaunchError>;
}

pub struct UnixFirecracker;

impl FirecrackerApi for UnixFirecracker {
    fn wait(&self, root: &Path) -> Result<(), LaunchError> {
        api::wait_socket(&root.join(API_SOCKET), Duration::from_secs(10))
    }

    fn call(&self, root: &Path, method: &str, path: &str, body: Value) -> Result<(), LaunchError> {
        let timeout = if path == "/snapshot/create" {
            Duration::from_secs(180)
        } else {
            api::CALL_TIMEOUT
        };
        api::call_waiting(&root.join(API_SOCKET), method, path, Some(&body), timeout).map(|_| ())
    }
}

pub(crate) fn boot_vm(
    vm: &dyn FirecrackerApi,
    root: &Path,
    vcpu: u32,
    mem_mib: u64,
    boot_args: &str,
    tap: &str,
) -> Result<(), LaunchError> {
    vm.wait(root)?;
    cold_boot_with(
        vcpu,
        mem_mib,
        boot_args,
        tap,
        Some(DATA_DISK),
        |path, body| vm.call(root, "PUT", path, body),
    )
}

#[derive(Deserialize)]
struct SnapshotJail {
    root: PathBuf,
    tap: String,
}

pub fn prepare_golden_snapshot(
    helper: &dyn Helper,
    spec: &GoldenSnapshotSpec<'_>,
) -> Result<GoldenSnapshotKey, LaunchError> {
    prepare_golden_snapshot_with(helper, spec, &UnixFirecracker, crate::start::guest)
}

pub fn prepare_golden_snapshot_with(
    helper: &dyn Helper,
    spec: &GoldenSnapshotSpec<'_>,
    vm: &dyn FirecrackerApi,
    hello: impl FnOnce(&Path, &Request) -> Result<(), LaunchError>,
) -> Result<GoldenSnapshotKey, LaunchError> {
    let key = GoldenSnapshotKey::new(
        spec.kernel,
        spec.rootfs,
        spec.rootfs_digest,
        spec.vcpu,
        spec.mem_mib,
    );
    if snapshot_ready(helper, key.as_str())? {
        return Ok(key);
    }
    let command = |command| helper.run(&Command::Workspace(command));
    // The helper owns cleanup on boot failure. Once it returns a jail, this caller owns it.
    let answer = command(WorkspaceCommand::SnapshotBoot {
        key: key.0.clone(),
        kernel: spec.kernel.into(),
        rootfs: spec.rootfs.into(),
    })?;
    let prepare = (|| {
        let jail: SnapshotJail = helper_response(&answer)?;
        crate::boot::boot_template(vm, &jail.root, spec.vcpu, spec.mem_mib, &jail.tap)?;
        // No tenant data is accepted by this function. Hello is the only request before the full snapshot.
        hello(&jail.root, &Request::Hello)?;
        vm.call(&jail.root, "PATCH", "/vm", json!({ "state": "Paused" }))?;
        vm.call(
            &jail.root,
            "PUT",
            "/snapshot/create",
            json!({
                "snapshot_type": "Full",
                "snapshot_path": SNAPSHOT_STATE,
                "mem_file_path": SNAPSHOT_MEMORY,
            }),
        )?;
        command(WorkspaceCommand::SnapshotStop { key: key.0.clone() })?;
        command(WorkspaceCommand::SnapshotKeep { key: key.0.clone() })?;
        Ok(())
    })();
    if let Err(cause) = prepare {
        return Err(
            match command(WorkspaceCommand::SnapshotAbort { key: key.0.clone() }) {
                Ok(_) => cause,
                Err(cleanup) => {
                    LaunchError(format!("{cause}; aborting workspace snapshot: {cleanup}"))
                }
            },
        );
    }
    Ok(key)
}

pub fn restore_from_snapshot(root: &Path, id: &str) -> Result<(), LaunchError> {
    restore_from_snapshot_with(&UnixFirecracker, root, id)
}

pub fn restore_from_snapshot_with(
    vm: &dyn FirecrackerApi,
    root: &Path,
    id: &str,
) -> Result<(), LaunchError> {
    vm.wait(root)?;
    vm.call(
        root,
        "PUT",
        "/snapshot/load",
        json!({
            "snapshot_path": SNAPSHOT_STATE,
            "mem_backend": { "backend_type": "File", "backend_path": SNAPSHOT_MEMORY },
            "network_overrides": [{ "iface_id": "eth0", "host_dev_name": workspace_tap(id) }],
            "clock_realtime": true,
            "resume_vm": false,
        }),
    )?;
    vm.call(
        root,
        "PATCH",
        "/drives/data",
        json!({
            "drive_id": "data", "path_on_host": DATA_DISK,
        }),
    )?;
    vm.call(root, "PATCH", "/vm", json!({ "state": "Resumed" }))
}

pub(crate) fn snapshot_ready(helper: &dyn Helper, key: &str) -> Result<bool, LaunchError> {
    #[derive(Deserialize)]
    struct Ready {
        ready: bool,
    }
    let answer = helper.run(&Command::Workspace(WorkspaceCommand::SnapshotReady {
        key: key.into(),
    }))?;
    Ok(helper_response::<Ready>(&answer)?.ready)
}

pub(crate) fn helper_response<T: serde::de::DeserializeOwned>(
    answer: &str,
) -> Result<T, LaunchError> {
    serde_json::from_str(answer)
        .map_err(|err| LaunchError(format!("workspace helper response: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_key_covers_every_input() {
        let key = GoldenSnapshotKey::new("kernel", "rootfs", "digest", 2, 4096);
        assert_eq!(
            key,
            GoldenSnapshotKey::new("kernel", "rootfs", "digest", 2, 4096)
        );
        for different in [
            GoldenSnapshotKey::new("kernel2", "rootfs", "digest", 2, 4096),
            GoldenSnapshotKey::new("kernel", "rootfs2", "digest", 2, 4096),
            GoldenSnapshotKey::new("kernel", "rootfs", "digest2", 2, 4096),
            GoldenSnapshotKey::new("kernel", "rootfs", "digest", 4, 4096),
            GoldenSnapshotKey::new("kernel", "rootfs", "digest", 2, 2048),
        ] {
            assert_ne!(key, different);
        }
    }
}
