//! Builds a tenant-free workspace template and restores it with a promoted data disk.

use std::path::{Path, PathBuf};
use std::time::Duration;

use arca_fc_agent::Request;
use arca_mvm_engine::LaunchError;
use arca_mvm_engine::helper::{
    API_SOCKET, Command, DATA_DISK, Helper, SNAPSHOT_MEMORY, SNAPSHOT_STATE, WorkspaceCommand,
    key_ok, workspace_tap,
};
use arca_mvm_engine::{api, cold_boot_with, with_log};
use serde::Deserialize;
use serde_json::{Value, json};

/// The helper's 16-digit lowercase hexadecimal snapshot key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoldenSnapshotKey(String);

impl GoldenSnapshotKey {
    /// The key on the helper's host, using the same boot arguments as template creation.
    pub fn new(helper: &dyn Helper, spec: &GoldenSnapshotSpec<'_>) -> Result<Self, LaunchError> {
        #[derive(Deserialize)]
        struct Answer {
            key: String,
        }
        let answer = helper.run(&Command::Workspace(WorkspaceCommand::SnapshotKey {
            kernel: spec.kernel.into(),
            rootfs: spec.rootfs.into(),
            rootfs_digest: spec.rootfs_digest.into(),
            cpus: spec.vcpu,
            mib: spec.mem_mib,
            boot_args: crate::boot::template_boot_args(),
        }))?;
        let Answer { key } = helper_response(&answer)?;
        key_ok(&key).map(Self).map_err(LaunchError)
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
            .map_err(|error| with_log(root, error))
    }

    fn call(&self, root: &Path, method: &str, path: &str, body: Value) -> Result<(), LaunchError> {
        let timeout = if path == "/snapshot/create" {
            Duration::from_secs(180)
        } else {
            api::CALL_TIMEOUT
        };
        api::call_waiting(&root.join(API_SOCKET), method, path, Some(&body), timeout)
            .map(|_| ())
            .map_err(|error| with_log(root, error))
    }
}

pub(crate) fn boot_vm(
    vm: &dyn FirecrackerApi,
    root: &Path,
    vcpu: u32,
    mem_mib: u64,
    boot_args: &str,
    tap: &str,
    track_dirty_pages: bool,
) -> Result<(), LaunchError> {
    vm.wait(root)?;
    cold_boot_with(
        vcpu,
        mem_mib,
        boot_args,
        tap,
        Some(DATA_DISK),
        |path, mut body| {
            if track_dirty_pages && path == "/machine-config" {
                body["track_dirty_pages"] = json!(true);
            }
            vm.call(root, "PUT", path, body)
        },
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
    let key = GoldenSnapshotKey::new(helper, spec)?;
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
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct KeyCapturingHelper {
        boot_args: Mutex<Option<String>>,
    }

    impl Helper for KeyCapturingHelper {
        fn run(&self, command: &Command) -> Result<String, LaunchError> {
            match command {
                Command::Workspace(WorkspaceCommand::SnapshotKey { boot_args, .. }) => {
                    *self.boot_args.lock().unwrap() = Some(boot_args.clone());
                    Ok(json!({ "key": "0123456789abcdef" }).to_string())
                }
                other => panic!("unexpected helper command: {other:?}"),
            }
        }
    }

    #[test]
    fn golden_snapshot_key_covers_bdev_allow_write_mounted_zero() {
        let helper = KeyCapturingHelper::default();
        let spec = GoldenSnapshotSpec {
            kernel: "vmlinux",
            rootfs: "workspace.ext4",
            rootfs_digest: "fixture-rootfs",
            vcpu: 2,
            mem_mib: 4096,
        };
        let key = GoldenSnapshotKey::new(&helper, &spec).unwrap();
        assert_eq!(key.as_str(), "0123456789abcdef");

        let boot_args = helper
            .boot_args
            .lock()
            .unwrap()
            .clone()
            .expect("SnapshotKey received boot_args");
        assert_eq!(boot_args, crate::boot::template_boot_args());
        let words: Vec<&str> = boot_args.split_whitespace().collect();
        assert!(
            words.contains(&"bdev_allow_write_mounted=0"),
            "snapshot key boot_args missing bdev_allow_write_mounted=0: {boot_args}"
        );
        assert!(words.contains(&"arca.snapshot=template"), "{boot_args}");
    }
}
