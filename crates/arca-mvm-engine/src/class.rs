//! Host-local snapshot classes. Tenants enter the guest only after restore and identity.

use std::fmt;

use arca_fc_agent::Request;
use serde::{Deserialize, Serialize};

use crate::LaunchError;
use crate::helper::{KeyInputs, key_digest};

/// The full SHA-256 of a class's canonical inputs. The helper's snapshot directory
/// protocol uses the first 16 hex digits of this digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClassKey([u8; 32]);

impl ClassKey {
    pub fn from_inputs(inputs: &KeyInputs) -> Self {
        Self(key_digest(inputs))
    }

    pub const fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

impl fmt::Display for ClassKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ClassState {
    #[default]
    Absent,
    Building,
    Ready,
    Stale,
}

impl ClassState {
    pub fn transition(&mut self, next: Self) -> Result<(), LaunchError> {
        if !matches!(
            (*self, next),
            (Self::Absent | Self::Stale, Self::Building)
                | (Self::Building, Self::Ready | Self::Absent)
                | (Self::Ready, Self::Stale)
        ) {
            return Err(LaunchError(format!(
                "invalid class transition {self:?} -> {next:?}"
            )));
        }
        *self = next;
        Ok(())
    }
}

/// The snapshot builder may ask the guest about readiness. Keep the allowlist closed so
/// tenant configuration, credentials and identity cannot be sent by the snapshot builder.
pub fn assert_secret_free(request: &Request) -> Result<(), LaunchError> {
    match request {
        Request::Hello => Ok(()),
        _ => Err(LaunchError(
            "only readiness requests are allowed before a class snapshot".into(),
        )),
    }
}

/// Wait for a class supervisor, pause the VM, and write a full snapshot. The only
/// guest exchange in this routine is the readiness probe.
pub fn snapshot_when_ready(
    root: &std::path::Path,
    wait: std::time::Duration,
    stopped: impl Fn() -> bool,
) -> Result<(), LaunchError> {
    use crate::{SNAPSHOT_WAIT, api, helper::*};
    use serde_json::json;
    use std::time::{Duration, Instant};

    let socket = root.join(API_SOCKET);
    let vsock = root.join(VSOCK_SOCKET);
    let until = Instant::now() + wait;
    loop {
        let request = Request::Hello;
        assert_secret_free(&request)?;
        if let Ok((answer, _)) = api::agent(&vsock, &request, Duration::from_secs(5))
            && answer.ready == Some(true)
        {
            break;
        }
        if stopped() || Instant::now() >= until || !api::alive(&socket) {
            return Err(LaunchError(
                "the class supervisor did not become ready".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    api::call(&socket, "PATCH", "/vm", Some(&json!({ "state": "Paused" })))?;
    api::call_waiting(
        &socket,
        "PUT",
        "/snapshot/create",
        Some(&json!({
            "snapshot_type": "Full",
            "snapshot_path": SNAPSHOT_STATE,
            "mem_file_path": SNAPSHOT_MEMORY,
        })),
        SNAPSHOT_WAIT,
    )?;
    Ok(())
}

pub fn restore(root: &std::path::Path, tap: &str) -> Result<(), LaunchError> {
    restore_disks(root, tap, false)
}

fn restore_disks(root: &std::path::Path, tap: &str, refresh_data: bool) -> Result<(), LaunchError> {
    use crate::{api, helper::API_SOCKET};

    let socket = root.join(API_SOCKET);
    api::wait_socket(&socket, std::time::Duration::from_secs(10))?;
    restore_calls(tap, refresh_data, |method, path, body| {
        api::call(&socket, method, path, Some(&body)).map(|_| ())
    })
}

fn restore_calls(
    tap: &str,
    refresh_data: bool,
    mut call: impl FnMut(&str, &str, serde_json::Value) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    use crate::helper::{SNAPSHOT_MEMORY, SNAPSHOT_STATE, WORKLOAD_DATA_DISK};
    use serde_json::json;

    call(
        "PUT",
        "/snapshot/load",
        json!({
            "snapshot_path": SNAPSHOT_STATE,
            "mem_backend": { "backend_type": "File", "backend_path": SNAPSHOT_MEMORY },
            "network_overrides": [{ "iface_id": "eth0", "host_dev_name": tap }],
            "clock_realtime": true,
            "resume_vm": !refresh_data,
        }),
    )?;
    if refresh_data {
        // Notify the guest of the attached volume's size while it is still paused.
        call(
            "PATCH",
            "/drives/workload_data",
            json!({ "drive_id": "workload_data", "path_on_host": WORKLOAD_DATA_DISK }),
        )?;
        call("PATCH", "/vm", json!({ "state": "Resumed" }))?;
    }
    Ok(())
}

/// Restores a workload snapshot after the helper stages its image and data
/// disk. Firecracker reopens those saved paths as part of snapshot load.
pub fn restore_workload(
    root: &std::path::Path,
    tap: &str,
    image: &crate::helper::WorkloadImage,
) -> Result<(), LaunchError> {
    for path in [image.name(), crate::helper::WORKLOAD_DATA_DISK] {
        if !root.join(path).is_file() {
            return Err(LaunchError(format!("the workload jail is missing {path}")));
        }
    }
    restore_disks(root, tap, true)
}

#[cfg(test)]
mod tests {
    use arca_fc_agent::{Start, WorkspaceStart};

    use super::*;

    #[test]
    fn workload_restore_refreshes_data_before_resuming() {
        let mut calls = Vec::new();
        restore_calls("tap", true, |method, path, body| {
            calls.push((method.to_owned(), path.to_owned(), body));
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].1, "/snapshot/load");
        assert_eq!(calls[0].2["resume_vm"], false);
        assert!(calls[0].2.get("pmem").is_none());
        assert_eq!(calls[1].1, "/drives/workload_data");
        assert_eq!(
            calls[1].2["path_on_host"],
            crate::helper::WORKLOAD_DATA_DISK
        );
        assert_eq!(calls[2].1, "/vm");
        assert_eq!(calls[2].2["state"], "Resumed");
    }

    #[test]
    fn class_lifecycle_and_secret_free_build() {
        let mut state = ClassState::default();
        assert!(state.transition(ClassState::Ready).is_err());
        state.transition(ClassState::Building).unwrap();
        state.transition(ClassState::Ready).unwrap();
        state.transition(ClassState::Stale).unwrap();
        state.transition(ClassState::Building).unwrap();
        state.transition(ClassState::Absent).unwrap();

        assert_secret_free(&Request::Hello).unwrap();
        assert!(
            assert_secret_free(&Request::Start(Start {
                script: "runner fixture".into(),
                jit: "fixture".into(),
                runner_dir: "/runner".into(),
                work_folder: "/work".into(),
            }))
            .is_err()
        );
        assert!(
            assert_secret_free(&Request::WorkspaceStart(WorkspaceStart {
                settings: serde_json::Value::Null,
                secrets: [("TENANT_SECRET".into(), "fixture".into())].into(),
            }))
            .is_err()
        );
    }
}
