//! Boot a workspace and deliver its settings before the app can start.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use arca_fc_agent::{Identity, Request, WorkspaceStart};
use arca_mvm_engine::LaunchError;
use arca_mvm_engine::api;
use arca_mvm_engine::helper::{VSOCK_SOCKET, WorkspaceCommand, WorkspaceNetwork};

use crate::Workspace;

pub struct Starting(PathBuf);

impl Starting {
    pub fn wait(&self) -> Result<(), LaunchError> {
        self.wait_with(guest)
    }

    pub(crate) fn wait_with(
        &self,
        ready: impl FnOnce(&Path, &Request) -> Result<(), LaunchError>,
    ) -> Result<(), LaunchError> {
        ready(&self.0, &Request::WorkspaceReady)
    }
}

impl Workspace<'_> {
    pub fn start_imported(
        &self,
        vcpu: u32,
        mib: u64,
        network: WorkspaceNetwork,
    ) -> Result<(), LaunchError> {
        if self.inspect()?.running {
            return Err(LaunchError("the VM is already running".into()));
        }
        self.command(WorkspaceCommand::Clean(self.id.into(), self.storage))?;
        let args = format!(
            "console=ttyS0 reboot=k panic=1 pci=off nomodule i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda rw bdev_allow_write_mounted=0 ip={}:::255.255.255.255::eth0:off",
            network.address
        );
        let root = self
            .run(&WorkspaceCommand::BootImported {
                id: self.id.into(),
                kernel: self.kernel.into(),
                network,
                mib,
            })?
            .root;
        let result = arca_mvm_engine::cold_boot(
            &root,
            vcpu,
            mib,
            &args,
            &arca_mvm_engine::helper::workspace_tap(self.id),
            None,
        )
        .and_then(|()| {
            if self.inspect()?.running {
                Ok(())
            } else {
                Err(LaunchError("imported VM exited during boot".into()))
            }
        });
        if let Err(error) = result {
            self.stop_imported()?;
            return Err(error);
        }
        Ok(())
    }

    /// Ask a running guest whether it becomes ready within the given window.
    pub fn readiness(&self, window: Duration) -> Result<Option<bool>, LaunchError> {
        let live = self.inspect()?;
        Ok(live
            .running
            .then(|| guest_with_wait(&live.root, &Request::WorkspaceReady, window).is_ok()))
    }

    pub fn update_now(&self) -> Result<(), LaunchError> {
        let live = self.inspect()?;
        if !live.running {
            return Err(LaunchError(
                "start the workspace to check its server lane".into(),
            ));
        }
        guest(&live.root, &Request::WorkspaceUpdateNow)
    }

    pub fn start(
        &self,
        rootfs: &str,
        network: WorkspaceNetwork,
        identity: Identity,
        settings: WorkspaceStart,
        booted: impl FnOnce() -> Result<(), LaunchError>,
    ) -> Result<Starting, LaunchError> {
        self.start_with(
            rootfs,
            network,
            identity,
            settings,
            |root, identity| {
                crate::boot::boot(root, self.id, identity)?;
                booted()
            },
            guest,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_with(
        &self,
        rootfs: &str,
        network: WorkspaceNetwork,
        identity: Identity,
        settings: WorkspaceStart,
        boot: impl FnOnce(&Path, &Identity) -> Result<(), LaunchError>,
        mut agent: impl FnMut(&Path, &Request) -> Result<(), LaunchError>,
    ) -> Result<Starting, LaunchError> {
        let live = self.inspect()?;
        if live.running {
            return Err(LaunchError("the workspace is already running".into()));
        }
        self.command(WorkspaceCommand::Clean(self.id.into(), self.storage))?;
        let root = self
            .run(&WorkspaceCommand::Boot {
                id: self.id.into(),
                storage: self.storage,
                kernel: self.kernel.into(),
                rootfs: rootfs.into(),
                network,
            })?
            .root;
        boot(&root, &identity)?;
        agent(&root, &Request::Hello)?;
        agent(&root, &Request::Identity(identity))?;
        agent(&root, &Request::WorkspaceStart(settings))?;
        Ok(Starting(root))
    }
}

pub(crate) fn guest(root: &Path, request: &Request) -> Result<(), LaunchError> {
    // Allow the guest's 1200-second start unit to finish before giving up on readiness.
    let wait = Duration::from_secs(match request {
        Request::WorkspaceReady => 1210,
        Request::Hello => 60,
        _ => 30,
    });
    guest_with_wait(root, request, wait)
}

fn guest_with_wait(root: &Path, request: &Request, wait: Duration) -> Result<(), LaunchError> {
    let socket = root.join(VSOCK_SOCKET);
    if !matches!(request, Request::Hello | Request::WorkspaceReady) {
        return api::agent_with_deadline(&socket, request, wait).map(|_| ());
    }

    let until = Instant::now() + wait;
    loop {
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(LaunchError(if matches!(request, Request::Hello) {
                "the workspace agent did not come up".into()
            } else {
                "the workspace application did not become ready".into()
            }));
        }
        match api::agent_ready(&socket, request, Duration::from_secs(2).min(remaining)) {
            Some(true) => return Ok(()),
            None => {
                return Err(LaunchError(
                    "the VM ended before the workspace was ready".into(),
                ));
            }
            Some(false) => std::thread::park_timeout(
                Duration::from_millis(100).min(until.saturating_duration_since(Instant::now())),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_socket::{
        DEADLINE_MARGIN, TRICKLE_DEADLINE, accept, read_guest_request, socket_dir, trickle_reply,
    };
    use serde_json::json;
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::net::{UnixListener, UnixStream};

    fn workspace_start_reply(
        reply: impl FnOnce(&mut UnixStream) + Send,
    ) -> (Result<(), LaunchError>, Duration) {
        let root = socket_dir();
        let socket = UnixListener::bind(root.join(VSOCK_SOCKET)).unwrap();
        let request = Request::WorkspaceStart(WorkspaceStart {
            settings: json!({}),
            secrets: Default::default(),
        });
        let result = std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut stream = accept(socket).expect("accept workspace start");
                read_guest_request(&mut stream, &request);
                reply(stream.get_mut());
            });
            let started = Instant::now();
            let result = guest_with_wait(&root, &request, TRICKLE_DEADLINE);
            (result, started.elapsed())
        });
        fs::remove_dir_all(root).unwrap();
        result
    }

    #[test]
    fn workspace_start_has_one_deadline_for_a_trickling_reply() {
        let (result, elapsed) = workspace_start_reply(trickle_reply);
        assert!(
            elapsed <= TRICKLE_DEADLINE + DEADLINE_MARGIN,
            "workspace start exceeded its guest deadline: {elapsed:?}"
        );
        assert!(result.unwrap_err().0.starts_with("the guest agent: "));
    }

    /// An owner's start may wait for 20 minutes, but not for a guest that is gone.
    #[test]
    fn a_start_does_not_wait_for_a_guest_whose_vm_has_ended() {
        let root = socket_dir();
        let socket = UnixListener::bind(root.join(VSOCK_SOCKET)).unwrap();
        let answer = std::thread::scope(|scope| {
            scope.spawn(move || {
                let mut stream = accept(socket).expect("accept the question");
                read_guest_request(&mut stream, &Request::WorkspaceReady);
            });
            guest_with_wait(&root, &Request::WorkspaceReady, Duration::from_secs(5))
        });
        fs::remove_dir_all(root).unwrap();
        assert_eq!(
            answer.unwrap_err().0,
            "the VM ended before the workspace was ready"
        );
    }

    #[test]
    fn workspace_start_reports_guest_refusal() {
        let (result, _) = workspace_start_reply(|stream| {
            stream
                .write_all(b"{\"ok\":false,\"error\":\"launcher exited 5\"}\n")
                .unwrap();
        });
        assert_eq!(
            result.unwrap_err().0,
            "the guest agent refused: launcher exited 5"
        );
    }
}
