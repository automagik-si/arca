//! Boot a workspace and deliver its settings before the app can start.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use arca_fc_agent::{Identity, Request, WorkspaceStart};
use arca_runners::firecracker::api;
use arca_runners::firecracker::helper::{VSOCK_SOCKET, WorkspaceCommand, WorkspaceNetwork};
use arca_runners::launcher::LaunchError;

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
        let root = self
            .run(&WorkspaceCommand::Boot {
                id: self.id.into(),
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

fn guest(root: &Path, request: &Request) -> Result<(), LaunchError> {
    // Allow the guest's 1200-second start unit to finish before giving up on readiness.
    let wait = Duration::from_secs(match request {
        Request::WorkspaceReady => 1210,
        _ => 60,
    });
    guest_with_wait(root, request, wait)
}

fn guest_with_wait(root: &Path, request: &Request, wait: Duration) -> Result<(), LaunchError> {
    let socket = root.join(VSOCK_SOCKET);
    let retry = matches!(request, Request::Hello | Request::WorkspaceReady);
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
        match api::agent(
            &socket,
            request,
            if retry {
                Duration::from_secs(2).min(remaining)
            } else {
                Duration::from_secs(30)
            },
        ) {
            Ok((answer, _)) if !retry || answer.ready == Some(true) => return Ok(()),
            Err(error) if !retry => return Err(error),
            _ => std::thread::park_timeout(
                Duration::from_millis(100).min(until.saturating_duration_since(Instant::now())),
            ),
        }
    }
}
