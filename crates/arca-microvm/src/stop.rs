//! A workspace stays mapped until its guest has shut down and Firecracker has exited.

use std::path::Path;
use std::time::Duration;

use arca_fc_agent::Request;
use arca_runners::firecracker::api;
use arca_runners::firecracker::helper::{VSOCK_SOCKET, WorkspaceCommand};
use arca_runners::launcher::LaunchError;

use crate::Workspace;

impl Workspace<'_> {
    pub fn stop(&self) -> Result<bool, LaunchError> {
        self.stop_with(|root| {
            api::agent(
                &root.join(VSOCK_SOCKET),
                &Request::WorkspaceStop,
                Duration::from_secs(35),
            )?;
            Ok(())
        })
    }

    pub(crate) fn stop_with(
        &self,
        shutdown: impl FnOnce(&Path) -> Result<(), LaunchError>,
    ) -> Result<bool, LaunchError> {
        let live = self.inspect()?;
        if live.running
            && let Err(error) = shutdown(&live.root)
            && self.inspect()?.running
        {
            return Err(error);
        }
        self.command(WorkspaceCommand::Clean(self.id.into()))?;
        Ok(live.running)
    }
}
