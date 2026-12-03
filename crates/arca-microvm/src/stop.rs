//! A workspace stays mapped until its guest has shut down and Firecracker has exited.

use std::path::Path;
use std::time::Duration;

use arca_fc_agent::Request;
use arca_runners::firecracker::api;
use arca_runners::firecracker::helper::{VSOCK_SOCKET, WorkspaceCommand};
use arca_runners::launcher::LaunchError;

use crate::Workspace;

// The guest stops the follower (including cleanup), launcher, relay, gate and
// server before flushing and unmounting its disk. Allow time for the disk as well.
const GUEST_STOP_TIMEOUT: Duration = Duration::from_secs(75);

impl Workspace<'_> {
    pub fn stop(&self) -> Result<bool, LaunchError> {
        self.stop_with(|root| {
            api::agent(
                &root.join(VSOCK_SOCKET),
                &Request::WorkspaceStop,
                GUEST_STOP_TIMEOUT,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_stop_has_time_left_to_flush_and_unmount() {
        let units = [
            include_str!("../../../images/firecracker/workspace/arca-workspace-follow.service"),
            include_str!("../../../images/firecracker/workspace/arca-workspace-start.service"),
            include_str!("../../../images/firecracker/workspace/arca-workspace-relay.service"),
            include_str!("../../../images/firecracker/workspace/arca-workspace-gate.service"),
            include_str!("../../../images/firecracker/workspace/arca-workspace-dsh.service"),
        ];
        // Budget consecutive stops, including a separate timeout for each cleanup command.
        let stop_seconds: u64 = units
            .iter()
            .map(|unit| {
                let timeout: u64 = unit
                    .lines()
                    .find_map(|line| line.strip_prefix("TimeoutStopSec="))
                    .and_then(|value| value.strip_suffix('s'))
                    .expect("each workspace service has a stop timeout in seconds")
                    .parse()
                    .unwrap();
                let cleanup = unit
                    .lines()
                    .filter(|line| line.starts_with("ExecStopPost="))
                    .count() as u64;
                timeout * (1 + cleanup)
            })
            .sum();
        assert!(stop_seconds + 20 <= GUEST_STOP_TIMEOUT.as_secs());
    }
}
