//! A workspace as a Firecracker microVM: a cold boot from a read-only root, with the workspace's data on its own
//! durable volume. The node's kernel keeps each workspace's record; this crate acts on it.
//!
//! Nothing here acts yet: each module names the part of the machine's life it will hold.

pub mod boot;
pub mod drain;
pub mod journal;
pub mod reconcile;
pub mod start;
pub mod stop;

#[cfg(test)]
mod test_socket;

use std::path::PathBuf;
use std::time::Duration;

use arca_fc_agent::{Request, RunningRelease};
use arca_runners::firecracker::api;
use arca_runners::firecracker::helper::{
    Command, Helper, VSOCK_SOCKET, WorkspaceCommand, WorkspaceNetwork,
};
use arca_runners::launcher::LaunchError;
use serde::Deserialize;

pub struct Workspace<'a> {
    pub helper: &'a dyn Helper,
    pub id: &'a str,
    pub kernel: &'a str,
}

#[derive(Deserialize)]
pub struct Inspection {
    pub root: PathBuf,
    #[serde(default)]
    pub running: bool,
}

impl Inspection {
    /// Ask a running guest once, without waiting for it to boot or inspecting its data disk.
    pub fn running_release(&self) -> Option<Result<RunningRelease, &'static str>> {
        self.running.then(|| {
            let (reply, _) = api::agent_reply(
                &self.root.join(VSOCK_SOCKET),
                &Request::WorkspaceRelease,
                Duration::from_secs(1),
            )
            .map_err(|_| "the workspace guest agent did not answer the release request")?;
            if reply
                .error
                .as_deref()
                .is_some_and(|error| error.starts_with("not a request: unknown variant `workspaceRelease`"))
            {
                return Err("this workspace rootfs has an older guest agent that does not support release status");
            }
            if !reply.ok {
                return Err("the workspace guest agent could not read the release record");
            }
            let release = reply
                .running_release
                .ok_or("the workspace guest agent did not include a release record")?;
            release.check().map_err(|_| {
                "the workspace guest agent sent a release record the node does not accept"
            })?;
            Ok(release)
        })
    }
}

impl Workspace<'_> {
    pub fn create(&self) -> Result<(), LaunchError> {
        self.command(WorkspaceCommand::Create(self.id.into()))
    }

    pub fn inspect(&self) -> Result<Inspection, LaunchError> {
        self.run(&WorkspaceCommand::Inspect(self.id.into()))
    }

    pub fn network(&self, rules: WorkspaceNetwork) -> Result<(), LaunchError> {
        self.command(WorkspaceCommand::Network(self.id.into(), rules))
    }

    pub fn clean(&self) -> Result<(), LaunchError> {
        self.command(WorkspaceCommand::Clean(self.id.into()))
    }

    pub fn remove(&self) -> Result<(), LaunchError> {
        self.stop()?;
        self.command(WorkspaceCommand::Remove(self.id.into()))
    }

    fn run(&self, command: &WorkspaceCommand) -> Result<Inspection, LaunchError> {
        let answer = self.helper.run(&Command::Workspace(command.clone()))?;
        serde_json::from_str(&answer)
            .map_err(|error| LaunchError(format!("workspace helper response: {error}")))
    }

    fn command(&self, command: WorkspaceCommand) -> Result<(), LaunchError> {
        self.helper.run(&Command::Workspace(command)).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::Mutex;

    use arca_fc_agent::{Identity, Request, WorkspaceStart};
    use serde_json::json;

    use super::*;

    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<&'static str>>,
        stopped: bool,
    }

    impl Helper for Fake {
        fn run(&self, command: &Command) -> Result<String, LaunchError> {
            let mut calls = self.calls.lock().unwrap();
            match command {
                Command::Workspace(WorkspaceCommand::Boot { .. }) => {
                    calls.push("map and jail");
                    Ok(json!({"root":"/jail/root"}).to_string())
                }
                Command::Workspace(WorkspaceCommand::Inspect(_)) => {
                    calls.push("inspect");
                    Ok(json!({"root":"/jail/root","running":!self.stopped}).to_string())
                }
                Command::Workspace(WorkspaceCommand::Clean(_)) => {
                    calls.push("wait for exit, clean and unmap");
                    Ok(String::new())
                }
                Command::Workspace(WorkspaceCommand::Wait(_)) => {
                    calls.push("wait for exit");
                    Ok(String::new())
                }
                _ => panic!("unexpected helper command"),
            }
        }
    }

    #[test]
    fn cold_boot_then_identity_then_application_and_readiness() {
        let fake = Fake::default();
        let workspace = Workspace {
            helper: &fake,
            id: "test-id",
            kernel: "vmlinux",
        };
        let steps = RefCell::new(Vec::new());
        let address = "192.0.2.10".parse().unwrap();
        let dns = "192.0.2.1".parse().unwrap();
        let start = workspace
            .start_with(
                "workspace.ext4",
                WorkspaceNetwork {
                    address,
                    dns,
                    ingress: vec![],
                    egress: vec![],
                },
                Identity {
                    hostname: "workspace".into(),
                    machine_id: "1".repeat(32),
                    seed: "2".repeat(128),
                    unix_ms: 1,
                    address: format!("{address}/32"),
                    gateway: dns.to_string(),
                    dns: vec![dns.to_string()],
                },
                WorkspaceStart {
                    settings: json!({}),
                    secrets: Default::default(),
                },
                |_, _| {
                    assert_eq!(*fake.calls.lock().unwrap(), ["map and jail"]);
                    steps.borrow_mut().push("boot");
                    Ok(())
                },
                |_, request| {
                    steps.borrow_mut().push(match request {
                        Request::Hello => "agent",
                        Request::Identity(_) => "identity",
                        Request::WorkspaceStart(_) => "settings and start",
                        _ => panic!("unexpected agent request"),
                    });
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            *steps.borrow(),
            ["boot", "agent", "identity", "settings and start"]
        );
        let error = start
            .wait_with(|root, request| {
                assert_eq!(root, std::path::Path::new("/jail/root"));
                assert!(matches!(request, Request::WorkspaceReady));
                Err(LaunchError("guest failed to become ready".into()))
            })
            .unwrap_err();
        assert_eq!(error.0, "guest failed to become ready");
    }

    #[test]
    fn guest_shutdown_precedes_exit_and_unmap() {
        let fake = Fake::default();
        let workspace = Workspace {
            helper: &fake,
            id: "test-id",
            kernel: "vmlinux",
        };
        assert_eq!(
            workspace
                .stop_with(|_| {
                    assert_eq!(*fake.calls.lock().unwrap(), ["inspect"]);
                    Ok(())
                })
                .unwrap(),
            stop::StopOutcome::Guest
        );
        assert_eq!(
            *fake.calls.lock().unwrap(),
            ["inspect", "wait for exit", "wait for exit, clean and unmap"]
        );
    }
}
