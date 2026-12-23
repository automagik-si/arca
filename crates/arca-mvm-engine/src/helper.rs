//! The root helper as the launcher sees it: its command set ([`arca_fc_helper`], re-exported here) and whoever runs
//! a command ([`Helper`]): [`ExecHelper`] runs the `arca-fc-helper` binary, the tests give a fake one.

use std::process::{Output, Stdio};

pub use arca_fc_helper::*;

use crate::LaunchError;
use workspace::{EXTERNAL_LAUNCH_REFUSED, ExternalLaunchError};

/// Whoever runs the helper's commands: [`ExecHelper`] runs the binary; the tests give a fake one.
pub trait Helper: Send + Sync + 'static {
    /// Runs one command and returns what it printed.
    fn run(&self, command: &Command) -> Result<String, LaunchError>;

    /// A confirmed pre-launch refusal leaves the workspace ID untouched during rollback.
    fn launch_external(
        &self,
        command: WorkspaceCommand,
    ) -> Result<String, ExternalLaunchError<LaunchError>> {
        self.run(&Command::Workspace(command))
            .map_err(ExternalLaunchError::Failed)
    }

    fn publish_workload(
        &self,
        image: &WorkloadImage,
        _file: std::fs::File,
    ) -> Result<(), LaunchError> {
        self.run(&Command::PublishWorkloadImage(image.clone()))
            .map(|_| ())
    }

    /// Waits for the workspace to exit. Returns false only for a confirmed timeout.
    fn wait_for_workspace_exit(&self, id: &str) -> Result<bool, LaunchError> {
        let answer = self.run(&Command::Workspace(WorkspaceCommand::Wait(id.into())))?;
        exited(&answer)
    }
}

/// Runs `arca-fc-helper` (with a prefix such as `sudo -n` when the kernel is not root).
pub struct ExecHelper {
    program: Vec<String>,
}

impl ExecHelper {
    /// `program` is the helper's command line before its arguments, at least its path.
    pub fn new(program: Vec<String>) -> Result<Self, LaunchError> {
        if program.is_empty() {
            return Err(LaunchError(
                "the root helper's command is empty".to_string(),
            ));
        }
        Ok(Self { program })
    }

    fn command(&self, args: &[String]) -> std::process::Command {
        let mut command = std::process::Command::new(&self.program[0]);
        command
            .args(&self.program[1..])
            .args(args)
            .stdin(Stdio::null());
        command
    }

    fn output(&self, args: &[String]) -> Result<Output, LaunchError> {
        self.command(args)
            .output()
            .map_err(|error| LaunchError(format!("the root helper {}: {error}", self.program[0])))
    }
}

impl Helper for ExecHelper {
    fn run(&self, command: &Command) -> Result<String, LaunchError> {
        let args = command.args();
        let output = self.output(&args)?;
        answer(&args[0], &output)
    }

    fn launch_external(
        &self,
        command: WorkspaceCommand,
    ) -> Result<String, ExternalLaunchError<LaunchError>> {
        let args = Command::Workspace(command).args();
        let child = self
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                ExternalLaunchError::Refused(LaunchError(format!(
                    "starting the root helper: {error}"
                )))
            })?;
        let output = child.wait_with_output().map_err(|error| {
            ExternalLaunchError::Failed(LaunchError(format!(
                "waiting for the root helper: {error}"
            )))
        })?;
        answer(&args[0], &output).map_err(|error| match output.status.code() {
            // Exit 2 is the helper's parse/settings refusal, before command execution.
            Some(EXTERNAL_LAUNCH_REFUSED | 2) => ExternalLaunchError::Refused(error),
            _ => ExternalLaunchError::Failed(error),
        })
    }

    fn publish_workload(
        &self,
        image: &WorkloadImage,
        file: std::fs::File,
    ) -> Result<(), LaunchError> {
        let args = Command::PublishWorkloadImage(image.clone()).args();
        let output = std::process::Command::new(&self.program[0])
            .args(&self.program[1..])
            .args(&args)
            .stdin(Stdio::from(file))
            .output()
            .map_err(|err| LaunchError(format!("publishing workload image: {err}")))?;
        answer(&args[0], &output).map(|_| ())
    }

    fn wait_for_workspace_exit(&self, id: &str) -> Result<bool, LaunchError> {
        let args = Command::Workspace(WorkspaceCommand::Wait(id.into())).args();
        let output = self.output(&args)?;
        // Older helpers use exit 1 for timeouts and runtime failures alike. Match the full
        // diagnostic for this workspace so only the timeout can lead to Kill.
        if output.status.code() == Some(1)
            && String::from_utf8_lossy(&output.stderr).trim_end()
                == format!("arca-fc-helper: workspace: {}", shutdown_timeout(id))
        {
            return Ok(false);
        }
        exited(&answer(&args[0], &output)?)
    }
}

/// Whether a call failed because its helper got SIGTERM. systemd sends that to every process of Arca's service when the
/// service stops, so the call did not fail, it ended with Arca.
pub fn ended_with_the_service(error: &str) -> bool {
    error.contains("failed (signal: 15")
}

fn answer(command: &str, output: &Output) -> Result<String, LaunchError> {
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(LaunchError(format!(
            "the root helper's {command} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn exited(answer: &str) -> Result<bool, LaunchError> {
    if answer.trim().is_empty() {
        Ok(true)
    } else {
        Err(LaunchError("invalid workspace wait response".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_helper_passes_app_net_up_to_the_binary() {
        let helper = ExecHelper::new(vec!["printf".into(), "%s\\n".into()]).unwrap();
        let command = Command::AppNetUp {
            pool: "apps".into(),
            subnet: Subnet::parse("10.218.0.0/28").unwrap(),
            users: 21,
            host_destinations: vec![],
        };
        assert_eq!(
            helper.run(&command).unwrap(),
            "app-net-up\napps\n10.218.0.0/28\n21\n"
        );
    }
}
