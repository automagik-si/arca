//! The root helper as the launcher sees it: its command set ([`arca_fc_helper`], re-exported here) and whoever runs
//! a command ([`Helper`]): [`ExecHelper`] runs the `arca-fc-helper` binary, the tests give a fake one.

use std::process::{Output, Stdio};

pub use arca_fc_helper::*;

use crate::launcher::LaunchError;

/// Error from running a helper command, distinguishing a confirmed failure before the helper
/// process ever launched (`started == false`, e.g. `spawn()` returned `EACCES`/`ENOENT`) from
/// a failure after the helper process launched (`started == true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperError {
    pub error: LaunchError,
    /// `false` only when `Command::spawn()` failed so the helper process never started.
    pub started: bool,
}

/// Whoever runs the helper's commands: [`ExecHelper`] runs the binary; the tests give a fake one.
pub trait Helper: Send + Sync + 'static {
    /// Runs one command and returns what it printed.
    fn run(&self, command: &Command) -> Result<String, LaunchError>;

    /// Runs one command and reports on failure whether the helper process may have started.
    /// The default implementation conservatively treats any [`Helper::run`] error as `started: true`.
    fn run_tracked(&self, command: &Command) -> Result<String, HelperError> {
        self.run(command).map_err(|error| HelperError {
            error,
            started: true,
        })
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

    fn output_tracked(&self, args: &[String]) -> Result<Output, HelperError> {
        let child = std::process::Command::new(&self.program[0])
            .args(&self.program[1..])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| HelperError {
                error: LaunchError(format!("the root helper {}: {error}", self.program[0])),
                started: false,
            })?;
        child.wait_with_output().map_err(|error| HelperError {
            error: LaunchError(format!("the root helper {}: {error}", self.program[0])),
            started: true,
        })
    }
}

impl Helper for ExecHelper {
    fn run(&self, command: &Command) -> Result<String, LaunchError> {
        self.run_tracked(command).map_err(|failure| failure.error)
    }

    fn run_tracked(&self, command: &Command) -> Result<String, HelperError> {
        let args = command.args();
        let output = self.output_tracked(&args)?;
        answer(&args[0], &output).map_err(|error| HelperError {
            error,
            started: true,
        })
    }

    fn wait_for_workspace_exit(&self, id: &str) -> Result<bool, LaunchError> {
        let args = Command::Workspace(WorkspaceCommand::Wait(id.into())).args();
        let output = self
            .output_tracked(&args)
            .map_err(|failure| failure.error)?;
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
