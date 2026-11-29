//! The root helper as the launcher sees it: its command set ([`arca_fc_helper`], re-exported here) and whoever runs
//! a command ([`Helper`]): [`ExecHelper`] runs the `arca-fc-helper` binary, the tests give a fake one.

use std::process::Stdio;

pub use arca_fc_helper::*;

use crate::launcher::LaunchError;

/// Whoever runs the helper's commands: [`ExecHelper`] runs the binary; the tests give a fake one.
pub trait Helper: Send + Sync + 'static {
    /// Runs one command and returns what it printed.
    fn run(&self, command: &Command) -> Result<String, LaunchError>;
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
}

impl Helper for ExecHelper {
    fn run(&self, command: &Command) -> Result<String, LaunchError> {
        let output = std::process::Command::new(&self.program[0])
            .args(&self.program[1..])
            .args(command.args())
            .stdin(Stdio::null())
            .output()
            .map_err(|error| {
                LaunchError(format!("the root helper {}: {error}", self.program[0]))
            })?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(LaunchError(format!(
                "the root helper's {} failed ({}): {}",
                command.args()[0],
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }
}
