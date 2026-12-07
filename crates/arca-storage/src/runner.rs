use std::{
    io::{self, Read},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

use crate::StorageError;

#[derive(Debug)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, StorageError>;
}

pub struct OsCommandRunner {
    timeout: Duration,
    output_limit: usize,
}

impl Default for OsCommandRunner {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            output_limit: 1024 * 1024,
        }
    }
}

impl OsCommandRunner {
    pub fn new(timeout: Duration, output_limit: usize) -> Result<Self, StorageError> {
        if timeout.is_zero() || output_limit == 0 || output_limit > 64 * 1024 * 1024 {
            return Err(StorageError::InvalidInput(
                "command timeout or output limit",
            ));
        }
        Ok(Self {
            timeout,
            output_limit,
        })
    }
}

impl CommandRunner for OsCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, StorageError> {
        if !matches!(
            program,
            "rbd"
                | "ceph"
                | "lvcreate"
                | "lvremove"
                | "drbdadm"
                | "lvs"
                | "lvchange"
                | "dmsetup"
                | "thin_delta"
        ) || args
            .iter()
            .any(|arg| arg.is_empty() || arg.len() > 4096 || arg.chars().any(char::is_control))
        {
            return Err(StorageError::InvalidInput("storage command argv"));
        }
        self.run_direct(program, args)
    }
}

impl OsCommandRunner {
    fn run_direct(&self, program: &str, args: &[&str]) -> Result<CommandOutput, StorageError> {
        let start = Instant::now();
        let mut child = Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()?;
        let result = (|| {
            let mut stdout = child
                .stdout
                .take()
                .ok_or(StorageError::InvalidResponse("missing stdout pipe"))?;
            let mut stderr = child
                .stderr
                .take()
                .ok_or(StorageError::InvalidResponse("missing stderr pipe"))?;
            fcntl_setfl(&stdout, fcntl_getfl(&stdout)? | OFlags::NONBLOCK)?;
            fcntl_setfl(&stderr, fcntl_getfl(&stderr)? | OFlags::NONBLOCK)?;
            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut stdout_done = false;
            let mut stderr_done = false;
            let mut status = None;
            loop {
                if start.elapsed() >= self.timeout {
                    return Err(StorageError::CommandTimeout(program.into()));
                }
                let mut progress = false;
                for (pipe, bytes, done) in [
                    (&mut stdout as &mut dyn Read, &mut out, &mut stdout_done),
                    (&mut stderr as &mut dyn Read, &mut err, &mut stderr_done),
                ] {
                    if *done {
                        continue;
                    }
                    let mut buf = [0; 8192];
                    match pipe.read(&mut buf) {
                        Ok(0) => *done = true,
                        Ok(n) => {
                            bytes.extend_from_slice(&buf[..n]);
                            progress = true;
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) => {}
                        Err(err) => return Err(err.into()),
                    }
                }
                if out.len() + err.len() > self.output_limit {
                    return Err(StorageError::CommandOutputLimit(program.into()));
                }
                if status.is_none() {
                    status = child.try_wait()?;
                }
                if let Some(exit) = status
                    && stdout_done
                    && stderr_done
                {
                    return Ok(CommandOutput {
                        status_code: exit.code().unwrap_or(-1),
                        stdout: String::from_utf8_lossy(&out).into_owned(),
                        stderr: String::from_utf8_lossy(&err).into_owned(),
                    });
                }
                if !progress {
                    thread::sleep(
                        Duration::from_millis(2).min(self.timeout.saturating_sub(start.elapsed())),
                    );
                }
            }
        })();
        if result.is_err() && !matches!(child.try_wait(), Ok(Some(_))) {
            if let Some(group) = rustix::process::Pid::from_raw(child.id() as i32) {
                let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            }
            if !matches!(child.try_wait(), Ok(Some(_))) {
                // Reaping an uninterruptible process can exceed the command deadline.
                thread::spawn(move || {
                    let _ = child.wait();
                });
            }
        }
        result
    }
}

pub(crate) fn checked(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[&str],
) -> Result<String, StorageError> {
    let output = runner.run(program, args)?;
    if output.status_code != 0 {
        return Err(StorageError::CommandFailed {
            program: program.into(),
            status_code: output.status_code,
            stderr: output.stderr,
        });
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_preserves_argv_and_bounds_output_and_wait_time() {
        let bounded = OsCommandRunner::new(Duration::from_secs(2), 1024).unwrap();
        let output = bounded.run_direct("printf", &["%s", "literal;*"]).unwrap();
        assert_eq!(output.status_code, 0);
        assert_eq!(output.stdout, "literal;*");
        assert!(matches!(
            bounded.run_direct("yes", &[]),
            Err(StorageError::CommandOutputLimit(_))
        ));
        let timeout = OsCommandRunner::new(Duration::from_millis(50), 1024).unwrap();
        assert!(matches!(
            timeout.run_direct("sleep", &["5"]),
            Err(StorageError::CommandTimeout(_))
        ));
        assert!(matches!(
            bounded.run("sh", &[]),
            Err(StorageError::InvalidInput(_))
        ));
        assert!(matches!(
            bounded.run("rbd", &["invalid\nargument"]),
            Err(StorageError::InvalidInput(_))
        ));
    }
}
