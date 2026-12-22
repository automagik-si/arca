//! The stock `git` CLI. Every call ignores inherited `GIT_*` variables, hooks and the user's and system's configuration,
//! so what a landing does depends only on the repository and this code.

use crate::{Result, internal};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

#[derive(Debug, Clone)]
pub struct Git {
    pub dir: PathBuf,
}

impl Git {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn init(dir: &Path, extra: &[&str]) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let git = Self::new(dir);
        git.run(&[&["init", "--quiet", "--template="], extra].concat())?;
        Ok(git)
    }

    pub fn command(&self) -> Command {
        let mut cmd = Command::new("git");
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("GIT_") {
                cmd.env_remove(key);
            }
        }
        for (key, value) in [
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_SYSTEM", "/dev/null"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_ATTR_NOSYSTEM", "1"),
            ("GIT_TERMINAL_PROMPT", "0"),
            (
                "GIT_SSH_COMMAND",
                "ssh -o BatchMode=yes -o ConnectTimeout=20",
            ),
            ("GIT_NO_REPLACE_OBJECTS", "1"),
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_GRAFT_FILE", "/dev/null"),
            ("LC_ALL", "C"),
        ] {
            cmd.env(key, value);
        }
        cmd.arg("-C").arg(&self.dir);
        for setting in [
            "core.hooksPath=/dev/null",
            "core.fsmonitor=false",
            // Read even without a global configuration file.
            "core.attributesFile=/dev/null",
            "core.excludesFile=/dev/null",
            "protocol.ext.allow=never",
            "fetch.fsckObjects=true",
            "transfer.fsckObjects=true",
            // A crash after a landing is reported must not lose it.
            "core.fsync=committed,reference",
            "gc.auto=0",
            "maintenance.auto=false",
        ] {
            cmd.args(["-c", setting]);
        }
        cmd.stdin(Stdio::null());
        cmd
    }

    pub fn output<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<Output> {
        Ok(self.command().args(args).output()?)
    }

    pub fn run<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<Vec<u8>> {
        let out = self.output(args)?;
        if !out.status.success() {
            let what = args
                .first()
                .map(|a| a.as_ref().to_string_lossy().into_owned())
                .unwrap_or_default();
            return internal(format!(
                "git {what} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(out.stdout)
    }

    pub fn line<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.run(args)?).trim().to_owned())
    }

    /// The object `rev` names, or `None`.
    pub fn resolve(&self, rev: &str) -> Result<Option<String>> {
        let out = self.output(&["rev-parse", "--verify", "--quiet", "--end-of-options", rev])?;
        Ok(out
            .status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned()))
    }

    pub fn is_ancestor(&self, old: &str, new: &str) -> Result<bool> {
        Ok(self
            .output(&["merge-base", "--is-ancestor", old, new])?
            .status
            .success())
    }

    /// The newest commit both hold, if any.
    pub fn merge_base(&self, a: &str, b: &str) -> Result<Option<String>> {
        let out = self.output(&["merge-base", a, b])?;
        match out.status.code() {
            Some(0) => Ok(Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())),
            Some(1) => Ok(None),
            _ => internal(format!(
                "git merge-base failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
        }
    }

    /// Runs `args` with `input` on stdin.
    pub fn feed(&self, args: &[&str], input: &[u8]) -> Result<String> {
        use std::io::Write;
        let mut child = self
            .command()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // A git that stops early closes the pipe; its own message says why.
        let _ = child.stdin.take().map(|mut stdin| stdin.write_all(input));
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return internal(format!(
                "git {} failed: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }
}
