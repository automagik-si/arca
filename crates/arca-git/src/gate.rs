//! Runs the policy's checks on a merged tree, in a sandbox.
//!
//! A check sees `/usr`, `/etc`, the exposed toolchains, the sources in `/src` and its own cache in `/cache`. It does not
//! see any home folder, the Lander's key or repository, or other processes, and only `prepare` has a network. The
//! sources' `.git` is read-only, because the Lander runs git there later.
//!
//! Build output is kept only by a run that landed. Any other run may have been written by a change nobody accepted, so
//! the next one starts clean.

use crate::config::{Check, Policy, RepoConfig};
use crate::git::Git;
use crate::wire::CheckResult;
use crate::{Error, Result, internal, sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SUMMARY_BYTES: u64 = 4000;

pub struct Gate<'a> {
    pub config: &'a RepoConfig,
    pub policy: &'a Policy,
    /// Holds the checkout, the cache and the temporary folder.
    pub work: PathBuf,
    pub logs: PathBuf,
}

impl Gate<'_> {
    /// Checks out `commit` from the repository at `from`, with the tags of the Lander's own repository at `main`.
    /// Returns a digest of those tags: a check may read them, so a pass counts for these only.
    pub fn checkout(&self, from: &Path, commit: &str, main: &Path) -> Result<String> {
        let unfinished = self.work.join("not-landed");
        if unfinished.exists() {
            fs::remove_dir_all(&self.work)?;
        }
        for dir in ["tree", "cache"] {
            fs::create_dir_all(self.work.join(dir))?;
        }
        File::create(&unfinished)?;
        let tree = Git::init(&self.work.join("tree"), &[])?;
        let commit = format!("+{commit}:refs/gate");
        for (from, refspec) in [(from, commit.as_str()), (main, "+refs/tags/*:refs/tags/*")] {
            let from = from
                .to_str()
                .ok_or_else(|| Error::Internal("the path is not UTF-8".into()))?;
            tree.run(&["fetch", "--quiet", "--no-tags", "--prune", from, refspec])?;
        }
        tree.run(&["checkout", "--quiet", "--force", "--detach", "refs/gate"])?;
        let keep: Vec<String> = self
            .policy
            .keep
            .iter()
            .map(|p| format!("--exclude=/{p}"))
            .collect();
        let mut clean = vec!["clean", "-ffdxq"];
        clean.extend(keep.iter().map(String::as_str));
        tree.run(&clean)?;
        let tags = tree.run(&[
            "for-each-ref",
            "--format=%(objectname) %(refname)",
            "refs/tags",
        ])?;
        Ok(sha256(&tags))
    }

    /// The run landed: its build output may be used by the next one.
    pub fn accept(&self) {
        let _ = fs::remove_file(self.work.join("not-landed"));
    }

    pub fn toolchain(&self) -> Result<String> {
        let Some(run) = &self.policy.toolchain else {
            return Ok(String::new());
        };
        let (result, log) = self.run(
            &Check {
                name: "toolchain".into(),
                run: run.clone(),
                timeout_s: 60,
            },
            false,
        )?;
        if !result.passed {
            return internal(format!(
                "the policy's toolchain command failed: {}",
                result.summary.unwrap_or_default()
            ));
        }
        Ok(String::from_utf8_lossy(&fs::read(log)?).trim().to_owned())
    }

    /// Runs `prepare`, then every check, also after one failed: the author wants the whole list.
    pub fn checks(&self) -> Result<Vec<CheckResult>> {
        for step in &self.policy.prepare {
            let (result, _) = self.run(step, true)?;
            if !result.passed {
                return Ok(vec![result]);
            }
        }
        self.policy
            .checks
            .iter()
            .map(|check| Ok(self.run(check, false)?.0))
            .collect()
    }

    fn run(&self, check: &Check, network: bool) -> Result<(CheckResult, PathBuf)> {
        fs::create_dir_all(&self.logs)?;
        let tmp = self.work.join("tmp");
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        // Whatever the Lander's umask: programs under test refuse a folder that others may write.
        fs::DirBuilder::new().mode(0o700).create(&tmp)?;
        // Beside its final name: the work folder may be on another disk.
        let running = self.logs.join("running");
        let mut log = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&running)?;

        let started = Instant::now();
        let mut child = self
            .sandbox(&check.run, network)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log.try_clone()?)
            .spawn()
            .map_err(|e| {
                Error::Internal(format!("cannot start bwrap, which every check needs: {e}"))
            })?;
        let limit = Duration::from_secs(check.timeout_s);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if started.elapsed() > limit {
                // Everything inside ends with it.
                child.kill()?;
                child.wait()?;
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };

        let len = log.seek(SeekFrom::End(0))?;
        log.seek(SeekFrom::Start(len.saturating_sub(SUMMARY_BYTES)))?;
        let mut end = Vec::new();
        log.read_to_end(&mut end)?;
        let passed = status.is_some_and(|s| s.success());
        let mut summary = String::from_utf8_lossy(&end).trim().to_owned();
        if status.is_none() {
            summary.push_str(&format!("\nstopped after {} s", check.timeout_s));
        }
        let log_sha256 = file_sha256(&running)?;
        let kept = self.logs.join(format!("{log_sha256}.log"));
        fs::rename(&running, &kept)?;
        let result = CheckResult {
            name: check.name.clone(),
            passed,
            exit_code: status.and_then(|s| s.code()).map(i64::from),
            log_sha256,
            summary: (!passed).then_some(summary),
            duration_ms: started.elapsed().as_millis() as u64,
        };
        Ok((result, kept))
    }

    fn sandbox(&self, run: &str, network: bool) -> Command {
        let tree = self.work.join("tree");
        let mut cmd = Command::new("bwrap");
        cmd.args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
        ]);
        cmd.args(["--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc"]);
        for dir in ["/bin", "/sbin", "/lib", "/lib64"] {
            match fs::read_link(dir) {
                Ok(target) => cmd.arg("--symlink").arg(target).arg(dir),
                Err(_) => cmd.args(["--ro-bind-try", dir, dir]),
            };
        }
        if network {
            cmd.arg("--share-net");
            // `/etc/resolv.conf` usually points here.
            cmd.args([
                "--ro-bind-try",
                "/run/systemd/resolve",
                "/run/systemd/resolve",
            ]);
        }
        cmd.args(["--proc", "/proc", "--dev", "/dev"]);
        // This one file says that the host has cgroup v2. The tree itself, which names the host's services, stays out.
        let cgroup2 = "/sys/fs/cgroup/cgroup.controllers";
        cmd.args(["--ro-bind-try", cgroup2, cgroup2]);
        cmd.arg("--bind").arg(&tree).arg("/src");
        cmd.arg("--ro-bind").arg(tree.join(".git")).arg("/src/.git");
        cmd.arg("--bind").arg(self.work.join("cache")).arg("/cache");
        cmd.arg("--bind").arg(self.work.join("tmp")).arg("/tmp");
        // After the box's own `/tmp`, which would hide an exposed folder under it.
        for path in &self.config.expose {
            cmd.arg("--ro-bind").arg(path).arg(path);
        }
        for (key, value) in [
            ("PATH", self.config.path.as_str()),
            ("HOME", "/cache"),
            ("CARGO_HOME", "/cache/cargo"),
            ("TMPDIR", "/tmp"),
            ("LANG", "C.UTF-8"),
            ("CI", "1"),
        ] {
            cmd.args(["--setenv", key, value]);
        }
        cmd.args(["--chdir", "/src", "/bin/sh", "-c", run]);
        cmd
    }
}

fn file_sha256(path: &Path) -> Result<String> {
    // Logs are small next to a build; one that is not has a check's time limit behind it.
    Ok(sha256(&fs::read(path)?))
}
