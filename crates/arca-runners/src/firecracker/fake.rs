//! Firecracker test helper wired to the runner pool's fake GitHub.

use std::{fs, ops::Deref, path::Path};

pub use arca_mvm_engine::fake::ApiCall;
use arca_mvm_engine::fake::{FakeHelper as EngineFakeHelper, RunnerJobs};

use super::helper::{Command, Helper};
use crate::{LaunchError, fake::FakeGitHub};

#[derive(Clone)]
pub struct FakeHelper(EngineFakeHelper);

impl FakeHelper {
    pub fn new(dir: &Path) -> Self {
        Self(EngineFakeHelper::new(dir))
    }

    pub fn with_github(dir: &Path, github: FakeGitHub) -> Self {
        Self(EngineFakeHelper::with_runner_jobs(dir, github))
    }
}

impl Deref for FakeHelper {
    type Target = EngineFakeHelper;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Helper for FakeHelper {
    fn run(&self, command: &Command) -> Result<String, LaunchError> {
        self.0.run(command)
    }
}

impl RunnerJobs for FakeGitHub {
    fn register(&self, jit: &str) -> Option<String> {
        self.runner_online(jit)
    }

    fn run_if_finished(&self, runner: &str, disk: &Path) -> bool {
        if let Some((_, spec, ran)) = self.runner_job(runner)
            && ran.as_secs_f64() >= spec.seconds
        {
            let mut written: Vec<_> = fs::read_to_string(disk)
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect();
            let leaked = spec.absent.iter().any(|path| written.contains(path));
            written.extend(spec.writes.iter().cloned());
            let _ = fs::write(disk, written.join("\n"));
            self.finish(runner, if leaked { "failed" } else { "succeeded" });
            return true;
        }
        false
    }
}
