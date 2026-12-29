//! The host's configuration of one repository, and the gate policy inside the repository.

use crate::{Error, Result, internal, refuse};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

/// `<root>/repos/<name>.json`. Never read from the repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    pub branch: String,
    /// The branch's commit when it was imported. Everything after it has a receipt.
    pub imported: String,
    /// The token that may submit changes, as SHA-256.
    #[serde(default)]
    pub token_sha256: Option<String>,
    pub committer_name: String,
    pub committer_email: String,
    /// Host paths the gate may read, besides `/usr` and `/etc`: toolchains.
    #[serde(default)]
    pub expose: Vec<PathBuf>,
    /// The gate's `PATH`.
    #[serde(default = "default_path")]
    pub path: String,
    /// Where checkouts and build output go. Default: `<root>/work/<name>`.
    #[serde(default)]
    pub work_dir: Option<PathBuf>,
    /// The repository this one was copied from. Its updates are offered as changes.
    #[serde(default)]
    pub base: Option<Base>,
    /// Second copies, pushed after each landing.
    #[serde(default)]
    pub backups: Vec<Backup>,
    /// A command to run after each landing, with `ARCA_LAND_COMMIT` and `ARCA_LAND_BASE` set.
    #[serde(default)]
    pub after_land: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Base {
    pub url: String,
    pub branch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub url: String,
    /// What to push. Default: the branch only.
    #[serde(default)]
    pub refspecs: Vec<String>,
    /// Git's `credential.helper` for this push.
    #[serde(default)]
    pub credential_helper: Option<String>,
}

fn default_path() -> String {
    "/usr/local/bin:/usr/bin:/bin".into()
}

/// `.arca/land.json` in the repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Fetches dependencies. The only step with a network.
    #[serde(default)]
    pub prepare: Vec<Check>,
    pub checks: Vec<Check>,
    /// Prints the versions of the tools the checks use. A result is reused only for the same output.
    #[serde(default)]
    pub toolchain: Option<String>,
    /// Untracked folders kept between runs that landed: build output.
    #[serde(default)]
    pub keep: Vec<String>,
    /// Paths a person must approve. A trailing `/` means the whole folder. `.arca/` always is.
    #[serde(default)]
    pub protected: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub name: String,
    pub run: String,
    #[serde(default = "default_timeout")]
    pub timeout_s: u64,
}

fn default_timeout() -> u64 {
    900
}

impl Policy {
    pub const PATH: &str = ".arca/land.json";

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let policy: Self = serde_json::from_slice(bytes).map_err(|e| {
            Error::Refused(
                422,
                format!("the branch's {} is not valid: {e}", Self::PATH),
            )
        })?;
        if policy.checks.is_empty() {
            return refuse(422, format!("the branch's {} has no checks", Self::PATH));
        }
        let plain = |p: &String| {
            Path::new(p)
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
                && !p.is_empty()
        };
        if !policy.keep.iter().all(plain) {
            return refuse(
                422,
                format!(
                    "a `keep` path in the branch's {} is not a plain relative path",
                    Self::PATH
                ),
            );
        }
        Ok(policy)
    }

    pub fn is_protected(&self, path: &str) -> bool {
        // A folder also by its bare name: a link in its place brings files that are listed elsewhere.
        let below = |folder: &str| {
            path.strip_prefix(folder)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        below(".arca")
            || self
                .protected
                .iter()
                .any(|p| path == p || p.strip_suffix('/').is_some_and(below))
    }
}

/// A repository's name is also a file name.
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
}

/// The client's rule: the id becomes part of a ref.
pub fn valid_change_id(id: &str) -> bool {
    id.len() <= 128
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !id.contains("..")
        && !id.ends_with('.')
        && !id.ends_with(".lock")
}

/// Replaces `path` in one step, readable by the owner only, and durable once it returns.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let Some(dir) = path.parent() else {
        return internal("no parent directory");
    };
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.tmp", hex::encode(crate::random::<8>()?)));
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(written?)
}
