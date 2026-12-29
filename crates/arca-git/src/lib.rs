//! The Lander: the only thing that moves a repository's branch.
//!
//! An agent commits in its own clone and submits a bundle (`alex-serve land`, contract `alex.land.v1`). The Lander
//! merges it with the current branch, runs the whole gate on the merged result, and only then moves the branch and
//! signs a receipt. If anything fails, the branch does not move.
//!
//! - [`git`]: the stock `git` CLI, without hooks or the user's configuration.
//! - [`land`]: the steps of one landing, and the check of everything landed so far.
//! - [`gate`]: runs the policy's checks in a sandbox. The policy is read from the branch, never from the change.
//! - [`receipt`]: the signed record of a landing, chained in `refs/arca/ledger`.
//! - [`serve`]: `POST /v1/land`.
//!
//! The branch, the ledger and the change's own ref move in one Git transaction, in a repository that uses the reftable
//! format, so a crash leaves all of them moved or none.
//!
//! What it does not do yet is in `docs/GIT.md`.

pub mod cli;
pub mod config;
pub mod gate;
pub mod git;
pub mod land;
pub mod receipt;
pub mod serve;
pub mod wire;

use std::fmt;

#[derive(Debug)]
pub enum Error {
    /// The request cannot be accepted: the HTTP status and why.
    Refused(u16, String),
    Internal(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(_, why) | Self::Internal(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Internal(e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Internal(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn refuse<T>(code: u16, why: impl Into<String>) -> Result<T> {
    Err(Error::Refused(code, why.into()))
}

pub(crate) fn internal<T>(why: impl Into<String>) -> Result<T> {
    Err(Error::Internal(why.into()))
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| Error::Internal(e.to_string()))?;
    Ok(bytes)
}

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
