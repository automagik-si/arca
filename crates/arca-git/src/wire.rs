//! `alex.land.v1`, as the client in `automagik-si/alex` (`plugins/serve/src/land_client.rs`) defines it.

use crate::{Error, Result, refuse, sha256};
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "alex.land.v1";
pub const MAX_BUNDLE_BYTES: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metadata {
    pub schema: String,
    pub repo: String,
    pub target_branch: String,
    /// The idempotency key: a retry with the same id and head gets the same answer.
    pub change_id: String,
    pub base_commit: String,
    pub head_commit: String,
    pub head_tree: String,
    pub patch_sha256: String,
    pub bundle_sha256: String,
    pub bundle_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Landed {
        commit_sha: String,
        receipt_sha256: String,
        ledger_ref: String,
    },
    Conflict {
        conflicts: Vec<Conflict>,
        next: String,
    },
    GateFailed {
        checks: Vec<CheckResult>,
        summary: String,
    },
    PendingApproval {
        approval_id: String,
    },
}

impl Outcome {
    pub fn http_code(&self) -> u16 {
        match self {
            Self::Landed { .. } => 200,
            Self::PendingApproval { .. } => 202,
            Self::Conflict { .. } => 409,
            Self::GateFailed { .. } => 422,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub path: String,
    pub kind: ConflictKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<Side>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ours: Option<Side>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub theirs: Option<Side>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    Content,
    ModifyDelete,
    AddAdd,
    Submodule,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Side {
    pub oid: String,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    pub log_sha256: String,
    /// The end of the log, when the check failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub duration_ms: u64,
}

/// The two parts of the request body, `metadata` then `bundle`, checked against each other.
pub fn parse_request<'a>(content_type: &str, body: &'a [u8]) -> Result<(Metadata, &'a [u8])> {
    let bad = |why: &str| Error::Refused(400, format!("malformed request: {why}"));
    let boundary = content_type
        .strip_prefix("multipart/form-data")
        .and_then(|rest| rest.split_once("boundary="))
        .map(|(_, b)| b.trim_matches('"'))
        .filter(|b| (1..=70).contains(&b.len()))
        .ok_or_else(|| bad("not multipart/form-data with a boundary"))?;
    let opening = format!("--{boundary}\r\n");
    let between = format!("\r\n--{boundary}\r\n");
    let closing = format!("\r\n--{boundary}--");
    let rest = body
        .strip_prefix(opening.as_bytes())
        .ok_or_else(|| bad("no first part"))?;
    let split = find(rest, between.as_bytes()).ok_or_else(|| bad("no second part"))?;
    let (first, second) = (&rest[..split], &rest[split + between.len()..]);
    // Only the end is searched, so a bundle may hold any bytes.
    let tail = second.len().saturating_sub(closing.len() + 4);
    let end = tail
        + find(&second[tail..], closing.as_bytes()).ok_or_else(|| bad("no closing boundary"))?;
    let (first, second) = (part(first, "metadata"), part(&second[..end], "bundle"));
    let (Some(json), Some(bundle)) = (first, second) else {
        return Err(bad("expected the parts `metadata` and `bundle`"));
    };
    let meta: Metadata =
        serde_json::from_slice(json).map_err(|e| bad(&format!("metadata: {e}")))?;
    if meta.schema != SCHEMA {
        return refuse(400, format!("unsupported schema, expected {SCHEMA}"));
    }
    if meta.bundle_bytes != bundle.len() as u64 || meta.bundle_sha256 != sha256(bundle) {
        return refuse(400, "the bundle does not match its size and SHA-256");
    }
    Ok((meta, bundle))
}

fn part<'a>(raw: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let end = find(raw, b"\r\n\r\n")?;
    let headers = std::str::from_utf8(&raw[..end]).ok()?;
    headers
        .contains(&format!("; name=\"{name}\""))
        .then_some(&raw[end + 4..])
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
