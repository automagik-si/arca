//! The claim file: its schema and rules, reading it, publishing it durably, withdrawing it durably, and recording a
//! fence on it.

use std::fmt::Display;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, FileType, Mode};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::host::{CREATE, Held, READ, STATE_MAX, boot_ok, file_ok};
use super::inventory::Mapping;
use super::names::{image_ok, lower_hex, random_token, token_ok};

/// One mapping lifetime: its number and its disk sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lifetime {
    pub device: u32,
    pub diskseq: u64,
}

/// The three fences ([module docs](super)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FenceKind {
    InUse,
    CrashOrphan,
    HardAnomaly,
}

impl FenceKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::InUse => "in_use",
            Self::CrashOrphan => "crash_orphan",
            Self::HardAnomaly => "hard_anomaly",
        }
    }
}

/// The reasons of a `crash_orphan`: a map whose own mapping was never bound. Nothing else is repaired by a release.
pub(crate) const ORPHAN_REASONS: [&str; 2] = ["map_interrupted", "map_failed_after_add"];
/// The reason of a removal that may not have been confirmed.
pub(crate) const UNCONFIRMED: &str = "removal_unconfirmed";

/// What the helper could not prove, recorded in the claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fence {
    pub kind: FenceKind,
    /// A short word for why.
    pub reason: String,
    /// The lifetime the helper saw, if any: what it is about, never proof of whose it is.
    #[serde(deserialize_with = "Option::deserialize")]
    pub seen: Option<Lifetime>,
    /// The fence's own 128 random bits: the only handle that repairs it.
    pub token: String,
    /// When it was recorded, in seconds since 1970.
    pub at: u64,
}

/// A workspace's claim on its volume, `<svc>.json` in the claims' folder. Every key is in the file, `null` when
/// empty, and no other; it holds the map token, which never leaves the helper.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Claim {
    pub svc: String,
    pub generation: u64,
    pub image: String,
    pub image_id: String,
    /// The boot the claim was made in.
    pub boot: String,
    /// The map token of the claim's map.
    pub map_token: String,
    /// The proven, bound lifetime: number and disk sequence number, both or neither.
    #[serde(deserialize_with = "Option::deserialize")]
    pub device: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub diskseq: Option<u64>,
    /// Set right before a removal is written: the lifetime being removed.
    #[serde(deserialize_with = "Option::deserialize")]
    pub removing: Option<Lifetime>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub fence: Option<Fence>,
}

impl Claim {
    pub(crate) fn bound(&self) -> Option<Lifetime> {
        Some(Lifetime {
            device: self.device?,
            diskseq: self.diskseq?,
        })
    }

    pub(crate) fn kind(&self) -> Option<FenceKind> {
        self.fence.as_ref().map(|fence| fence.kind)
    }

    pub(crate) fn hard(&self) -> bool {
        self.kind() == Some(FenceKind::HardAnomaly)
    }

    /// The claim's rules beyond its shape: an `in_use` fence keeps its bound lifetime and no removal mark; the other
    /// fences name no bound lifetime; a `crash_orphan` saw one and has an orphan's reason; a removal mark is the bound
    /// lifetime's, or a crash orphan's seen one; a `hard_anomaly` has no removal mark.
    fn coherent(&self) -> bool {
        let bound = self.bound();
        let fence_ok = self.fence.as_ref().is_none_or(|fence| {
            token_ok(&fence.token).is_ok()
                && !fence.reason.is_empty()
                && fence.reason.len() <= 64
                && fence
                    .reason
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                && match fence.kind {
                    FenceKind::InUse => bound.is_some() && self.removing.is_none(),
                    FenceKind::CrashOrphan => {
                        bound.is_none()
                            && fence.seen.is_some()
                            && ORPHAN_REASONS.contains(&fence.reason.as_str())
                    }
                    FenceKind::HardAnomaly => bound.is_none() && self.removing.is_none(),
                }
        });
        let removing_ok = self.removing.is_none_or(|removing| match &self.fence {
            None => bound == Some(removing),
            Some(fence) => fence.kind == FenceKind::CrashOrphan && fence.seen == Some(removing),
        });
        fence_ok
            && removing_ok
            && self.device.is_some() == self.diskseq.is_some()
            && lower_hex(&self.image_id)
            && boot_ok(&self.boot)
            && token_ok(&self.map_token).is_ok()
    }
}

/// A claim file that cannot be read: why, and a handle on what is there now (none when even that cannot be seen).
pub struct Unreadable {
    pub why: String,
    pub handle: Option<String>,
}

/// A handle on whatever is at `<svc>.json` now, a link or a pipe included, without following or reading more than
/// [`STATE_MAX`] bytes of a plain file: what an operator's `ws-forget` must name to remove it.
fn unreadable_handle(claims: &OwnedFd, name: &str) -> Option<String> {
    let stat = rustix::fs::statat(claims, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    let mut digest = Sha256::new();
    digest.update(b"arca-ws unreadable claim\0");
    digest.update(
        format!(
            "{} {} {} {} {} {}.{} {}.{}",
            stat.st_dev,
            stat.st_ino,
            stat.st_mode,
            stat.st_nlink,
            stat.st_size,
            stat.st_mtime,
            stat.st_mtime_nsec,
            stat.st_ctime,
            stat.st_ctime_nsec
        )
        .as_bytes(),
    );
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && let Ok(file) = rustix::fs::openat(claims, name, READ, Mode::empty())
    {
        let mut bytes = Vec::new();
        let _ = fs::File::from(file)
            .take(STATE_MAX as u64)
            .read_to_end(&mut bytes);
        digest.update(&bytes);
    }
    Some(
        digest.finalize()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

/// Workspace `svc`'s claim, if any. A file that is not a plain file of the helper's own closed to others with one name,
/// or not a complete claim of one of that workspace's own images, is unreadable: an error, never absent.
pub(crate) fn read_claim(held: &Held<'_>, svc: &str) -> Result<Option<Claim>, Unreadable> {
    let claims = &held.claims;
    let name = format!("{svc}.json");
    let unreadable = |why: &dyn Display| Unreadable {
        why: format!(
            "the claim of workspace {svc} cannot be read ({why}): every command of it is refused until an operator \
             repairs it"
        ),
        handle: unreadable_handle(claims, &name),
    };
    let file = match rustix::fs::openat(claims, &name, READ, Mode::empty()) {
        Ok(file) => file,
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(unreadable(&error)),
    };
    let stat = rustix::fs::fstat(&file).map_err(|error| unreadable(&error))?;
    if !file_ok(&stat) {
        return Err(unreadable(
            &"not a plain file of the helper's own with one name, closed to others",
        ));
    }
    let mut text = String::new();
    fs::File::from(file)
        .take(STATE_MAX as u64)
        .read_to_string(&mut text)
        .map_err(|error| unreadable(&error))?;
    let claim: Claim = serde_json::from_str(&text).map_err(|error| unreadable(&error))?;
    if claim.svc != svc || image_ok(svc, &claim.image).is_err() || !claim.coherent() {
        return Err(unreadable(&"not a claim of this workspace's own volume"));
    }
    Ok(Some(claim))
}

/// Writes `claim` durably: a stage file made new (a stage a crash left is removed first, if it is a plain file of the
/// helper's own with one name; anything else there is refused), written, fsynced, renamed over the claim, the claims'
/// folder synced.
pub(crate) fn publish(held: &Held<'_>, claim: &Claim) -> Result<(), String> {
    publish_at(held, claim).map_err(|(_, why)| why)
}

/// [`publish`], and on failure whether the claim was renamed into place already (only the folder sync failed).
pub(crate) fn publish_at(held: &Held<'_>, claim: &Claim) -> Result<(), (bool, String)> {
    let claims = &held.claims;
    let failed = |why: &dyn Display| {
        (
            false,
            format!("the claim of workspace {}: {why}", claim.svc),
        )
    };
    let part = format!(".{}.part", claim.svc);
    match rustix::fs::openat(claims, &part, READ, Mode::empty()) {
        Ok(stale) => {
            let stat = rustix::fs::fstat(&stale).map_err(|error| failed(&error))?;
            if !file_ok(&stat) {
                return Err(failed(
                    &"its stage file is not a plain file of the helper's own with one name: refused",
                ));
            }
            rustix::fs::unlinkat(claims, &part, AtFlags::empty())
                .map_err(|error| failed(&error))?;
        }
        Err(Errno::NOENT) => {}
        Err(error) => return Err(failed(&format!("its stage file: {error}"))),
    }
    let text = serde_json::to_vec(claim).map_err(|error| failed(&error))?;
    let file = rustix::fs::openat(claims, &part, CREATE, Mode::from_raw_mode(0o600))
        .map_err(|error| failed(&error))?;
    let mut file = fs::File::from(file);
    file.write_all(&text)
        .and_then(|()| file.sync_all())
        .map_err(|error| failed(&error))?;
    rustix::fs::renameat(claims, &part, claims, format!("{}.json", claim.svc))
        .map_err(|error| failed(&error))?;
    held.sync_claims().map_err(|error| {
        (
            true,
            format!(
                "the claim of workspace {}: renamed into place, the folder not synced: {error}",
                claim.svc
            ),
        )
    })
}

/// Removes workspace `svc`'s claim durably: unlinked, the claims' folder synced.
pub(crate) fn withdraw(held: &Held<'_>, svc: &str) -> Result<(), String> {
    match rustix::fs::unlinkat(&held.claims, format!("{svc}.json"), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(error) => return Err(format!("the claim of workspace {svc}: {error}")),
    }
    held.sync_claims().map_err(|error| {
        format!("the claim of workspace {svc}: unlinked, the folder not synced: {error}")
    })
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

pub(crate) fn device(life: Lifetime) -> String {
    format!("/dev/rbd{} (disk {})", life.device, life.diskseq)
}

/// The alert of a removal that may not have been confirmed: on every answer that shows the fence, until it is forgotten.
pub(crate) fn unconfirmed_alert(seen: Option<Lifetime>) -> String {
    let at = seen.map_or_else(
        || "its number".to_string(),
        |life| format!("/dev/rbd{}", life.device),
    );
    format!(
        "possible wrong removal: a removal of this workspace's mapping was not confirmed; the idle mapping the kernel \
         removed at {at} may not have been this workspace's own (it may have been another tenant's idle volume)"
    )
}

/// Records a fence on `claim`, durably: a fresh fence token; only an `in_use` fence keeps the bound lifetime; the
/// removal mark is cleared. `Ok` is the refusal that names it, once it is recorded; `Err` says it could not be.
pub(crate) fn fence(
    held: &Held<'_>,
    claim: &mut Claim,
    kind: FenceKind,
    reason: &str,
    seen: Option<Lifetime>,
    why: &str,
) -> Result<String, String> {
    let unrecorded = |error: &dyn Display| {
        format!(
            "workspace {}: {why}: a {} fence ({reason}) could not be recorded durably: {error}",
            claim.svc,
            kind.name()
        )
    };
    let token = random_token().map_err(|error| unrecorded(&error))?;
    claim.fence = Some(Fence {
        kind,
        reason: reason.to_string(),
        seen,
        token,
        at: now_secs(),
    });
    if kind != FenceKind::InUse {
        claim.device = None;
        claim.diskseq = None;
    }
    claim.removing = None;
    publish(held, claim).map_err(|error| unrecorded(&error))?;
    let alert = if reason == UNCONFIRMED {
        format!("; {}", unconfirmed_alert(seen))
    } else {
        String::new()
    };
    Ok(format!(
        "workspace {}: {why}: fenced {} ({reason}){alert}",
        claim.svc,
        kind.name()
    ))
}

/// A refusal from [`fence`]: what was recorded, or that it could not be.
pub(crate) fn fenced(recorded: Result<String, String>) -> String {
    recorded.unwrap_or_else(|unrecorded| unrecorded)
}

pub(crate) fn hard_refusal(claim: &Claim) -> Option<String> {
    claim
        .fence
        .as_ref()
        .filter(|fence| fence.kind == FenceKind::HardAnomaly)
        .map(|fence| {
            format!(
                "workspace {} is fenced hard_anomaly ({}): every command is refused until an operator forgets it",
                claim.svc, fence.reason
            )
        })
}

/// The fence as an answer shows it: never the map token; with the alert of an unconfirmed removal.
pub(crate) fn fence_answer(claim: &Claim) -> Value {
    match &claim.fence {
        Some(fence) => json!({
            "kind": fence.kind,
            "reason": fence.reason,
            "seen": fence.seen,
            "token": fence.token,
            "at": fence.at,
            "alert": (fence.reason == UNCONFIRMED).then(|| unconfirmed_alert(fence.seen)),
        }),
        None => Value::Null,
    }
}

impl Mapping {
    /// The claim's image as a workspace maps it: that image with that id, no snapshot, writable.
    pub(crate) fn as_claimed(&self, claim: &Claim) -> bool {
        self.pool == super::WS_POOL
            && self.namespace.is_empty()
            && self.image == claim.image
            && self.image_id == claim.image_id
            && self.snap == "-"
            && !self.ro
    }

    pub(crate) fn lifetime(&self) -> Lifetime {
        Lifetime {
            device: self.id,
            diskseq: self.diskseq,
        }
    }
}

/// The mappings that hold the claim's map token, and the other mappings of its workspace: the family's, or the claim's
/// image id's.
pub(crate) fn split<'m>(
    found: &'m [Mapping],
    claim: &Claim,
) -> (Vec<&'m Mapping>, Vec<&'m Mapping>) {
    let tagged = found
        .iter()
        .filter(|mapping| mapping.holds(&claim.map_token))
        .collect();
    let others = found
        .iter()
        .filter(|mapping| {
            !mapping.holds(&claim.map_token)
                && mapping.of_workspace(&claim.svc, Some(&claim.image_id))
        })
        .collect();
    (tagged, others)
}

/// Whether `life` is the claim's mapping and its workspace's only one: the map token at exactly that lifetime, the
/// claim's image as a workspace maps it, nothing else of the workspace. Otherwise the reason.
pub(crate) fn sole(found: &[Mapping], claim: &Claim, life: Lifetime) -> Result<(), &'static str> {
    let (tagged, others) = split(found, claim);
    match tagged.as_slice() {
        _ if !others.is_empty() => Err("foreign_mapping"),
        [] => Err("token_missing"),
        [_, _, ..] => Err("token_twice"),
        [mine] if mine.lifetime() != life => Err("wrong_lifetime"),
        [mine] if !mine.as_claimed(claim) => Err("bad_attributes"),
        [_] => Ok(()),
    }
}

/// How a step left a claim.
pub(crate) enum Outcome {
    /// The removal of this number was confirmed and the claim withdrawn.
    Unmapped(u32),
    /// The claim was withdrawn; nothing was unmapped.
    Withdrawn,
    /// A fence was recorded: the refusal that names it.
    Fenced(String),
    /// The claim was left as it is (or rewritten as it was): why.
    Kept(String),
}

/// A mapping of workspace `svc`'s family with no claim: recorded as a `hard_anomaly` claim (`claimless_mapping`), so
/// the fence lasts after the mapping until an operator's `ws-forget`. Its image is the mapping's when that is one of the
/// workspace's volume images, else `fallback` (the target the caller named); with neither, or no image id to keep, it
/// cannot be recorded: an error. `Ok` is the refusal that names the fence.
pub(crate) fn claimless(
    held: &Held<'_>,
    svc: &str,
    now: &str,
    fallback: Option<&str>,
    found: &Mapping,
) -> Result<String, String> {
    let seen = found.lifetime();
    let why = format!(
        "{} maps its workspace with no claim of the helper",
        device(seen)
    );
    let image = image_ok(svc, &found.image)
        .ok()
        .or_else(|| fallback.map(str::to_string));
    let (Some(image), true) = (image, lower_hex(&found.image_id)) else {
        return Err(format!(
            "workspace {svc}: {why}: refused, and it could not be recorded (no volume image or image id to keep)"
        ));
    };
    let map_token = random_token()?;
    let mut claim = Claim {
        svc: svc.to_string(),
        generation: 0,
        image,
        image_id: found.image_id.clone(),
        boot: now.to_string(),
        map_token,
        device: None,
        diskseq: None,
        removing: None,
        fence: None,
    };
    fence(
        held,
        &mut claim,
        FenceKind::HardAnomaly,
        "claimless_mapping",
        Some(seen),
        &why,
    )
}
