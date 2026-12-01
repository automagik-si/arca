//! Settling a claim against one fresh inventory: the cells of the transition table ([module docs](super)).

use super::WsHost;
use super::claim::{
    Claim, FenceKind, Lifetime, Outcome, UNCONFIRMED, device, fence, sole, split, withdraw,
};
use super::host::Held;
use super::inventory::inventory;
use super::unmap::{By, remove};

/// The outcome of recording a fence: `Fenced`, or the error that it could not be recorded.
fn fenced(
    held: &Held<'_>,
    claim: &mut Claim,
    kind: FenceKind,
    reason: &str,
    seen: Option<Lifetime>,
    why: &str,
) -> Result<Outcome, String> {
    fence(held, claim, kind, reason, seen, why).map(Outcome::Fenced)
}

/// A claim from another boot, whatever its state but `hard_anomaly` (no mapping of that boot is left): withdrawn when
/// nothing of the workspace is mapped now. A removal mark means a removal cut short before the reboot: a `hard_anomaly`
/// `removal_unconfirmed`, with its alert, whatever is mapped. A mapping of the workspace now is not the claim's: a
/// `hard_anomaly`.
pub(crate) fn other_boot(
    host: &WsHost<'_>,
    held: &Held<'_>,
    claim: &mut Claim,
) -> Result<Outcome, String> {
    let found = inventory(host)?;
    let (tagged, others) = split(&found, claim);
    if let Some(life) = claim.removing {
        return fenced(
            held,
            claim,
            FenceKind::HardAnomaly,
            UNCONFIRMED,
            Some(life),
            "a removal of it was cut short before a reboot",
        );
    }
    if let Some(seen) = tagged.first().or(others.first()) {
        let seen = seen.lifetime();
        return fenced(
            held,
            claim,
            FenceKind::HardAnomaly,
            "other_boot_mapping",
            Some(seen),
            &format!(
                "its claim is from another boot and {} maps its workspace now",
                device(seen)
            ),
        );
    }
    withdraw(held, &claim.svc)?;
    Ok(Outcome::Withdrawn)
}

/// A pending claim of this boot (its map never bound: a crash or a failure on the way): withdrawn when nothing of the
/// workspace is mapped; its map's own mapping, the workspace's only one and as claimed, is a `crash_orphan`; anything
/// else is a `hard_anomaly`. Never unmaps.
pub(crate) fn recover_pending(
    host: &WsHost<'_>,
    held: &Held<'_>,
    claim: &mut Claim,
) -> Result<Outcome, String> {
    let found = inventory(host)?;
    let (tagged, others) = split(&found, claim);
    if let Some(other) = others.first() {
        let seen = other.lifetime();
        return fenced(
            held,
            claim,
            FenceKind::HardAnomaly,
            "foreign_mapping",
            Some(seen),
            &format!("{} maps its workspace without its map token", device(seen)),
        );
    }
    match tagged.as_slice() {
        [] => {
            withdraw(held, &claim.svc)?;
            Ok(Outcome::Withdrawn)
        }
        [mine] if mine.as_claimed(claim) => {
            let seen = mine.lifetime();
            fenced(
                held,
                claim,
                FenceKind::CrashOrphan,
                "map_interrupted",
                Some(seen),
                &format!("its map made {} and never bound it", device(seen)),
            )
        }
        [mine, ..] => {
            let seen = mine.lifetime();
            let reason = sole(&found, claim, seen).err().unwrap_or("token_twice");
            fenced(
                held,
                claim,
                FenceKind::HardAnomaly,
                reason,
                Some(seen),
                "its map's mapping is not its workspace's one mapping as claimed",
            )
        }
    }
}

/// A bound claim, an `in_use` one, or a `crash_orphan` with no removal mark, of this boot: kept while its map token is
/// at its lifetime as its workspace's one mapping as claimed (a crash orphan's also when nothing of its workspace is
/// mapped: its release withdraws it); anything else is a `hard_anomaly`.
pub(crate) fn check_live(
    host: &WsHost<'_>,
    held: &Held<'_>,
    claim: &mut Claim,
) -> Result<Outcome, String> {
    let life = match (claim.bound(), claim.fence.as_ref()) {
        (Some(life), _) => life,
        (None, Some(fence)) => match fence.seen {
            Some(seen) => seen,
            None => return Ok(Outcome::Kept("no lifetime to check".to_string())),
        },
        (None, None) => return Ok(Outcome::Kept("no lifetime to check".to_string())),
    };
    let found = inventory(host)?;
    let orphan = claim.kind() == Some(FenceKind::CrashOrphan);
    match sole(&found, claim, life) {
        Ok(()) => Ok(Outcome::Kept(format!("{} is its own", device(life)))),
        Err("token_missing") if orphan && split(&found, claim).1.is_empty() => Ok(Outcome::Kept(
            "nothing of it is mapped: its release withdraws it".to_string(),
        )),
        Err(reason) => fenced(
            held,
            claim,
            FenceKind::HardAnomaly,
            reason,
            Some(life),
            &format!(
                "{} is not its workspace's one mapping as claimed",
                device(life)
            ),
        ),
    }
}

/// A claim of this boot marked `removing` (a removal cut short: an unmap's, or a crash orphan's release). Any mapping of
/// its workspace without its map token is a `hard_anomaly` first, before anything is removed. Its map token still
/// mapped: the removal is finished by `resume` (`None` keeps it for the crash orphan's release, once it is checked as
/// the one mapping as claimed). With neither, the removal's end cannot be known: a `hard_anomaly` `removal_unconfirmed`,
/// with its alert, never withdrawn.
pub(crate) fn recover_removing(
    host: &WsHost<'_>,
    held: &Held<'_>,
    claim: &mut Claim,
    life: Lifetime,
    resume: Option<By>,
) -> Result<Outcome, String> {
    let found = inventory(host)?;
    let (tagged, others) = split(&found, claim);
    if let Some(other) = others.first() {
        let seen = other.lifetime();
        return fenced(
            held,
            claim,
            FenceKind::HardAnomaly,
            "foreign_mapping",
            Some(seen),
            &format!(
                "a removal was cut short and {} maps its workspace without its map token",
                device(seen)
            ),
        );
    }
    if tagged.is_empty() {
        return fenced(
            held,
            claim,
            FenceKind::HardAnomaly,
            UNCONFIRMED,
            Some(life),
            "a removal of it was cut short and its end was not seen",
        );
    }
    match (resume, sole(&found, claim, life)) {
        (Some(by), _) => remove(host, held, claim, life, by),
        (None, Ok(())) => Ok(Outcome::Kept(format!(
            "a release of {} was cut short: its release finishes it",
            device(life)
        ))),
        (None, Err(reason)) => fenced(
            held,
            claim,
            FenceKind::HardAnomaly,
            reason,
            Some(life),
            &format!(
                "a release was cut short and {} is not its workspace's one mapping as claimed",
                device(life)
            ),
        ),
    }
}
