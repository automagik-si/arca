//! Settling a claim against one fresh inventory: the cells of the transition table ([module docs](super)).

use super::WsHost;
use super::claim::{Claim, FenceKind, Lifetime, Outcome, device, fence, sole, split, withdraw};
use super::host::Held;
use super::inventory::inventory;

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
/// nothing of the workspace is mapped now. A mapping of the workspace now is not the claim's: a `hard_anomaly`.
pub(crate) fn other_boot(
    host: &WsHost<'_>,
    held: &Held<'_>,
    claim: &mut Claim,
) -> Result<Outcome, String> {
    let found = inventory(host)?;
    let (tagged, others) = split(&found, claim);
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
