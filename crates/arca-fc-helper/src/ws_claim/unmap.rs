//! `ws-unmap`, and the removal it shares with `ws-release` and a resumed removal.

use serde_json::json;

use super::claim::{
    Claim, FenceKind, Lifetime, Outcome, UNCONFIRMED, claimless, device, fence, fenced,
    hard_refusal, read_claim, sole, split, withdraw,
};
use super::host::{Held, boot};
use super::inventory::inventory;
use super::names::svc_ok;
use super::settle::{other_boot, recover_pending};
use super::{Drained, Refusal, WsHost};

/// Who asked for a removal: `ws-unmap` (a refusal for a held device is `in_use`, which it retries) or `ws-release`
/// (the claim stays a `crash_orphan`, which a later release retries).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum By {
    Unmap,
    Release,
}

/// Removes lifetime `life`, the claim's, and withdraws the claim. In order: one complete inventory must show it as its
/// workspace's only mapping, holding the map token (else `hard_anomaly`, nothing written to the kernel); the kernel's
/// events are listened to; the claim is marked `removing` (an `in_use` fence gives way to the mark); the device is held
/// open and the mapping checked again under it, then closed; the number is written to the kernel's remove file. After:
/// no mapping holds the token, the lifetime and every mapping of the workspace are gone, and the kernel's `remove` event
/// for that lifetime came, with no `remove` of that number for another. A lost or missing event is a `hard_anomaly`
/// (`removal_unconfirmed`, with its alert); anything else unexpected is a `hard_anomaly` too.
pub(crate) fn remove(
    host: &WsHost<'_>,
    held: &Held<'_>,
    claim: &mut Claim,
    life: Lifetime,
    by: By,
) -> Result<Outcome, String> {
    let hard = |claim: &mut Claim, reason: &str, why: String| {
        fence(
            held,
            claim,
            FenceKind::HardAnomaly,
            reason,
            Some(life),
            &why,
        )
        .map(Outcome::Fenced)
    };
    let found = inventory(host)?;
    if let Err(reason) = sole(&found, claim, life) {
        return hard(
            claim,
            reason,
            format!(
                "{} is not its workspace's one mapping as claimed: nothing removed",
                device(life)
            ),
        );
    }
    let mut watch = host.volumes.watch()?;
    if claim.kind() == Some(FenceKind::InUse) {
        claim.fence = None;
    }
    claim.removing = Some(life);
    super::claim::publish(held, claim)?;
    let pin = match host.volumes.pin(life.device) {
        Ok(pin) => pin,
        Err(why) => {
            return hard(
                claim,
                "pin_failed",
                format!(
                    "{} cannot be held open ({why}): nothing removed",
                    device(life)
                ),
            );
        }
    };
    let again = inventory(host)?;
    if pin.diskseq != life.diskseq || sole(&again, claim, life).is_err() {
        drop(pin);
        return hard(
            claim,
            "changed_under_pin",
            format!(
                "{} changed while it was held open: nothing removed",
                device(life)
            ),
        );
    }
    drop(pin);
    match host.volumes.remove(life.device) {
        Ok(()) => {}
        Err(Refusal::Busy) => {
            let report = host.volumes.busy_report(life.device);
            let why = format!(
                "the kernel refused to remove {}: it is in use; {report}",
                device(life)
            );
            claim.removing = None;
            return match by {
                By::Unmap => fence(
                    held,
                    claim,
                    FenceKind::InUse,
                    "busy",
                    Some(life),
                    &format!("{why}; ws-unmap retries"),
                )
                .map(Outcome::Fenced),
                By::Release => {
                    super::claim::publish(held, claim)?;
                    Ok(Outcome::Kept(format!(
                        "workspace {}: {why}; it stays a crash_orphan for a later ws-release",
                        claim.svc
                    )))
                }
            };
        }
        Err(Refusal::Gone) => {
            return hard(
                claim,
                "removed_by_other",
                format!("{} was gone when its removal was written", device(life)),
            );
        }
        Err(Refusal::InProgress) => {
            return hard(
                claim,
                "remove_in_progress",
                format!("another removal of {} is under way", device(life)),
            );
        }
        Err(Refusal::Failed(why)) => {
            return hard(
                claim,
                "remove_failed",
                format!("the removal of {} failed: {why}", device(life)),
            );
        }
    }
    let after = inventory(host).map_err(|why| {
        format!(
            "workspace {}: the kernel was asked to remove {} but the mappings cannot be read ({why}): its claim keeps \
             its removing mark",
            claim.svc,
            device(life)
        )
    })?;
    let drained = watch.drain().unwrap_or(Drained {
        removes: Vec::new(),
        overflow: true,
    });
    let (tagged, others) = split(&after, claim);
    let left = others
        .first()
        .or(tagged.first())
        .copied()
        .or(after.iter().find(|mapping| mapping.lifetime() == life));
    if let Some(left) = left {
        let seen = left.lifetime();
        let reason = if left.holds(&claim.map_token) || seen == life {
            "still_mapped"
        } else {
            "foreign_mapping"
        };
        return hard(
            claim,
            reason,
            format!(
                "after the removal of {}, {} still maps its workspace",
                device(life),
                device(seen)
            ),
        );
    }
    let at_number: Vec<Option<u64>> = drained
        .removes
        .iter()
        .filter(|(number, _)| *number == life.device)
        .map(|(_, diskseq)| *diskseq)
        .collect();
    if at_number
        .iter()
        .any(|diskseq| *diskseq != Some(life.diskseq))
    {
        return hard(
            claim,
            "remove_of_other_lifetime",
            format!(
                "the kernel removed another lifetime at /dev/rbd{} around the removal of {}",
                life.device,
                device(life)
            ),
        );
    }
    if drained.overflow || at_number.is_empty() {
        let lost = if drained.overflow {
            "the kernel's event socket lost events"
        } else {
            "the kernel's event for it was not seen"
        };
        return hard(
            claim,
            UNCONFIRMED,
            format!("{} is gone but {lost}", device(life)),
        );
    }
    withdraw(held, &claim.svc)?;
    Ok(Outcome::Unmapped(life.device))
}

/// Unmaps workspace `svc`'s mapping once nothing holds it, and withdraws its claim ([`remove`]); answers the device
/// unmapped, if any. No claim and nothing of the workspace mapped: nothing is removed or written.
pub fn ws_unmap(host: &WsHost<'_>, svc: &str) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let held = host.hold()?;
    let now = boot(host)?;
    let mut claim = match read_claim(&held, &svc) {
        Err(unreadable) => return Err(unreadable.why),
        Ok(Some(claim)) => claim,
        Ok(None) => {
            let found = inventory(host)?;
            return match found
                .iter()
                .find(|mapping| mapping.of_workspace(&svc, None))
            {
                Some(mapped) => Err(fenced(claimless(&held, &svc, &now, None, mapped))),
                None => Ok(json!({ "unmapped": null }).to_string()),
            };
        }
    };
    if let Some(refused) = hard_refusal(&claim) {
        return Err(refused);
    }
    let outcome = if claim.boot != now {
        other_boot(host, &held, &mut claim)?
    } else if claim.kind() == Some(FenceKind::CrashOrphan) {
        return Err(format!(
            "workspace {svc} is fenced crash_orphan: only ws-release repairs it"
        ));
    } else if claim.removing.is_some() {
        // Finishing a removal cut short comes with its own tests: until then it is refused.
        return Err(format!(
            "workspace {svc}: a removal of it was cut short: refused"
        ));
    } else if let Some(life) = claim.bound() {
        remove(host, &held, &mut claim, life, By::Unmap)?
    } else {
        recover_pending(host, &held, &mut claim)?
    };
    match outcome {
        Outcome::Unmapped(id) => Ok(json!({ "unmapped": format!("/dev/rbd{id}") }).to_string()),
        Outcome::Withdrawn => Ok(json!({ "unmapped": null }).to_string()),
        Outcome::Fenced(why) | Outcome::Kept(why) => Err(why),
    }
}
