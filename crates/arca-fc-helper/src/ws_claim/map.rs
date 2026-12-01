//! `ws-map`: the claim published before the map, the map with a fresh token, the token's one mapping pinned, checked
//! and bound.

use serde_json::json;

use super::claim::{
    Claim, FenceKind, Outcome, claimless, device, fence, fenced, hard_refusal, publish, publish_at,
    read_claim, sole, split, withdraw,
};
use super::host::{Held, boot};
use super::inventory::inventory;
use super::names::{lower_hex, random_token, target_ok};
use super::settle::{other_boot, recover_pending};
use super::{ImageInfo, WsHost};

/// The image's id, its exclusive lock enabled first when it lacks it (and read back).
fn exclusive(host: &WsHost<'_>, image: &str) -> Result<String, String> {
    let locked = |info: &ImageInfo| {
        info.features
            .iter()
            .any(|feature| feature == "exclusive-lock")
    };
    let mut info = host.volumes.info(image)?;
    if !locked(&info) {
        host.volumes.enable_exclusive_lock(image)?;
        let again = host.volumes.info(image)?;
        if again.id != info.id || !locked(&again) {
            return Err(format!(
                "{image}: its exclusive lock is not enabled after enabling it"
            ));
        }
        info = again;
    }
    if lower_hex(&info.id) {
        Ok(info.id)
    } else {
        Err(format!("{image}: rbd names the image id {:?}", info.id))
    }
}

/// What stands before a new map: an existing claim of the workspace, of any incarnation. Withdrawn (and the map goes
/// on) only when it is from another boot or a pending claim of this boot, and the inventory proves nothing of the
/// workspace is mapped; every other claim refuses the map. A hard fence is looked at first.
fn admit(host: &WsHost<'_>, held: &Held<'_>, claim: &mut Claim, now: &str) -> Result<(), String> {
    if let Some(refused) = hard_refusal(claim) {
        return Err(refused);
    }
    let outcome = if claim.boot != now {
        other_boot(host, held, claim)?
    } else if let Some(kind) = claim.kind() {
        return Err(format!(
            "workspace {} is fenced {}: a map is refused",
            claim.svc,
            kind.name()
        ));
    } else if claim.removing.is_some() {
        return Err(format!(
            "workspace {}: an unmap of it was cut short: ws-unmap finishes it first",
            claim.svc
        ));
    } else if let Some(life) = claim.bound() {
        return Err(format!(
            "workspace {} has a live claim: {} maps {} for generation {}",
            claim.svc,
            device(life),
            claim.image,
            claim.generation
        ));
    } else {
        recover_pending(host, held, claim)?
    };
    match outcome {
        Outcome::Withdrawn => Ok(()),
        Outcome::Unmapped(_) => Ok(()),
        Outcome::Fenced(why) | Outcome::Kept(why) => Err(why),
    }
}

/// After the map: the mapping holding the map token, pinned, checked and recorded; or the claim settled as the
/// inventory shows it. A failed map with nothing of the workspace mapped is withdrawn; a failed map whose own mapping
/// is there, alone and as claimed, is a `crash_orphan`; anything of the workspace without the token, two mappings with
/// it, or a mapping not as claimed is a `hard_anomaly`. An inventory that cannot be read leaves the claim pending, for a
/// sweep.
fn bind(
    host: &WsHost<'_>,
    held: &Held<'_>,
    claim: &mut Claim,
    mapped: Result<(), String>,
) -> Result<String, String> {
    let found = inventory(host).map_err(|why| {
        let map = mapped.clone().err().unwrap_or_else(|| "it mapped".to_string());
        format!(
            "workspace {}: {map}; the mappings cannot be read ({why}): the claim stays pending for a sweep",
            claim.svc
        )
    })?;
    let (tagged, others) = split(&found, claim);
    let hard = |claim: &mut Claim, reason: &str, seen, why: &str| {
        Err(fenced(fence(
            held,
            claim,
            FenceKind::HardAnomaly,
            reason,
            seen,
            why,
        )))
    };
    if let Some(other) = others.first() {
        let failed = mapped
            .err()
            .map_or(String::new(), |why| format!("rbd failed ({why}) and "));
        return hard(
            claim,
            "foreign_mapping",
            Some(other.lifetime()),
            &format!(
                "{failed}{} maps its workspace without its map token",
                device(other.lifetime())
            ),
        );
    }
    let mine = match (mapped, tagged.as_slice()) {
        (Err(why), []) => {
            withdraw(held, &claim.svc)?;
            return Err(why);
        }
        (Err(why), [mine]) if mine.as_claimed(claim) => {
            let seen = mine.lifetime();
            return Err(fenced(fence(
                held,
                claim,
                FenceKind::CrashOrphan,
                "map_failed_after_add",
                Some(seen),
                &format!("rbd failed ({why}) after the kernel made {}", device(seen)),
            )));
        }
        (Err(why), [mine, ..]) => {
            let seen = mine.lifetime();
            let reason = sole(&found, claim, seen).err().unwrap_or("token_twice");
            return hard(
                claim,
                reason,
                Some(seen),
                &format!(
                    "rbd failed ({why}) and its mapping is not its workspace's one as claimed"
                ),
            );
        }
        (Ok(()), []) => {
            return hard(
                claim,
                "token_missing",
                None,
                "rbd mapped it but no mapping holds its map token",
            );
        }
        (Ok(()), [mine, ..]) => mine.lifetime(),
    };
    if let Err(reason) = sole(&found, claim, mine) {
        return hard(
            claim,
            reason,
            Some(mine),
            &format!(
                "{} is not its workspace's one mapping as claimed",
                device(mine)
            ),
        );
    }
    let pin = match host.volumes.pin(mine.device) {
        Ok(pin) => pin,
        Err(why) => {
            return hard(
                claim,
                "pin_failed",
                Some(mine),
                &format!("{} cannot be held open: {why}", device(mine)),
            );
        }
    };
    let again = inventory(host).map_err(|why| {
        format!(
            "workspace {}: the mappings cannot be read under the pin ({why}): the claim stays pending for a sweep",
            claim.svc
        )
    })?;
    if pin.diskseq != mine.diskseq || sole(&again, claim, mine).is_err() {
        drop(pin);
        return hard(
            claim,
            "changed_under_pin",
            Some(mine),
            &format!("{} changed while it was held open", device(mine)),
        );
    }
    let mut bound = claim.clone();
    bound.device = Some(mine.device);
    bound.diskseq = Some(mine.diskseq);
    // Failed before the rename: the claim on disk is the pending one. Failed at the folder sync after it: the bound
    // claim is in place, and the next command's sync on taking the lock makes it durable.
    if let Err((renamed, why)) = publish_at(held, &bound) {
        drop(pin);
        return Err(if renamed {
            format!(
                "{why}: its claim is bound to {} all the same: the mapping stands and ws-unmap removes it",
                device(mine)
            )
        } else {
            format!("{why}: the claim stays pending; a sweep settles it")
        });
    }
    drop(pin);
    Ok(json!({
        "device": format!("/dev/rbd{}", mine.device),
        "diskseq": mine.diskseq,
        "image": bound.image,
        "imageId": bound.image_id,
        "generation": bound.generation,
    })
    .to_string())
}

/// Maps workspace `svc`'s volume `image` in `pool` for its `generation` and publishes its claim; answers the device,
/// its disk sequence number, the image, its id and the generation. Never unmaps anything. Before the map, under the
/// host lock: an existing claim is settled or refuses ([`admit`]); one complete inventory must show nothing of the
/// workspace mapped (else a `hard_anomaly` claim records what it shows); then the image's exclusive lock, and no mapping
/// of the image id `rbd` names either.
pub fn ws_map(
    host: &WsHost<'_>,
    svc: &str,
    generation: u64,
    pool: &str,
    image: &str,
) -> Result<String, String> {
    let target = target_ok(svc, pool, image)?;
    let held = host.hold()?;
    let now = boot(host)?;
    match read_claim(&held, &target.svc) {
        Err(unreadable) => return Err(unreadable.why),
        Ok(Some(mut claim)) => admit(host, &held, &mut claim, &now)?,
        Ok(None) => {}
    }
    let found = inventory(host)?;
    if let Some(mapped) = found
        .iter()
        .find(|mapping| mapping.of_workspace(&target.svc, None))
    {
        return Err(fenced(claimless(
            &held,
            &target.svc,
            &now,
            Some(&target.image),
            mapped,
        )));
    }
    let image_id = exclusive(host, &target.image)?;
    if let Some(mapped) = found
        .iter()
        .find(|mapping| mapping.of_workspace(&target.svc, Some(&image_id)))
    {
        return Err(fenced(claimless(
            &held,
            &target.svc,
            &now,
            Some(&target.image),
            mapped,
        )));
    }
    let token = random_token()?;
    let mut claim = Claim {
        svc: target.svc,
        generation,
        image: target.image,
        image_id,
        boot: now,
        map_token: token.clone(),
        device: None,
        diskseq: None,
        removing: None,
        fence: None,
    };
    publish(&held, &claim)?;
    let mapped = host
        .volumes
        .map(&claim.image, &token, held.lock())
        .map_err(|why| why.replace(&token, "<map token>"));
    bind(host, &held, &mut claim, mapped)
}
