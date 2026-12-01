//! `ws-sweep`, which settles every claim by the transition table, and `ws-release`, which repairs a `crash_orphan`.

use serde_json::{Value, json};

use super::WsHost;
use super::claim::{
    FenceKind, Outcome, device, fence, fence_answer, fenced, read_claim, split, withdraw,
};
use super::host::boot;
use super::inventory::inventory;
use super::names::{svc_ok, token_ok};
use super::settle::{check_live, other_boot, recover_pending, recover_removing};
use super::unmap::{By, remove};

/// Settles every claim a crash or a reboot left, each by the transition table ([module docs](super)): a pending claim
/// of this boot withdrawn or fenced, a cut-short unmap's removal finished or fenced, a claim of another boot withdrawn
/// when nothing of it is mapped, every other claim checked against the inventory and kept or fenced. A `hard_anomaly`
/// is kept as it is; a mapping no claim names is never touched. The answer lists what was settled and every fence, with
/// its token and its alert. Any error (an inventory that cannot be read, a fence or a withdrawal that cannot be made
/// durable) is the answer: never a list that would hide it.
pub fn ws_sweep(host: &WsHost<'_>) -> Result<String, String> {
    let held = host.hold()?;
    let now = boot(host)?;
    let mut names = Vec::new();
    let mut dir =
        rustix::fs::Dir::read_from(&held.claims).map_err(|error| format!("the claims: {error}"))?;
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|error| format!("the claims: {error}"))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    let (mut swept, mut fenced_list) = (Vec::new(), Vec::new());
    // A `.part` file a crash left is no claim: the claim it would have replaced stands.
    for svc in names.iter().filter_map(|name| name.strip_suffix(".json")) {
        if svc_ok(svc).is_err() {
            fenced_list.push(json!({ "svc": svc, "kind": "unreadable", "handle": null, "why": "not a workspace's claim" }));
            continue;
        }
        let mut claim = match read_claim(&held, svc) {
            Ok(Some(claim)) => claim,
            Ok(None) => continue,
            Err(unreadable) => {
                fenced_list.push(json!({
                    "svc": svc, "kind": "unreadable", "handle": unreadable.handle, "why": unreadable.why,
                }));
                continue;
            }
        };
        let outcome = if claim.hard() {
            Outcome::Kept(String::new())
        } else if claim.boot != now {
            other_boot(host, &held, &mut claim)?
        } else if let Some(life) = claim.removing {
            // An unmap's removal is resumed here; a crash orphan's only by its release.
            let resume = claim.fence.is_none().then_some(By::Unmap);
            recover_removing(host, &held, &mut claim, life, resume)?
        } else if claim.bound().is_some() || claim.fence.is_some() {
            check_live(host, &held, &mut claim)?
        } else {
            recover_pending(host, &held, &mut claim)?
        };
        match outcome {
            Outcome::Unmapped(id) => {
                swept.push(json!({ "svc": svc, "unmapped": format!("/dev/rbd{id}") }));
            }
            Outcome::Withdrawn => swept.push(json!({ "svc": svc, "unmapped": null })),
            Outcome::Fenced(why) => fenced_list.push(json!({
                "svc": svc, "fence": fence_answer(&claim), "why": why,
            })),
            Outcome::Kept(_) if claim.fence.is_some() => fenced_list.push(json!({
                "svc": svc, "fence": fence_answer(&claim), "why": Value::Null,
            })),
            Outcome::Kept(_) => {}
        }
    }
    Ok(json!({ "swept": swept, "fenced": fenced_list }).to_string())
}

/// Repairs a `crash_orphan` claim, for the caller that knows no guest uses its workspace: refused unless the claim is
/// that fence, of this boot, of `generation`, and `token` is the fence's. Any mapping of the workspace without the map
/// token is a `hard_anomaly` first, before anything is removed. The map token still mapped at the lifetime the fence
/// saw, as the workspace's one mapping, is removed ([`remove`]); with neither the token nor the workspace mapped, the
/// claim is withdrawn; the token elsewhere is a `hard_anomaly`. A release cut short is resumed or fenced
/// ([`recover_removing`]).
pub fn ws_release(
    host: &WsHost<'_>,
    svc: &str,
    generation: u64,
    token: &str,
) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let token = token_ok(token)?;
    let held = host.hold()?;
    let now = boot(host)?;
    let mut claim = match read_claim(&held, &svc) {
        Err(unreadable) => return Err(unreadable.why),
        Ok(None) => return Err(format!("workspace {svc} has no claim to release")),
        Ok(Some(claim)) => claim,
    };
    let refused = |why: &str| Err(format!("workspace {svc}: release refused: {why}"));
    let Some(fence_seen) = claim
        .fence
        .as_ref()
        .filter(|fence| fence.kind == FenceKind::CrashOrphan && fence.token == token)
        .and_then(|fence| fence.seen)
    else {
        return refused("it is not that crash_orphan fence");
    };
    if claim.boot != now {
        return refused("its claim is from another boot: a sweep settles it");
    }
    if claim.generation != generation {
        return refused("another generation");
    }
    let outcome = if let Some(life) = claim.removing {
        recover_removing(host, &held, &mut claim, life, Some(By::Release))?
    } else {
        let found = inventory(host)?;
        let (tagged, others) = split(&found, &claim);
        if let Some(other) = others.first() {
            let seen = other.lifetime();
            return Err(fenced(fence(
                &held,
                &mut claim,
                FenceKind::HardAnomaly,
                "foreign_mapping",
                Some(seen),
                &format!("{} maps its workspace without its map token", device(seen)),
            )));
        }
        match tagged.as_slice() {
            [] => {
                withdraw(&held, &svc)?;
                Outcome::Withdrawn
            }
            [mine] if mine.lifetime() == fence_seen => {
                remove(host, &held, &mut claim, fence_seen, By::Release)?
            }
            [mine, rest @ ..] => {
                let seen = mine.lifetime();
                return Err(fenced(fence(
                    &held,
                    &mut claim,
                    FenceKind::HardAnomaly,
                    if rest.is_empty() {
                        "wrong_lifetime"
                    } else {
                        "token_twice"
                    },
                    Some(seen),
                    &format!(
                        "its map token is at {}, not only where the fence saw it",
                        device(seen)
                    ),
                )));
            }
        }
    };
    let unmapped = match outcome {
        Outcome::Unmapped(id) => Some(format!("/dev/rbd{id}")),
        Outcome::Withdrawn => None,
        Outcome::Fenced(why) | Outcome::Kept(why) => return Err(why),
    };
    Ok(json!({ "released": svc, "unmapped": unmapped }).to_string())
}
