//! `ws-state`, the answer a deletion is gated on, and `ws-forget`, the operator's repair of a `hard_anomaly`.

use serde_json::{Value, json};

use super::claim::{
    Claim, FenceKind, claimless, device, fence, fence_answer, read_claim, withdraw,
};
use super::host::boot;
use super::inventory::{Mapping, inventory};
use super::names::{svc_ok, target_ok, token_ok};
use super::{WS_POOL, WsHost};

/// What `ws-state` looks for: the pool (default namespace), the family's names, the claim's image id and map token.
fn covers(svc: &str, claim: Option<&Claim>) -> Value {
    json!({
        "pool": WS_POOL,
        "poolNs": "",
        "family": [
            format!("custom_<project>_ws-{svc}-<incarnation>.block"),
            format!("custom_<project>_ws-{svc}.block"),
        ],
        "imageId": claim.map(|claim| claim.image_id.clone()),
        "mapToken": claim.is_some(),
    })
}

/// Workspace `target`'s state, for the caller that may delete its volume only on `absent`. In order: the host lock,
/// taken first and held throughout (the state folder made and synced when missing: this command is not read-only); one
/// complete, reconciled inventory; the service's claim, of any incarnation. It changes one thing only: a mapping of the
/// workspace without the claim's map token (beside a claim that is not `hard_anomaly`), or of its family with no claim,
/// is recorded as a `hard_anomaly`, so it outlasts the mapping until an operator's `ws-forget`; if it cannot be
/// recorded durably, the answer is an error.
///
/// The answer always names the target (`svc`, `pool`, `poolNs`, `image`), what was looked for (`covers`), the `state`,
/// the claim's fields (`image`, `imageId`, `generation`, `boot`, the proven `bound` lifetime, the lifetime a removal
/// under way is `removing`, the `fence` with its token and alert; all `null` without a readable claim), the `handle` of
/// an unreadable claim, and every mapping of the target, the family, the claim's image id or its map token (`mapped`).
/// Never the map token. `absent` only with no claim file of the service, the inventory read whole, and no such mapping;
/// an inventory or state folder that cannot be read is an error, never `absent`.
pub fn ws_state(host: &WsHost<'_>, svc: &str, pool: &str, image: &str) -> Result<String, String> {
    let target = target_ok(svc, pool, image)?;
    let svc = target.svc.as_str();
    let held = host.hold()?;
    let found = inventory(host)?;
    let mut claim = read_claim(&held, svc);
    let untagged: Option<&Mapping> = match &claim {
        Ok(None) => found.iter().find(|mapping| mapping.of_workspace(svc, None)),
        Ok(Some(claim)) if !claim.hard() => found.iter().find(|mapping| {
            !mapping.holds(&claim.map_token) && mapping.of_workspace(svc, Some(&claim.image_id))
        }),
        _ => None,
    };
    if let Some(seen) = untagged {
        match &mut claim {
            Ok(Some(claim)) => {
                let life = seen.lifetime();
                fence(
                    &held,
                    claim,
                    FenceKind::HardAnomaly,
                    "foreign_mapping",
                    Some(life),
                    &format!("{} maps its workspace without its map token", device(life)),
                )?;
            }
            _ => {
                claimless(&held, svc, &boot(host)?, Some(&target.image), seen)?;
                claim = read_claim(&held, svc);
            }
        }
    }
    let mapped = |claim: Option<&Claim>| -> Vec<Value> {
        found
            .iter()
            // The target is in the family: every mapping of it is here.
            .filter(|mapping| {
                mapping.of_workspace(svc, claim.map(|claim| claim.image_id.as_str()))
                    || claim.is_some_and(|claim| mapping.holds(&claim.map_token))
            })
            .map(|mapping| {
                json!({
                    "device": format!("/dev/rbd{}", mapping.id),
                    "diskseq": mapping.diskseq,
                    "pool": mapping.pool,
                    "poolNs": mapping.namespace,
                    "image": mapping.image,
                    "imageId": mapping.image_id,
                    "ro": mapping.ro,
                    "claimed": claim.is_some_and(|claim| mapping.holds(&claim.map_token)),
                })
            })
            .collect()
    };
    let target_answer = json!({
        "svc": svc, "pool": target.pool, "poolNs": "", "image": target.image,
    });
    let answer = match claim {
        Err(unreadable) => json!({
            "target": target_answer, "covers": covers(svc, None), "state": "unreadable",
            "image": null, "imageId": null, "generation": null, "boot": null, "bound": null, "removing": null,
            "fence": null, "handle": unreadable.handle, "mapped": mapped(None),
        }),
        Ok(None) => {
            let mapped = mapped(None);
            json!({
                "target": target_answer, "covers": covers(svc, None),
                "state": if mapped.is_empty() { "absent" } else { "anomaly" },
                "image": null, "imageId": null, "generation": null, "boot": null, "bound": null,
                "removing": null, "fence": null, "handle": null, "mapped": mapped,
            })
        }
        Ok(Some(claim)) => {
            let mapped = mapped(Some(&claim));
            let untagged = mapped.iter().any(|mapping| mapping["claimed"] == false);
            let state = match claim.kind() {
                Some(FenceKind::HardAnomaly) => "anomaly",
                _ if untagged => "anomaly",
                Some(_) => "fenced",
                None => "claimed",
            };
            json!({
                "target": target_answer, "covers": covers(svc, Some(&claim)), "state": state,
                "image": claim.image, "imageId": claim.image_id, "generation": claim.generation,
                "boot": claim.boot, "bound": claim.bound(), "removing": claim.removing,
                "fence": fence_answer(&claim), "handle": null, "mapped": mapped,
            })
        }
    };
    Ok(answer.to_string())
}

/// An operator's repair of a `hard_anomaly` claim, or of a claim file that cannot be read: `token` is the fence's
/// token, or the unreadable file's handle that `ws-state` answers. Withdrawn only when no mapping of the workspace (its
/// family, the claim's image id or its map token) is on the host now. Never unmaps.
pub fn ws_forget(host: &WsHost<'_>, svc: &str, token: &str) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let token = token_ok(token)?;
    let held = host.hold()?;
    let refused = |why: &str| Err(format!("workspace {svc}: forget refused: {why}"));
    let claim = match read_claim(&held, &svc) {
        Ok(None) => return refused("no claim"),
        Ok(Some(claim)) => Some(claim),
        Err(unreadable) if unreadable.handle.as_deref() == Some(token.as_str()) => None,
        Err(unreadable) => return Err(unreadable.why),
    };
    if let Some(claim) = &claim
        && !claim
            .fence
            .as_ref()
            .is_some_and(|fence| fence.kind == FenceKind::HardAnomaly && fence.token == token)
    {
        return refused("it is not that hard_anomaly fence");
    }
    let found = inventory(host)?;
    let mapped = found.iter().find(|mapping| match &claim {
        Some(claim) => {
            mapping.holds(&claim.map_token) || mapping.of_workspace(&svc, Some(&claim.image_id))
        }
        None => mapping.of_workspace(&svc, None),
    });
    if let Some(mapped) = mapped {
        return refused(&format!(
            "{} still maps its workspace",
            device(mapped.lifetime())
        ));
    }
    withdraw(&held, &svc)?;
    Ok(json!({ "forgotten": svc }).to_string())
}
