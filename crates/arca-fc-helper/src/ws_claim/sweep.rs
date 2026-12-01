//! `ws-sweep`, which settles every claim by the transition table, and `ws-release`, which repairs a `crash_orphan`.

use serde_json::{Value, json};

use super::WsHost;
use super::claim::{Outcome, fence_answer, read_claim};
use super::host::boot;
use super::names::svc_ok;
use super::settle::{check_live, other_boot, recover_pending, recover_removing};
use super::unmap::By;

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

/// Repairs a `crash_orphan` claim. Until its tests come it refuses every release.
pub fn ws_release(
    host: &WsHost<'_>,
    svc: &str,
    _generation: u64,
    _token: &str,
) -> Result<String, String> {
    let _held = host.hold()?;
    Err(format!(
        "workspace {svc}: release refused: it is not that crash_orphan fence"
    ))
}
