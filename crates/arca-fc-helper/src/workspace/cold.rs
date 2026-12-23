//! Privileged half of a cold move of an imported machine.
//!
//! The machine's Arca decides when a round runs, when the guest stops and what
//! the owner approved. This helper reads and writes the disks, and its records
//! alone say which host may boot the guest.
use super::migration::{
    HostVm, SystemClock, Transfer, absent, clear_stale, disk_path, err, read_file, records,
    refresh_floor, remove_durably, require_unfenced, run, workspace_id, write_authorization,
};
use super::records::{MarkFile, arrival};
use super::*;
use arca_fc_migrate::{
    cold::{self, Duplex, Request, Round, Source, Staging},
    handover::Signer,
    host::unix_now,
    transport::{FramedStream, MigrateFrame, MigrationStream as _},
    v2_core::{
        CoreError, Digest32, Keep, LedgerEntry, MigrationId, SourceMark, SourceStore as _,
        TargetLedger as _, Verdict, VmControl as _, VmState, end_trial, resolve_held,
    },
};
use rustix::fs::OFlags;
use std::fs::File;
use std::os::unix::fs::OpenOptionsExt as _;
use tokio::io::{empty, join, sink, stdin, stdout};

/// What this host's Arca admitted, once it had checked the owner's approval.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    peer: String,
    plan: Digest32,
    bytes: u64,
}

fn core(error: impl Into<CoreError>) -> String {
    error.into().to_string()
}

pub(super) fn plan_digest(text: &str) -> Result<Digest32, String> {
    serde_json::from_value(json!(text)).map_err(|_| "expected the SHA-256 of a plan".into())
}

pub(super) fn stage_path(settings: &Settings, id: &str) -> PathBuf {
    local::directory(settings).join(format!(".ws-{id}.cold"))
}

/// A machine that was moved away leaves its old copy here, fenced for good. It may come back.
fn gave_it_away(owner: &DiskOwnership) -> Result<bool, String> {
    Ok(matches!(
        MarkFile::open(&owner.marker)?.load().map_err(core)?,
        Some(SourceMark::Retired(_))
    ))
}

fn require_vacant(settings: &Settings, owner: &DiskOwnership, id: &str) -> Result<(), String> {
    owner.require_local(id)?;
    if gave_it_away(owner)? {
        return match arrival(&owner.marker)? {
            None => Ok(()),
            Some(_) => Err("an earlier move to this host is not over".into()),
        };
    }
    require_unfenced(owner)?;
    if absent(&disk_path(settings, id))? {
        Ok(())
    } else {
        Err("this host already has a disk of this machine".into())
    }
}

pub(super) fn prepare(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    plan: &str,
    bytes: u64,
) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    let (keys, mut ledger) = records(&owner.marker, workspace_id(id)?, peer)?;
    if let Err(error) = refresh_floor(&mut ledger, None) {
        // The other host's clock can still confirm this one when a round starts.
        eprintln!("arca-fc-helper: move ledger: {error}");
    }
    clear_stale(settings, cgroups, id, &owner.marker, &mut ledger, &keys)?;
    require_vacant(settings, &owner, id)?;
    let admission = Admission {
        peer: peer.into(),
        plan: plan_digest(plan)?,
        bytes,
    };
    write_authorization(
        &owner.marker.with_extension("cold"),
        &serde_json::to_string(&admission).map_err(err)?,
    )?;
    Ok(String::new())
}

/// Forget a move to this host that never gave the machine to it.
pub(super) fn discard(settings: &Settings, id: &str) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    if arrival(&owner.marker)?.is_some() {
        return Err("a move has fenced this workspace's disk on the target".into());
    }
    remove_durably(&owner.marker.with_extension("cold"))?;
    if local::private_dir(&local::directory(settings))? {
        remove_durably(&stage_path(settings, id))?;
    }
    Ok(String::new())
}

pub(super) async fn accept(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    request: &Request,
) -> Result<(), String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    let admission: Admission = serde_json::from_slice(
        &fs::read(owner.marker.with_extension("cold"))
            .map_err(|_| "this host's owner has not approved this move")?,
    )
    .map_err(err)?;
    let approved = (admission.peer.as_str(), admission.plan, admission.bytes);
    if request.workspace != workspace_id(id)?
        || (peer, request.plan, request.disk_bytes) != approved
    {
        return Err("the request differs from the machine, host or plan that was approved".into());
    }
    let (keys, mut ledger) = records(&owner.marker, request.workspace, peer)?;
    keys.trust(&request.source_key)?;
    refresh_floor(&mut ledger, Some(request.clock_unix_s)).map_err(err)?;
    let ready_in = ledger.floor().map_err(core)?.saturating_sub(unix_now());
    if ready_in > 0 {
        return Err(format!(
            "this host's move records are new; try again in {ready_in} seconds"
        ));
    }
    clear_stale(settings, cgroups, id, &owner.marker, &mut ledger, &keys)?;
    require_vacant(settings, &owner, id)?;
    local::ensure_directory(settings)?;
    let _transfer = Transfer::begin(owner)?;
    let staging = stage(settings, id, request.disk_bytes)?;
    let mut guest = HostVm::new(settings, cgroups, id);
    guest.arriving = true;
    let signer = Signer {
        key: keys.id(),
        auth: &keys,
        clock: &SystemClock,
    };
    let mut stream = Duplex {
        reader: FramedStream::new(join(stdin(), sink())),
        writer: FramedStream::new(join(empty(), stdout())),
    };
    cold::receive_round(
        &mut stream,
        request,
        staging,
        &mut guest,
        &mut ledger,
        &signer,
    )
    .await
}

/// The copy so far. A new one starts from the disk that the machine left here, if there is one.
fn stage(settings: &Settings, id: &str, bytes: u64) -> Result<Staging, String> {
    let path = stage_path(settings, id);
    let fresh = absent(&path)?;
    let disk = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
        .open(&path)
        .map_err(err)?;
    let old = disk_path(settings, id);
    if !fresh || absent(&old)? {
        return Ok(Staging { disk, base: None });
    }
    let old = read_file(&old)?;
    let cloned = old.metadata().map_err(err)?.len() == bytes
        && rustix::fs::ioctl_ficlone(&disk, &old).is_ok();
    Ok(Staging {
        disk,
        base: (!cloned).then_some(old),
    })
}

/// Give the verified copy its name, so that this host's Arca can boot it. May run again.
pub(super) fn begin(settings: &Settings, id: &str) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    if !matches!(arrival(&owner.marker)?, Some(Some(LedgerEntry::Trying(_)))) {
        return Err("no machine is on trial here under this ID".into());
    }
    let (stage, disk) = (stage_path(settings, id), disk_path(settings, id));
    if !absent(&stage)? {
        fs::rename(&stage, &disk).map_err(err)?;
        File::open(local::directory(settings))
            .and_then(|dir| dir.sync_all())
            .map_err(err)?;
    }
    if absent(&disk)? {
        return Err("the disk of the machine on trial is missing".into());
    }
    let mut mark = MarkFile::open(&owner.marker)?;
    if let Some(retired @ SourceMark::Retired(_)) = mark.load().map_err(core)? {
        // The copy that this mark fenced is gone, and the trial's own fence is in place.
        mark.cas(Some(&retired), None).map_err(core)?;
    }
    remove_durably(&owner.marker.with_extension("cold"))?;
    Ok(String::new())
}

/// End the trial or apply the owner's answer. The source learns it when it asks.
pub(super) fn decide(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    word: &str,
) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    let workspace = workspace_id(id)?;
    let (keys, mut ledger) = records(&owner.marker, workspace, peer)?;
    let fence = ledger.dest_fence(&workspace).map_err(core)?;
    let id_of_move = fence.ok_or("no move to this host is open")?.migration_id;
    let mut guest = HostVm::new(settings, cgroups, id);
    guest.arriving = true;
    match word {
        "runs" | "never-served" | "undecided" => {
            let verdict = match word {
                "runs" => Verdict::Runs,
                "undecided" => Verdict::Undecided,
                _ => Verdict::NeverServed,
            };
            end_trial(&mut ledger, &mut guest, &keys, &id_of_move, verdict)
        }
        "keep-target" => resolve_held(&mut ledger, &mut guest, &keys, &id_of_move, Keep::Target),
        "keep-source" => resolve_held(&mut ledger, &mut guest, &keys, &id_of_move, Keep::Source),
        _ => return Err("unknown end of a trial".into()),
    }
    .map(|_| String::new())
    .map_err(err)
}

async fn send_round(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    plan: &str,
    last: bool,
) -> Result<Round, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    require_unfenced(&owner)?;
    if owner.owner()?.is_some() {
        return Err("only a machine whose disk is a local file can move".into());
    }
    let workspace = workspace_id(id)?;
    let disk = read_file(&disk_path(settings, id))
        .map_err(|_| "this host has no local disk of this machine")?;
    let marker = owner.marker.clone();
    // While the guest runs, its owner may still stop or restart it. The last round holds the disk.
    let _transfer = last.then(|| Transfer::begin(owner)).transpose()?;
    let (keys, _) = records(&marker, workspace, peer)?;
    let mut attempt = [0; 16];
    getrandom::fill(&mut attempt).map_err(err)?;
    let source = Source {
        disk: &disk,
        request: Request {
            workspace,
            migration_id: MigrationId(attempt),
            source_key: keys.id(),
            plan: plan_digest(plan)?,
            clock_unix_s: unix_now(),
            disk_bytes: disk.metadata().map_err(err)?.len(),
            last,
        },
        trust: &|key| keys.trust(key),
    };
    let signer = Signer {
        key: keys.id(),
        auth: &keys,
        clock: &SystemClock,
    };
    let mut stream = FramedStream::new(join(stdin(), stdout()));
    let mut mark = MarkFile::open(&marker)?;
    let mut guest = HostVm::new(settings, cgroups, id);
    cold::send_round(&mut stream, source, &mut guest, &mut mark, &signer).await
}

pub(super) fn send(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    plan: &str,
    last: bool,
) -> Result<String, String> {
    run(async {
        let result = send_round(settings, cgroups, id, peer, plan, last).await;
        FramedStream::new(join(empty(), stdout()))
            .send(MigrateFrame::ColdResult { result })
            .await
            .map_err(err)?;
        Ok(String::new())
    })
}

/// What this host's records and disks say about the machine. Changes nothing.
pub(super) fn status(settings: &Settings, cgroups: &Path, id: &str) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    let mark = MarkFile::open(&owner.marker)?.load().map_err(core)?;
    let held = arrival(&owner.marker)?;
    let word = |value: serde_json::Result<serde_json::Value>| match value {
        Ok(serde_json::Value::Object(map)) => map.keys().next().cloned(),
        _ => None,
    };
    let size = |path: PathBuf| match fs::metadata(path) {
        Ok(meta) => Ok(Some((meta.len(), meta.blocks() * 512))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(err(error)),
    };
    let disk = size(disk_path(settings, id))?;
    let stage = size(stage_path(settings, id))?;
    let room = rustix::fs::statvfs(&settings.store).map_err(err)?;
    let guest = match HostVm::new(settings, cgroups, id).state() {
        Ok(VmState::Running) => "running",
        Ok(VmState::Paused) => "paused",
        Ok(VmState::Stopped) => "stopped",
        Err(_) => "unknown",
    };
    Ok(json!({
        "guest": guest,
        "mark": mark.and_then(|mark| word(serde_json::to_value(mark))),
        "arrival": held.map(|entry| {
            entry.and_then(|entry| word(serde_json::to_value(entry))).unwrap_or("admitted".into())
        }),
        "bytes": disk.map(|(bytes, _)| bytes),
        "usedBytes": disk.map(|(_, used)| used),
        "stagedBytes": stage.map(|(_, used)| used),
        "freeBytes": room.f_bavail * room.f_frsize,
    })
    .to_string())
}
