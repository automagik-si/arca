//! Privileged host operations for moving a running guest over the helper's pipes.
//!
//! The unprivileged process that connects both hosts only relays bytes. What
//! decides who owns the guest is signed by one helper and checked by the other.
use super::records::{Keys, Ledger, MarkFile, arrival, arrival_owns_disk};
use super::*;
use arca_fc_migrate::{
    handover::{self, Arrival, Guest, Signer},
    host::{HostFacts, Tsc, unix_now},
    hot_snapshot::{self, Firecracker, MEMORY_FILE, Request, STATE_FILE, SourceState},
    transport::{FramedStream, MigrateFrame, MigrationStream, NoProof},
    v2_core::{
        Certificate, Clock, CoreError, Digest32, LedgerEntry, MigrationId, SourceMark, SourceStore,
        StoreError, TargetLedger, VmControl, VmError, VmState, WorkspaceId, gc_aborted,
        init_or_restore_floor, is_disk_deletable, release_orphan_fence, repair_floor,
        withdraw_admission,
    },
};
use rustix::fs::{Mode, OFlags};
use std::fs::File;
use std::os::unix::fs::OpenOptionsExt as _;

pub(super) type Pipes = FramedStream<tokio::io::Join<tokio::io::Stdin, tokio::io::Stdout>>;

pub(super) fn pipes() -> Pipes {
    FramedStream::new(tokio::io::join(tokio::io::stdin(), tokio::io::stdout()))
}

pub(super) fn run<T>(
    work: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(err)?;
    let result = runtime.block_on(work);
    // An incomplete peer request may leave a blocking stdin read pending.
    runtime.shutdown_background();
    result
}

pub(super) fn valid_peer(peer: &str) -> bool {
    peer.len() == 64
        && peer
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn err(error: impl std::fmt::Display) -> String {
    error.to_string()
}

pub(super) fn absent(path: &Path) -> Result<bool, String> {
    match path.symlink_metadata() {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(err(error)),
    }
}

pub(super) fn read_file(path: &Path) -> Result<File, String> {
    let file = File::from(
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(err)?,
    );
    if !file.metadata().map_err(err)?.is_file() {
        return Err("migration requires a regular file".into());
    }
    Ok(file)
}

fn new_file(path: &Path) -> Result<File, String> {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(err)
}

// The authorization stages through <id>.tmp like the records of this ID. Only
// the ownership guard or its successor Transfer may reap that file.
pub(super) fn write_authorization(path: &Path, contents: &str) -> Result<(), String> {
    remove_file(&path.with_extension("tmp"))?;
    write_durable_mark(path, contents).map_err(err)
}

fn remove_file(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(err(error)),
        _ => Ok(()),
    }
}

pub(super) fn remove_durably(path: &Path) -> Result<(), String> {
    remove_file(path)?;
    File::open(path.parent().expect("record directory"))
        .and_then(|dir| dir.sync_all())
        .map_err(err)
}

/// Refuse every use of a disk that a move holds, on either side.
pub(super) fn require_unfenced(owner: &DiskOwnership) -> Result<(), String> {
    if !absent(&owner.marker.with_extension("moved"))? {
        return Err("a move has fenced this workspace's disk on the source".into());
    }
    if arrival_owns_disk(&owner.marker)?.is_some() {
        return Err("a move has fenced this workspace's disk on the target".into());
    }
    Ok(())
}

/// The target may boot a disk it owns for good. The guest's memory is gone
/// after a power loss, but the source can no longer get the guest back.
pub(super) fn require_bootable(owner: &DiskOwnership) -> Result<(), String> {
    if absent(&owner.marker.with_extension("moved"))?
        && arrival_owns_disk(&owner.marker)? == Some(true)
    {
        return Ok(());
    }
    require_unfenced(owner)
}

const IN_PROGRESS: &str = "workspace migration in progress";

// Under the shard, hand exclusion for this ID to a dedicated flock. Every
// ownership admission probes it without waiting. Never reacquire the shard
// under a jail or disk lock, even to change a marker or roll back a transfer.
pub(super) fn check_transfer(marker: &Path) -> Result<(), String> {
    let path = marker.with_extension("transfer");
    if !absent(&path)? {
        let previous = read_file(&path)?;
        // A program that another thread starts holds every open lock until its exec.
        let mut tries = 20;
        while previous.try_lock().is_err() {
            tries -= 1;
            if tries == 0 {
                return Err(IN_PROGRESS.into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        // Also reaps the lock file left by a crashed helper.
        fs::remove_file(path).map_err(err)?;
    }
    Ok(())
}

pub(super) struct Transfer {
    marker: PathBuf,
    _lock: File,
}

impl Transfer {
    pub(super) fn begin(owner: DiskOwnership) -> Result<Self, String> {
        let lock = new_file(&owner.marker.with_extension("transfer"))?;
        lock.try_lock().map_err(err)?;
        Ok(Self {
            marker: owner.marker,
            _lock: lock,
        })
    }
}

// Only successful, durable removal of a retired disk permits reuse of the ID.
// Clean alone retains the disk and therefore must retain the interlock too.
pub(super) fn remove_local(
    owner: &DiskOwnership,
    remove: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if arrival_owns_disk(&owner.marker)?.is_some() {
        return Err("settle the move to this host before removing its disk".into());
    }
    let mut store = MarkFile::open(&owner.marker)?;
    let Some(mark) = store.load().map_err(CoreError::from).map_err(err)? else {
        return remove();
    };
    if !is_disk_deletable(&mark) {
        return Err("settle the move from this host before removing its disk".into());
    }
    remove()?;
    store
        .cas(Some(&mark), None)
        .map_err(CoreError::from)
        .map_err(err)
}

/// After the guest moved: remove the stopped copy it left on this host.
pub(super) fn finish(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    sys_block: &Path,
) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    let mark = MarkFile::open(&owner.marker)?
        .load()
        .map_err(CoreError::from)
        .map_err(err)?;
    if !matches!(mark, Some(SourceMark::Retired(_))) {
        return Err("this host holds no copy that a finished move left behind".into());
    }
    clean_jail(settings, cgroups, id, |group| fs::remove_dir(group))?;
    remove_local(&owner, || local::remove(settings, id, sys_block))?;
    serial::remove(settings, id)?;
    Ok(String::new())
}

/// What an operator does next on this host about a move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Next {
    Nothing,
    Wait,
    /// Start the guest on this host, from its disk.
    Start,
    /// Settle on this host, which gave the guest away or tried to.
    Settle,
    SettleOnSource,
    Finish,
    /// The owner chooses between two disks.
    Choose,
}

/// Say what this host's records allow, and what to do. Changes nothing.
pub(super) fn status(settings: &Settings, cgroups: &Path, id: &str) -> Result<String, String> {
    let guest = HostVm::new(settings, cgroups, id).state();
    let (next, message) = match DiskOwnership::lock(settings, id) {
        Err(error) if error == IN_PROGRESS => (
            Next::Wait,
            "a move of this guest is running; ask again when it has ended",
        ),
        Err(error) => return Err(error),
        Ok(owner) => decide(settings, id, &owner, guest)?,
    };
    let guest = match guest {
        Ok(VmState::Running) => "running",
        Ok(VmState::Paused) => "paused",
        Ok(VmState::Stopped) => "stopped",
        Err(_) => "unknown",
    };
    Ok(json!({"guest": guest, "next": next, "message": message}).to_string())
}

fn decide(
    settings: &Settings,
    id: &str,
    owner: &DiskOwnership,
    guest: Result<VmState, VmError>,
) -> Result<(Next, &'static str), String> {
    let mark = MarkFile::open(&owner.marker)?.load();
    let stopped = guest == Ok(VmState::Stopped);
    let running = guest == Ok(VmState::Running);
    Ok(match mark.map_err(CoreError::from).map_err(err)? {
        Some(SourceMark::Activated(_) | SourceMark::Quarantined { .. }) => (
            Next::Settle,
            "the other host was allowed to start the guest and its answer is missing; bring that host back if it is down, then settle the move here, and start the guest nowhere before that",
        ),
        Some(SourceMark::RollbackVerified(_)) => (
            Next::Settle,
            "the other host gave the guest back; settle the move here to finish that",
        ),
        Some(SourceMark::Retired(_)) if stopped => (
            Next::Finish,
            "the guest belongs to the other host; look at it there, then finish the move here, which deletes the old copy",
        ),
        Some(SourceMark::Retired(_)) => (
            Next::Settle,
            "the guest belongs to the other host; settle the move here to stop the old copy",
        ),
        None => match arrival_owns_disk(&owner.marker)? {
            Some(true) if stopped => (
                Next::Start,
                "this host owns the guest and it does not run; start it here from its disk, then settle the move on the source",
            ),
            Some(true) => (
                Next::SettleOnSource,
                "this host owns the guest; settle the move on the source, which still waits for the answer",
            ),
            Some(false) if matches!(arrival(&owner.marker)?, Some(Some(LedgerEntry::Held(_)))) => (
                Next::Choose,
                "the guest ran here, may have done work and is stopped on both hosts; its owner chooses which disk to keep",
            ),
            Some(false) => (
                Next::Nothing,
                "a move to this host did not finish and the guest is not here; the source says whether to settle it, and a new move clears what is left",
            ),
            None if guest == Ok(VmState::Paused) => (
                Next::Settle,
                "the guest is paused and was not given away; settle the move here to resume it",
            ),
            None if running => (Next::Nothing, "the guest runs here and no move is open"),
            None if stopped && !absent(&disk_path(settings, id))? => (
                Next::Start,
                "the guest is stopped, no move is open, and it may start here",
            ),
            None if stopped => (Next::Nothing, "this host has no local disk of the guest"),
            None => (
                Next::Wait,
                "Firecracker does not say whether the guest runs; ask again",
            ),
        },
    })
}

#[cfg(not(test))]
fn tsc() -> Result<Tsc, String> {
    crate::tsc::read().map_err(|error| format!("cannot read the CPU counter's speed: {error}"))
}

/// The machine that runs the tests need not have KVM.
#[cfg(test)]
#[allow(clippy::unnecessary_wraps)]
fn tsc() -> Result<Tsc, String> {
    Ok(crate::tsc::read().unwrap_or(Tsc {
        khz: 2_000_000,
        scaling: false,
    }))
}

pub(super) struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_s(&self) -> u64 {
        unix_now()
    }
}

/// The jail of one workspace. The caller holds its transfer lock.
pub(super) struct HostVm<'a> {
    settings: &'a Settings,
    cgroups: &'a Path,
    id: &'a str,
    api: Firecracker,
    /// The published disk belongs to an attempt that may still be undone.
    pub(super) arriving: bool,
}

impl<'a> HostVm<'a> {
    pub(super) fn new(settings: &'a Settings, cgroups: &'a Path, id: &'a str) -> Self {
        Self {
            settings,
            cgroups,
            id,
            api: Firecracker {
                root: settings.jail(&name(id)).join("root"),
                network_overrides: Vec::new(),
                clock_realtime: false,
            },
            arriving: false,
        }
    }

    fn step(&self, what: &str, result: Result<(), String>) -> Result<(), VmError> {
        result.map_err(|error| {
            eprintln!("arca-fc-helper: {what} {}: {error}", self.id);
            VmError::Unavailable
        })
    }
}

impl VmControl for HostVm<'_> {
    fn state(&self) -> Result<VmState, VmError> {
        self.api.vm_state().or_else(|error| {
            // A failed API probe is never evidence of death by itself.
            match group_is_dead(self.cgroups, &cgroup(self.cgroups, &name(self.id))) {
                Ok(true) => Ok(VmState::Stopped),
                Ok(false) => Err(error),
                Err(why) => {
                    eprintln!("arca-fc-helper: state of {}: {why}", self.id);
                    Err(error)
                }
            }
        })
    }

    fn pause(&mut self) -> Result<(), VmError> {
        if self.state()? == VmState::Paused {
            return Ok(());
        }
        self.step("pausing", self.api.pause())
    }

    fn load_paused(&mut self) -> Result<(), VmError> {
        self.step("loading", self.api.load_paused())
    }

    fn resume(&mut self) -> Result<(), VmError> {
        self.step("resuming", self.api.resume())
    }

    fn stop(&mut self) -> Result<(), VmError> {
        let stopped = end_locked(
            self.settings,
            self.cgroups,
            Path::new(NET_DEVICES),
            IP,
            MARK,
            &name(self.id),
        );
        self.step("stopping", stopped)?;
        // A cold copy that has no bootable name yet leaves an older disk of this ID as it was.
        let staged = absent(&super::cold::stage_path(self.settings, self.id));
        if self.arriving
            && self
                .step("looking for the copy of", staged.clone().map(|_| ()))
                .map(|()| staged == Ok(true))?
        {
            let disk = remove_durably(&disk_path(self.settings, self.id));
            self.step("removing the arrived disk of", disk)?;
        }
        Ok(())
    }
}

impl Guest for HostVm<'_> {
    fn api(&self) -> &Firecracker {
        &self.api
    }
}

pub(super) fn disk_path(settings: &Settings, id: &str) -> PathBuf {
    local::directory(settings).join(format!("ws-{id}.img"))
}

fn stage_path(settings: &Settings, id: &str) -> PathBuf {
    local::directory(settings).join(format!(".ws-{id}.hot"))
}

fn current_address(jail: &Path) -> Result<Ipv4Addr, String> {
    fs::read_to_string(network_path(jail))
        .map_err(err)?
        .split_whitespace()
        .last()
        .ok_or("workspace is missing an address")?
        .parse()
        .map_err(err)
}

/// Lock the disk and prove that the jail runs on it. Returns the read-only
/// root image of a workspace, or none for an imported machine.
fn attached_disk(
    settings: &Settings,
    id: &str,
    jail: &Path,
) -> Result<(File, Option<File>), String> {
    if io::read_to_string(read_file(&jail.join("arca-pool"))?).map_err(err)? != MARK {
        return Err("Firecracker jail is not a workspace".into());
    }
    let disk = read_file(&disk_path(settings, id))?;
    disk.try_lock().map_err(err)?;
    raw_image::validate(&disk).map_err(err)?;
    let root = jail.join("root");
    if !root.symlink_metadata().map_err(err)?.is_dir() {
        return Err("invalid Firecracker workspace root".into());
    }
    let metadata = disk.metadata().map_err(err)?;
    let same_disk = |file: &File| -> Result<bool, String> {
        let attached = file.metadata().map_err(err)?;
        Ok(attached.ino() == metadata.ino() && attached.dev() == metadata.dev())
    };
    let data = root.join(DATA_DISK);
    let has_data = !absent(&data)?;
    if has_data && !same_disk(&read_file(&data)?)? {
        return Err("workspace data disk does not match its local writable backing file".into());
    }
    let rootfs = read_file(&root.join(ROOT_DISK))?;
    if same_disk(&rootfs)? {
        if has_data {
            return Err("unsupported extra data disk on imported workspace".into());
        }
        return Ok((disk, None));
    }
    if rootfs.metadata().map_err(err)?.mode() & 0o222 != 0 || !has_data {
        return Err("workspace disk does not match its local writable backing file".into());
    }
    Ok((disk, Some(rootfs)))
}

// The jail's process is dead only if cgroup v2 says that the group is empty,
// or that there is no group on a host whose hierarchy is there.
fn group_is_dead(cgroups: &Path, group: &Path) -> Result<bool, String> {
    io::read_to_string(read_file(&cgroups.join("cgroup.controllers"))?).map_err(err)?;
    match group.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(err(error)),
        Ok(meta) if !meta.is_dir() => return Err("invalid workspace cgroup".into()),
        Ok(_) => (),
    }
    let events = io::read_to_string(read_file(&group.join("cgroup.events"))?).map_err(err)?;
    let mut populated = events
        .lines()
        .filter_map(|line| line.strip_prefix("populated "));
    match (populated.next(), populated.next()) {
        (Some("0"), None) => Ok(true),
        (Some("1"), None) => Ok(false),
        _ => Err("workspace cgroup state is unknown".into()),
    }
}

fn lock_guest(settings: &Settings, id: &str) -> Result<Option<FileLock>, String> {
    let jail = settings.jail(&name(id));
    let lock = lock_jail_with(&jail, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    if lock.is_none() && !absent(&jail)? {
        return Err("workspace jail is busy".into());
    }
    Ok(lock)
}

fn tap_address(id: &str) -> Option<Mac> {
    let path = Path::new(NET_DEVICES)
        .join(workspace_tap(id))
        .join("address");
    mac(&fs::read_to_string(path).ok()?)
}

pub(super) type Mac = [u8; 6];

pub(super) fn mac(text: &str) -> Option<Mac> {
    let bytes: Vec<u8> = text
        .trim()
        .split(':')
        .map(|part| {
            (part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then(|| u8::from_str_radix(part, 16).ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    bytes.try_into().ok()
}

pub(super) fn workspace_id(id: &str) -> Result<WorkspaceId, String> {
    id.try_into().map_err(|_| "invalid workspace ID".into())
}

/// Refuse a service or machine that uses a GPU of this host. What is on the card is in no snapshot, so the copy would
/// start without it. This only reads, and comes before the move locks, marks or pauses anything.
fn require_no_gpu(settings: &Settings, host: &gpu::Host, id: &str) -> Result<(), String> {
    let devices = settings.jail(&name(id)).join("root/dev");
    let mut uses_gpu = gpu::is_service(host, id)?;
    match fs::read_dir(&devices) {
        Ok(entries) => {
            for entry in entries {
                let device = entry.map_err(err)?.file_name();
                let device = device.to_string_lossy();
                uses_gpu |= device.starts_with("nvidia")
                    || ["dri", "iommu", "kfd", "vfio"].contains(&device.as_ref());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", devices.display())),
    }
    if uses_gpu {
        return Err(format!(
            "{id} uses a GPU of this host and cannot move while it runs: what is on the card cannot be copied to another host"
        ));
    }
    Ok(())
}

/// Refuse every guest whose disk is not a local file that this helper moves. Like the rule before it, this only reads.
fn require_local_guest(settings: &Settings, owner: &DiskOwnership, id: &str) -> Result<(), String> {
    if owner.owner()?.is_some() {
        return Err(format!(
            "the disk of {id} is a network block device (Ceph RBD or DRBD); only a guest whose disk is a local file can move while it runs"
        ));
    }
    if !absent(&settings.jail(&name(id)))? {
        return Ok(());
    }
    let volumes = settings.store.join(".workload-data");
    match fs::read_dir(&volumes) {
        Ok(pools) => {
            for pool in pools {
                if !absent(&pool.map_err(err)?.path().join(format!("{id}.ext4")))? {
                    return Err(format!(
                        "{id} runs from a container image and cannot move while it runs"
                    ));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", volumes.display())),
    }
    Err(format!(
        "no workspace or imported machine {id} runs here; apps from a container image, runner jobs and CX sessions cannot move while they run"
    ))
}

async fn send_running(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    precopy: bool,
    stream: &mut impl MigrationStream,
) -> Result<hot_snapshot::Outcome, String> {
    let workspace = workspace_id(id)?;
    require_no_gpu(settings, &gpu::Host::current(), id)?;
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    require_unfenced(&owner)?;
    require_local_guest(settings, &owner, id)?;
    if !local::private_dir(&local::directory(settings))? {
        return Err("this host has no folder for local disks".into());
    }
    let transfer = Transfer::begin(owner)?;
    let _jail_lock = lock_guest(settings, id)?.ok_or("the workspace is not running")?;
    let jail = settings.jail(&name(id));
    let (disk, rootfs) = attached_disk(settings, id, &jail)?;
    let rootfs_sha256 = match rootfs {
        Some(file) => Some(Digest32(hot_snapshot::sha256(&file).await?)),
        None => None,
    };
    let mut guest = HostVm::new(settings, cgroups, id);
    let (keys, _) = records(&transfer.marker, workspace, peer)?;
    let mut attempt = [0; 16];
    getrandom::fill(&mut attempt).map_err(err)?;
    let source = hot_snapshot::Source {
        disk: &disk,
        workspace,
        migration_id: MigrationId(attempt),
        host: HostFacts::read(&guest.api.version()?, tsc()?)?,
        guest_address: Some(current_address(&jail)?),
        gateway_mac: tap_address(id),
        rootfs_sha256,
        precopy,
        trust: &|key| keys.trust(key),
    };
    let mut mark = MarkFile::open(&transfer.marker)?;
    let signer = Signer {
        key: keys.id(),
        auth: &keys,
        clock: &SystemClock,
    };
    Ok(hot_snapshot::send_snapshot(stream, source, &mut guest, &mut mark, &signer).await)
}

pub(super) fn send(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    precopy: bool,
) -> Result<String, String> {
    run(async {
        let mut stream = pipes();
        let result = send_running(settings, cgroups, id, peer, precopy, &mut stream)
            .await
            .unwrap_or_else(|cause| {
                // Refused before the first request, so nothing was touched.
                Err(hot_snapshot::Failure {
                    cause,
                    source_state: SourceState::Unknown,
                })
            });
        stream
            .send(MigrateFrame::HotResult { result })
            .await
            .map_err(err)?;
        Ok(String::new())
    })
}

async fn settle_source(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    stream: &mut impl MigrationStream,
) -> Result<handover::Settled, String> {
    let transfer = Transfer::begin(DiskOwnership::lock_with(settings, id, true)?)?;
    let _jail_lock = lock_guest(settings, id)?;
    let (keys, _) = records(&transfer.marker, workspace_id(id)?, peer)?;
    let mut mark = MarkFile::open(&transfer.marker)?;
    let mut guest = HostVm::new(settings, cgroups, id);
    handover::settle(stream, &mut guest, &mut mark, &keys).await
}

pub(super) fn settle(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
) -> Result<String, String> {
    run(async {
        let mut stream = pipes();
        let result = settle_source(settings, cgroups, id, peer, &mut stream).await;
        stream
            .send(MigrateFrame::SettleResult { result })
            .await
            .map_err(err)?;
        Ok(String::new())
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    peer: String,
    network: WorkspaceNetwork,
    rootfs: Option<String>,
}

pub(super) fn prepare(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    net: &WorkspaceNetwork,
    rootfs: Option<&str>,
) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    let (keys, mut ledger) = records(&owner.marker, workspace_id(id)?, peer)?;
    if let Err(error) = refresh_floor(&mut ledger, None) {
        // The other host's clock can still confirm this one when a move starts.
        eprintln!("arca-fc-helper: move ledger: {error}");
    }
    clear_stale(settings, cgroups, id, &owner.marker, &mut ledger, &keys)?;
    require_unfenced(&owner)?;
    owner.require_local(id)?;
    local::refuse_existing(settings, id)?;
    if !absent(&settings.jail(&name(id)))? {
        return Err("destination workspace jail already exists".into());
    }
    if let Some(rootfs) = rootfs {
        read_file(&settings.images.join(file_ok(rootfs)?))?;
    }
    let admission = Admission {
        peer: peer.into(),
        network: net.clone(),
        rootfs: rootfs.map(str::to_owned),
    };
    write_authorization(
        &owner.marker.with_extension("incoming"),
        &serde_json::to_string(&admission).map_err(err)?,
    )?;
    Ok(String::new())
}

/// This host's key and ledger, for one workspace whose lock the caller holds.
pub(super) fn records(
    marker: &Path,
    workspace: WorkspaceId,
    peer: &str,
) -> Result<(Keys, Ledger), String> {
    let keys = Keys::open(marker.parent().expect("marker directory"), peer)?;
    let mut ledger = Ledger::open(marker, workspace)?;
    // No attempt can name a key made just now, so its ledger forgot nothing.
    if keys.fresh
        && let Err(error) = gc_aborted(&mut ledger, &SystemClock)
    {
        eprintln!("arca-fc-helper: move ledger: {error}");
    }
    Ok((keys, ledger))
}

/// Bring the ledger's clock floor up to date before it admits anything.
/// `peer_clock` is the other host's time, already compared with this one.
pub(super) fn refresh_floor(
    ledger: &mut impl TargetLedger,
    peer_clock: Option<u64>,
) -> Result<(), CoreError> {
    // Without a floor the ledger may have forgotten attempts, which end with
    // the longest window.
    if ledger.floor()? == 0 {
        init_or_restore_floor(ledger, &SystemClock)?;
        return Ok(());
    }
    match gc_aborted(ledger, &SystemClock) {
        Err(CoreError::ImplausibleClock) if peer_clock.is_some() => {
            repair_floor(ledger, unix_now()).map(|_| ())
        }
        result => result.map(|_| ()),
    }
}

/// Undo what an interrupted attempt left here, if it did not take the guest.
/// The caller holds the workspace's lock, so the attempt's own helper is gone
/// and nothing can activate it any more. Never touches a disk that this host
/// owns.
pub(super) fn clear_stale(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    marker: &Path,
    ledger: &mut Ledger,
    keys: &Keys,
) -> Result<(), String> {
    let workspace = workspace_id(id)?;
    let store = |error: StoreError| err(CoreError::from(error));
    let mut vm = HostVm::new(settings, cgroups, id);
    if let Some(fence) = ledger.dest_fence(&workspace).map_err(store)? {
        vm.arriving = true;
        match ledger.get(&fence.migration_id).map_err(store)? {
            None => {
                let unused = absent(&disk_path(settings, id))?;
                release_orphan_fence(ledger, workspace, unused)
            }
            Some(LedgerEntry::Admitted(_) | LedgerEntry::Aborted(_)) => {
                withdraw_admission(ledger, &mut vm, keys, &fence.migration_id).map(|_| ())
            }
            Some(_) => Err(CoreError::Fenced),
        }
        .map_err(|error| match error {
            CoreError::Busy => format!(
                "an earlier move to this host is not over; try again in {} seconds",
                fence.not_after_unix_s.saturating_sub(unix_now()) + 1
            ),
            error => format!("an earlier move to this host is not over: {error}"),
        })?;
    }
    // A copy interrupted before admission leaves a jail that never had a guest.
    let never_ran = !absent(&marker.with_extension("incoming"))?
        && absent(&disk_path(settings, id))?
        && !absent(&settings.jail(&name(id)))?
        && group_is_dead(cgroups, &cgroup(cgroups, &name(id)))?;
    if never_ran {
        vm.arriving = false;
        vm.stop()
            .map_err(|_| "cannot clean up an interrupted copy")?;
    }
    if absent(&disk_path(settings, id))? {
        remove_file(&stage_path(settings, id))?;
    }
    Ok(())
}

struct Incoming<'a> {
    host: HostVm<'a>,
    transfer: &'a Transfer,
    admission: Admission,
    gateway_mac: Option<[u8; 6]>,
    disk: &'a File,
    disk_stage: &'a Path,
    memory_mib: u64,
}

impl Incoming<'_> {
    fn publish(&mut self) -> Result<PathBuf, String> {
        raw_image::validate(self.disk).map_err(err)?;
        let disk = disk_path(self.host.settings, self.host.id);
        fs::hard_link(self.disk_stage, &disk).map_err(err)?;
        self.host.arriving = true;
        remove_durably(self.disk_stage)?;
        Ok(disk)
    }
}

impl VmControl for Incoming<'_> {
    fn state(&self) -> Result<VmState, VmError> {
        self.host.state()
    }

    fn pause(&mut self) -> Result<(), VmError> {
        self.host.pause()
    }

    fn load_paused(&mut self) -> Result<(), VmError> {
        self.host.load_paused()
    }

    fn resume(&mut self) -> Result<(), VmError> {
        self.host.resume()
    }

    fn stop(&mut self) -> Result<(), VmError> {
        self.host.stop()
    }
}

impl Arrival for Incoming<'_> {
    fn prepare(&mut self) -> Result<(), String> {
        let disk = self.publish()?;
        let (settings, id) = (self.host.settings, self.host.id);
        let net = &self.admission.network;
        let uid = workspace_uid(settings.uid_base, net.address);
        let root = &self.host.api.root;
        chown(&disk, uid, settings.gid)?;
        let drive = if self.admission.rootfs.is_some() {
            DATA_DISK
        } else {
            ROOT_DISK
        };
        fs::hard_link(&disk, root.join(drive)).map_err(err)?;
        for path in [MEMORY_FILE, STATE_FILE] {
            chown(&root.join(path), uid, settings.gid)?;
        }
        launch_with_console(settings, root, id, net, uid, Some(self.memory_mib))?;
        if let Some(mac) = self.gateway_mac {
            // The guest remembers its gateway's address across the move.
            let mac = mac.map(|byte| format!("{byte:02x}")).join(":");
            sh(
                IP,
                &["link", "set", "dev", &workspace_tap(id), "address", &mac],
            )?;
        }
        arca_fc_api::wait_socket(&root.join(API_SOCKET), Duration::from_secs(10)).map_err(err)?;
        // One authorization covers one attempt that reaches the handover.
        remove_durably(&self.transfer.marker.with_extension("incoming"))
    }
}

async fn accept(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    stream: &mut impl MigrationStream,
) -> Result<(), String> {
    let first = tokio::time::timeout(Duration::from_secs(10), stream.recv())
        .await
        .map_err(err)?
        .map_err(err)?;
    let request = match first {
        MigrateFrame::HotStart { request } => request,
        MigrateFrame::Proof { cert, .. } => {
            return answer(settings, cgroups, id, peer, &cert, stream).await;
        }
        MigrateFrame::ColdStart { request } => {
            return super::cold::accept(settings, cgroups, id, peer, &request).await;
        }
        _ => return Err("missing hot migration request".into()),
    };
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    let admission: Admission = serde_json::from_slice(
        &fs::read(owner.marker.with_extension("incoming"))
            .map_err(|_| "this host's owner has not approved this move")?,
    )
    .map_err(err)?;
    if request.workspace != workspace_id(id)?
        || peer != admission.peer
        || request.guest_address != Some(admission.network.address)
    {
        return Err(
            "the request differs from the workspace, host or address that was approved".into(),
        );
    }
    let version = capture(&settings.firecracker.to_string_lossy(), &["--version"])?;
    let version = version
        .split_whitespace()
        .find(|word| word.starts_with('v'))
        .ok_or("cannot read this host's Firecracker version")?;
    HostFacts::read(version, tsc()?)?.accept(&request.host)?;
    local::ensure_directory(settings)?;
    require_room(settings, &request)?;
    require_free_address(admission.network.address)?;
    let (keys, ledger) = records(&owner.marker, request.workspace, peer)?;
    keys.trust(&request.source_key)?;
    receive_authorized(
        settings,
        cgroups,
        owner,
        admission,
        &request,
        (ledger, &keys),
        stream,
    )
    .await
}

/// Answer a source that settles a move, from the ledger and the guest's state.
async fn answer(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
    first: &Certificate,
    stream: &mut impl MigrationStream,
) -> Result<(), String> {
    let workspace = workspace_id(id)?;
    if first.tuple.workspace_id != workspace {
        return Err("the proof names another workspace".into());
    }
    let locked = DiskOwnership::lock_with(settings, id, true)
        .and_then(Transfer::begin)
        .and_then(|transfer| Ok((transfer, lock_guest(settings, id)?)));
    let Ok((transfer, _jail_lock)) = locked else {
        let frame = MigrateFrame::NoProof {
            reason: NoProof::Busy,
        };
        return stream.send(frame).await.map_err(err);
    };
    let (keys, mut ledger) = records(&transfer.marker, workspace, peer)?;
    if let Err(error) = refresh_floor(&mut ledger, None) {
        // Answers do not depend on the floor. Only admissions do.
        eprintln!("arca-fc-helper: move ledger: {error}");
    }
    let mut vm = HostVm::new(settings, cgroups, id);
    vm.arriving = true;
    handover::answer(stream, &mut vm, &mut ledger, &keys, first).await
}

/// Refuse what cannot fit before the source sends or stops anything.
fn require_room(settings: &Settings, request: &Request) -> Result<(), String> {
    const RESERVE: u64 = 1 << 30;
    let memory = request.memory_mib.saturating_mul(1 << 20);
    let info = fs::read_to_string("/proc/meminfo").map_err(err)?;
    let available = info
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .and_then(|value| value.trim().strip_suffix(" kB")?.trim().parse::<u64>().ok())
        .ok_or("cannot read this host's free memory")?
        .saturating_mul(1024);
    if available < memory {
        return Err(format!(
            "the guest has {} MiB of memory and this host has {} MiB free",
            request.memory_mib,
            available >> 20
        ));
    }
    let free = |path: &Path| -> Result<(u64, u64), String> {
        let fs = rustix::fs::statvfs(path).map_err(err)?;
        Ok((
            path.metadata().map_err(err)?.dev(),
            fs.f_bavail * fs.f_frsize,
        ))
    };
    let (disk_fs, disk_free) = free(&local::directory(settings))?;
    let (jail_fs, jail_free) = free(&settings.jails)?;
    let together = if disk_fs == jail_fs { memory } else { 0 };
    let disk = request.disk_used_bytes.saturating_add(together);
    if disk_free < disk.saturating_add(RESERVE) || jail_free < memory.saturating_add(RESERVE) {
        return Err("this host does not have enough free disk space for the guest".into());
    }
    Ok(())
}

/// The guest keeps its address, so nothing else here may answer to it.
fn require_free_address(address: Ipv4Addr) -> Result<(), String> {
    let route = capture(IP, &["-4", "route", "show", &format!("{address}/32")])?;
    if !route.trim().is_empty() {
        return Err(format!(
            "this host already uses the guest's address {address}"
        ));
    }
    Ok(())
}

async fn receive_authorized(
    settings: &Settings,
    cgroups: &Path,
    owner: DiskOwnership,
    admission: Admission,
    request: &Request,
    (mut ledger, keys): (Ledger, &Keys),
    stream: &mut impl MigrationStream,
) -> Result<(), String> {
    // accept verified the request ID against this ownership lock and admission.
    let id = &request.workspace.to_string();
    refresh_floor(&mut ledger, Some(request.host.clock_unix_s)).map_err(err)?;
    let ready_in = ledger
        .floor()
        .map_err(CoreError::from)
        .map_err(err)?
        .saturating_sub(unix_now());
    if ready_in > 0 {
        return Err(format!(
            "this host's move records are new; try again in {ready_in} seconds"
        ));
    }
    clear_stale(settings, cgroups, id, &owner.marker, &mut ledger, keys)?;
    require_unfenced(&owner)?;
    owner.require_local(id)?;
    local::refuse_existing(settings, id)?;
    let jail_name = name(id);
    if !absent(&cgroup(cgroups, &jail_name))? {
        return Err("destination Firecracker cgroup still exists".into());
    }
    let transfer = Transfer::begin(owner)?;
    local::ensure_directory(settings)?;
    let disk_stage = stage_path(settings, id);
    let staged = new_file(&disk_stage)?;
    let result = receive_into_jail(
        settings,
        cgroups,
        &transfer,
        admission,
        request,
        (&staged, &disk_stage),
        (&mut ledger, keys),
        stream,
    )
    .await;
    if let Err(error) = remove_file(&disk_stage) {
        eprintln!("arca-fc-helper: removing migration stage: {error}");
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn receive_into_jail(
    settings: &Settings,
    cgroups: &Path,
    transfer: &Transfer,
    admission: Admission,
    request: &Request,
    (disk, disk_stage): (&File, &Path),
    (ledger, keys): (&mut Ledger, &Keys),
    stream: &mut impl MigrationStream,
) -> Result<(), String> {
    let id = &request.workspace.to_string();
    let (root, _lock) = new_jail(settings, MARK, &name(id))?;
    let mut host = HostVm::new(settings, cgroups, id);
    let setup = async {
        disk.try_lock().map_err(err)?;
        let rootfs = match &admission.rootfs {
            Some(image) => {
                snapshot::link_read_only(
                    &settings.images.join(file_ok(image)?),
                    &root.join(ROOT_DISK),
                )?;
                let file = read_file(&root.join(ROOT_DISK))?;
                Some(Digest32(hot_snapshot::sha256(&file).await?))
            }
            None => None,
        };
        if rootfs != request.rootfs_sha256 {
            return Err("this host's root image differs from the one the guest runs on".into());
        }
        Ok((
            new_file(&root.join(MEMORY_FILE))?,
            new_file(&root.join(STATE_FILE))?,
        ))
    }
    .await;
    let (memory, state) = match setup {
        Ok(files) => files,
        Err(cause) => {
            return Err(match host.stop() {
                Ok(()) => cause,
                Err(_) => format!("{cause}; cleaning the destination jail failed"),
            });
        }
    };

    host.api.network_overrides = vec![("eth0".into(), workspace_tap(id))];
    host.api.clock_realtime = request.host.tsc_clock;
    let mut target = Incoming {
        host,
        transfer,
        admission,
        gateway_mac: request.gateway_mac,
        disk,
        disk_stage,
        memory_mib: request.memory_mib,
    };
    let result = hot_snapshot::receive_snapshot(
        stream,
        request,
        hot_snapshot::Staging {
            disk,
            memory: &memory,
            state: &state,
        },
        &mut target,
        ledger,
        &Signer {
            key: keys.id(),
            auth: keys,
            clock: &SystemClock,
        },
    )
    .await;
    // The engine already told the source. Its answer never waits for cleanup.
    if let Err(error) = result {
        eprintln!("arca-fc-helper: receiving {id}: {error}");
        // Without a fence this attempt owns nothing here. With one, settling
        // the move decides what happens to the jail and the disk.
        if matches!(ledger.dest_fence(&request.workspace), Ok(None)) && target.stop().is_err() {
            eprintln!("arca-fc-helper: the jail of {id} is left for the next attempt");
        }
        return Ok(());
    }
    // Firecracker holds the mapped File memory open independently of the name.
    for path in [MEMORY_FILE, STATE_FILE] {
        if let Err(error) = remove_file(&target.host.api.root.join(path)) {
            eprintln!("arca-fc-helper: removing verified snapshot stage: {error}");
        }
    }
    Ok(())
}

pub(super) fn receive(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    peer: &str,
) -> Result<String, String> {
    run(async {
        let mut stream = pipes();
        if let Err(message) = accept(settings, cgroups, id, peer, &mut stream).await {
            handover::refuse(&mut stream, &message).await;
        }
        Ok(String::new())
    })
}

#[cfg(test)]
mod tests {
    mod cold;

    use super::*;
    use arca_fc_migrate::{
        transport::TransportError,
        v2_core::{AttemptTuple, CertKind, DestFence, KeyId, QuarantineReason, admit},
    };
    use std::{
        io::{BufRead as _, BufReader, Read as _},
        os::unix::{fs::FileExt as _, net::UnixListener},
        sync::atomic::{AtomicUsize, Ordering},
    };

    const ID: &str = "svc_0123456789abcdef0123456789abcdef";
    const NEIGHBOUR: &str = "svc_0123456789abcdef0123456789abcdee";

    fn network() -> WorkspaceNetwork {
        WorkspaceNetwork {
            address: Ipv4Addr::LOCALHOST,
            dns: Ipv4Addr::LOCALHOST,
            standalone: true,
            routed_tcp_ports: vec![],
            ingress: vec![],
            egress: vec![],
        }
    }

    fn peer() -> String {
        "a".repeat(64)
    }

    fn admission() -> Admission {
        Admission {
            peer: peer(),
            network: network(),
            rootfs: None,
        }
    }

    fn workspace() -> WorkspaceId {
        workspace_id(ID).unwrap()
    }

    fn request() -> Request {
        Request {
            workspace: workspace(),
            migration_id: MigrationId([5; 16]),
            source_key: KeyId([6; 32]),
            host: HostFacts::read("1.18.0", tsc().unwrap()).unwrap(),
            guest_address: Some(network().address),
            gateway_mac: None,
            rootfs_sha256: None,
            disk_used_bytes: 4096,
            memory_mib: 1,
            precopy_disk: false,
            precopy_memory: false,
        }
    }

    struct Fixture(Settings);

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0.store).unwrap();
        }
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "hot-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            let fixture = Self(Settings {
                store: dir.clone(),
                images: dir.clone(),
                jails: dir,
                firecracker: "fc".into(),
                jailer: "jailer".into(),
                uid_base: 200000,
                gid: rustix::process::getegid().as_raw(),
                workspace_storage: WorkspaceStorage::Local,
                vm_import_max_bytes: None,
                gpu_services: false,
            });
            fs::write(fixture.0.store.join("cgroup.controllers"), "").unwrap();
            local::ensure_directory(&fixture.0).unwrap();
            fixture
        }

        fn marker(&self) -> PathBuf {
            DiskOwnership::lock(&self.0, ID).unwrap().marker
        }

        fn records(&self) -> (Keys, Ledger) {
            records(&self.marker(), workspace(), &peer()).unwrap()
        }

        fn mark(&self) -> MarkFile {
            MarkFile::open(&self.marker()).unwrap()
        }

        fn vm(&self) -> HostVm<'_> {
            HostVm::new(&self.0, &self.0.store, ID)
        }

        fn guest(&self) -> PathBuf {
            let (root, _lock) = new_jail(&self.0, MARK, &name(ID)).unwrap();
            let disk = disk_path(&self.0, ID);
            image(&new_file(&disk).unwrap());
            fs::hard_link(disk, root.join(ROOT_DISK)).unwrap();
            root
        }

        fn group(&self, events: &str) -> PathBuf {
            let group = cgroup(&self.0.store, &name(ID));
            fs::create_dir_all(&group).unwrap();
            fs::write(group.join("cgroup.events"), events).unwrap();
            group
        }

        /// A source that activated an attempt which `target` admitted.
        fn activated(&self, target: &Fixture) -> AttemptTuple {
            let (source, _) = self.records();
            let (keys, mut ledger) = target.records();
            source.trust(&keys.id()).unwrap();
            keys.trust(&source.id()).unwrap();
            let tuple = AttemptTuple {
                workspace_id: workspace(),
                migration_id: MigrationId([7; 16]),
                source_key: source.id(),
                target_key: keys.id(),
                snapshot_digest: Digest32([8; 32]),
                not_after_unix_s: unix_now() + 100,
            };
            admit(&mut ledger, &keys, &SystemClock, tuple).unwrap();
            self.mark()
                .cas(None, Some(SourceMark::Activated(tuple)))
                .unwrap();
            tuple
        }

        /// Settle over a stream that the target's helper answers.
        fn settle(&self, target: &Fixture) -> Result<handover::Settled, String> {
            run(async {
                let (here, there) = tokio::io::duplex(1 << 16);
                let (mut here, mut there) = (FramedStream::new(here), FramedStream::new(there));
                let peer = peer();
                let source = async {
                    let result = settle_source(&self.0, &self.0.store, ID, &peer, &mut here).await;
                    drop(here);
                    result
                };
                let answer = async {
                    // An acknowledgement alone may close the stream unread.
                    let _ = accept(&target.0, &target.0.store, ID, &peer, &mut there).await;
                    drop(there);
                };
                Ok(tokio::join!(source, answer).0)
            })
            .unwrap()
        }
    }

    fn image(file: &File) {
        file.set_len(4096).unwrap();
        file.write_all_at(&[0x53, 0xef], 1080).unwrap();
    }

    // A scripted local socket exercises the real HTTP adapter without a VM.
    fn api(root: &Path, replies: &'static [(&str, &str)]) -> std::thread::JoinHandle<()> {
        let listener = UnixListener::bind(root.join(API_SOCKET)).unwrap();
        std::thread::spawn(move || {
            for (method, reply) in replies {
                let (mut socket, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut header = String::new();
                let mut len = 0;
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(size) = line.strip_prefix("Content-Length: ") {
                        len = size.trim().parse().unwrap();
                    }
                    header.push_str(&line);
                }
                assert!(header.starts_with(method), "{header}");
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                if method.starts_with("PATCH") {
                    assert_eq!(body, br#"{"state":"Resumed"}"#);
                }
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}",
                    reply.len()
                )
                .unwrap();
            }
        })
    }

    const RUNNING: (&str, &str) = ("GET / ", r#"{"state":"Running"}"#);
    const PAUSED: (&str, &str) = ("GET / ", r#"{"state":"Paused"}"#);
    const RESUMES: &[(&str, &str)] = &[PAUSED, ("PATCH /vm ", ""), RUNNING];

    #[test]
    fn only_an_empty_group_proves_that_a_silent_guest_is_dead() {
        let fixture = Fixture::new();
        fixture.guest();
        let vm = fixture.vm();
        assert_eq!(vm.state(), Ok(VmState::Stopped));
        for (events, state) in [
            ("populated 0\nfrozen 0\n", Ok(VmState::Stopped)),
            ("populated 1\n", Err(VmError::Unavailable)),
            ("frozen 0\n", Err(VmError::Unavailable)),
            ("populated x\n", Err(VmError::Unavailable)),
            ("populated 0 extra\n", Err(VmError::Unavailable)),
            ("populated 0\npopulated 1\n", Err(VmError::Unavailable)),
        ] {
            fixture.group(events);
            assert_eq!(vm.state(), state, "{events}");
        }
        let group = fixture.group("populated 0\n");
        let other = group.with_extension("other");
        fs::rename(&group, &other).unwrap();
        std::os::unix::fs::symlink(&other, &group).unwrap();
        assert_eq!(vm.state(), Err(VmError::Unavailable));
        fs::remove_file(&group).unwrap();
        fs::remove_file(fixture.0.store.join("cgroup.controllers")).unwrap();
        assert_eq!(vm.state(), Err(VmError::Unavailable));
    }

    #[test]
    fn migration_commands_round_trip() {
        let id = || ID.to_owned();
        let prepare = |rootfs: Option<&str>| WorkspaceCommand::HotPrepare {
            id: id(),
            peer: peer(),
            network: network(),
            rootfs: rootfs.map(str::to_owned),
        };
        let send = |precopy| WorkspaceCommand::HotSend {
            id: id(),
            peer: peer(),
            precopy,
        };
        for command in [
            send(true),
            send(false),
            WorkspaceCommand::HotReceive {
                id: id(),
                peer: peer(),
            },
            prepare(None),
            prepare(Some("base.ext4")),
            WorkspaceCommand::HotSettle {
                id: id(),
                peer: peer(),
            },
            WorkspaceCommand::HotFinish(id()),
            WorkspaceCommand::HotStatus(id()),
        ] {
            let command = Command::Workspace(command);
            assert_eq!(Command::parse(&command.args()).unwrap(), command);
        }
        for words in [
            &["hot-resolve", ID, "resume-source"][..],
            &["hot-send", ID],
            &["hot-send", ID, "bad"],
            &["hot-send", ID, &peer(), "precopy"],
            &["hot-receive", ID, "bad"],
            &["hot-settle", ID, "bad"],
            &["hot-finish", "bad"],
            &["hot-status", "bad"],
        ] {
            assert!(WorkspaceCommand::parse(words).is_err(), "{words:?}");
        }
    }

    fn refusal(settings: &Settings, peer: &str, request: Request) -> String {
        run(async {
            let mut output = FramedStream::new(tokio::io::join(tokio::io::empty(), Vec::new()));
            output
                .send(MigrateFrame::HotStart { request })
                .await
                .unwrap();
            let bytes = output.into_inner().into_inner().1;
            let mut stream =
                FramedStream::new(tokio::io::join(bytes.as_slice(), tokio::io::sink()));
            accept(settings, &settings.store, ID, peer, &mut stream).await
        })
        .unwrap_err()
    }

    #[test]
    fn admission_checks_each_authorized_field() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        assert!(refusal(settings, &peer(), request()).contains("not approved"));
        write_authorization(
            &fixture.marker().with_extension("incoming"),
            &serde_json::to_string(&admission()).unwrap(),
        )
        .unwrap();
        for (peer, req) in [
            ("b".repeat(64), request()),
            (
                peer(),
                Request {
                    workspace: workspace_id(NEIGHBOUR).unwrap(),
                    ..request()
                },
            ),
            (
                peer(),
                Request {
                    guest_address: Some(Ipv4Addr::UNSPECIFIED),
                    ..request()
                },
            ),
        ] {
            assert!(refusal(settings, &peer, req).contains("differs from the workspace"));
        }
        assert!(absent(&settings.jail(&name(ID))).unwrap());
    }

    fn assert_fenced(settings: &Settings) {
        let boot = boot_local(settings, ID, "kernel", None, &network(), None);
        assert!(boot.unwrap_err().contains("fenced"));
        let mut output = vec![];
        export_disk(settings, &settings.store, ID, &mut io::empty(), &mut output).unwrap();
        let reply: serde_json::Value = raw_image::read_frame(&mut output.as_slice()).unwrap();
        assert_eq!(reply["ok"], false);
        assert!(reply["error"].as_str().unwrap().contains("fenced"));
        let owner = DiskOwnership::lock(settings, ID).unwrap();
        assert!(remove_local(&owner, || panic!("removal of a fenced disk")).is_err());
        drop(owner);
        assert!(finish(settings, &settings.store, ID, &settings.store).is_err());
    }

    #[test]
    fn both_fences_block_every_use_of_the_disk() {
        let (source, target) = (Fixture::new(), Fixture::new());
        image(&new_file(&disk_path(&source.0, ID)).unwrap());
        image(&new_file(&disk_path(&target.0, ID)).unwrap());
        let tuple = source.activated(&target);
        assert_fenced(&source.0);
        assert_fenced(&target.0);
        let ready = |host: &Fixture| {
            prepare(&host.0, &host.0.store, ID, &peer(), &network(), None).unwrap_err()
        };
        assert!(ready(&source).contains("fenced"));
        // An owned disk may boot on the target after a power loss there, and
        // nothing else may use it before the move is settled.
        let (_, mut ledger) = target.records();
        ledger
            .cas(
                &tuple.migration_id,
                Some(&LedgerEntry::Admitted(tuple)),
                LedgerEntry::Committed(tuple),
            )
            .unwrap();
        assert!(ready(&target).contains("not over"));
        let owner = DiskOwnership::lock(&target.0, ID).unwrap();
        require_bootable(&owner).unwrap();
        assert!(require_unfenced(&owner).is_err());
        assert!(remove_local(&owner, || panic!("removal of the only copy")).is_err());
        // Content from another version fences too.
        drop(owner);
        fs::write(source.marker().with_extension("moved"), "?").unwrap();
        assert_fenced(&source.0);
    }

    #[test]
    fn a_target_that_never_activated_gives_the_guest_back() {
        let (source, target) = (Fixture::new(), Fixture::new());
        let root = source.guest();
        source.activated(&target);
        // The target's helper died after it published the disk.
        let arrived = target.guest();
        let server = api(&root, RESUMES);
        let settled = source.settle(&target).unwrap();
        server.join().unwrap();
        assert!(!settled.moved && settled.source_state == SourceState::Running);
        assert!(root.exists() && source.mark().load().unwrap().is_none());
        assert!(!arrived.exists() && absent(&disk_path(&target.0, ID)).unwrap());
        for host in [&source, &target] {
            require_unfenced(&DiskOwnership::lock(&host.0, ID).unwrap()).unwrap();
        }
        let error = source.settle(&target).unwrap_err();
        assert!(error.contains("no move"), "{error}");
    }

    #[test]
    fn the_status_names_the_one_host_that_may_start_the_guest() {
        let (source, target) = (Fixture::new(), Fixture::new());
        let status = |host: &Fixture| {
            let text = status(&host.0, &host.0.store, ID).unwrap();
            let status: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_ne!(status["message"], "");
            format!("{} {}", status["guest"], status["next"]).replace('"', "")
        };
        assert_eq!(status(&source), "stopped nothing");
        // Dead on both hosts all the time, so that a start is the only way on.
        source.guest();
        assert_eq!(status(&source), "stopped start");
        let transfer = Transfer::begin(DiskOwnership::lock(&source.0, ID).unwrap()).unwrap();
        assert_eq!(status(&source), "stopped wait");
        drop(transfer);

        let tuple = source.activated(&target);
        target.guest();
        assert_eq!(status(&source), "stopped settle");
        assert_eq!(status(&target), "stopped nothing");
        let (_, mut ledger) = target.records();
        let id = tuple.migration_id;
        let mut entry = LedgerEntry::Admitted(tuple);
        for next in [LedgerEntry::Committed(tuple), LedgerEntry::Uncertain(tuple)] {
            ledger.cas(&id, Some(&entry), next).unwrap();
            entry = next;
            assert_eq!(status(&source), "stopped settle");
            assert_eq!(status(&target), "stopped start");
        }
        let root = target.0.jail(&name(ID)).join("root");
        let server = api(&root, &[RUNNING, RUNNING, RUNNING]);
        assert_eq!(status(&target), "running settle_on_source");
        assert!(source.settle(&target).unwrap().moved);
        server.join().unwrap();
        assert_eq!(status(&source), "stopped finish");
        // The target lost power after the move ended. The guest is its own now.
        assert_eq!(status(&target), "stopped start");

        let returned = Fixture::new();
        let root = returned.guest();
        returned
            .mark()
            .cas(None, Some(SourceMark::RollbackVerified(tuple)))
            .unwrap();
        assert_eq!(status(&returned), "stopped settle");
        returned
            .mark()
            .cas(Some(&SourceMark::RollbackVerified(tuple)), None)
            .unwrap();
        let server = api(&root, &[PAUSED, RUNNING]);
        assert_eq!(status(&returned), "paused settle");
        assert_eq!(status(&returned), "running nothing");
        server.join().unwrap();
    }

    #[test]
    fn a_guest_that_was_never_resumed_goes_on_at_the_target() {
        let (source, target) = (Fixture::new(), Fixture::new());
        source.guest();
        source.group("populated 0\n");
        let tuple = source.activated(&target);
        let (_, mut ledger) = target.records();
        ledger
            .cas(
                &tuple.migration_id,
                Some(&LedgerEntry::Admitted(tuple)),
                LedgerEntry::Committed(tuple),
            )
            .unwrap();
        let server = api(&target.guest(), RESUMES);
        assert!(source.settle(&target).unwrap().moved);
        server.join().unwrap();
        require_unfenced(&DiskOwnership::lock(&target.0, ID).unwrap()).unwrap();
    }

    #[test]
    fn a_guest_left_paused_by_a_killed_copy_resumes_without_a_target() {
        let (source, target) = (Fixture::new(), Fixture::new());
        let root = source.guest();
        let server = api(
            &root,
            &[
                ("GET / ", r#"{"state":"Paused"}"#),
                ("PATCH /vm ", ""),
                ("GET / ", r#"{"state":"Running"}"#),
                ("GET / ", r#"{"state":"Running"}"#),
            ],
        );
        let settled = source.settle(&target).unwrap();
        assert!(!settled.moved && settled.source_state == SourceState::Running);
        let error = source.settle(&target).unwrap_err();
        assert!(error.contains("no move"), "{error}");
        server.join().unwrap();
    }

    #[test]
    fn a_source_that_died_while_paused_may_boot_after_the_rollback() {
        let (source, target) = (Fixture::new(), Fixture::new());
        source.guest();
        source.group("populated 0\n");
        source.activated(&target);
        let settled = source.settle(&target).unwrap();
        assert!(!settled.moved && settled.source_state == SourceState::Stopped);
        require_unfenced(&DiskOwnership::lock(&source.0, ID).unwrap()).unwrap();
        assert!(disk_path(&source.0, ID).is_file());
    }

    #[test]
    fn a_proven_move_retires_the_source_and_only_then_frees_its_disk() {
        let (source, target) = (Fixture::new(), Fixture::new());
        let root = source.guest();
        let tuple = source.activated(&target);
        let (_, mut ledger) = target.records();
        let id = tuple.migration_id;
        let commit = LedgerEntry::Committed(tuple);
        ledger
            .cas(&id, Some(&LedgerEntry::Admitted(tuple)), commit)
            .unwrap();
        // The target cannot prove yet that the guest runs, so nothing changes.
        assert!(
            source
                .settle(&target)
                .unwrap_err()
                .contains("not see it running")
        );
        assert!(matches!(
            source.mark().load(),
            Ok(Some(SourceMark::Activated(_)))
        ));
        let server = api(&target.guest(), &[RUNNING, RUNNING]);
        let settled = source.settle(&target).unwrap();
        server.join().unwrap();
        assert!(settled.moved && settled.source_state == SourceState::Stopped);
        assert!(!root.exists() && disk_path(&source.0, ID).is_file());
        assert!(boot_local(&source.0, ID, "kernel", None, &network(), None).is_err());
        assert!(disk_path(&target.0, ID).is_file());
        require_unfenced(&DiskOwnership::lock(&target.0, ID).unwrap()).unwrap();
        // Settling again changes nothing.
        assert!(source.settle(&target).unwrap().moved);
        let owner = DiskOwnership::lock(&source.0, ID).unwrap();
        assert!(remove_local(&owner, || Err("removal failed".into())).is_err());
        assert!(require_unfenced(&owner).is_err());
        drop(owner);
        // The devices of this machine are not the test's to read: an empty folder stands for them.
        let devices = source.0.store.join("block-devices");
        let error = finish(&source.0, &source.0.store, ID, &devices).unwrap_err();
        assert!(error.contains("could not verify"), "{error}");
        assert!(require_unfenced(&DiskOwnership::lock(&source.0, ID).unwrap()).is_err());
        fs::create_dir(&devices).unwrap();
        assert!(finish(&target.0, &target.0.store, ID, &devices).is_err());
        finish(&source.0, &source.0.store, ID, &devices).unwrap();
        require_unfenced(&DiskOwnership::lock(&source.0, ID).unwrap()).unwrap();
        local::refuse_existing(&source.0, ID).unwrap();
        local::create(&source.0, ID).unwrap();
    }

    #[test]
    fn a_stranger_cannot_settle_or_answer() {
        let (source, target, other) = (Fixture::new(), Fixture::new(), Fixture::new());
        source.guest();
        let tuple = source.activated(&target);
        // Another host answers in the target's name, and another asks.
        let (keys, mut ledger) = other.records();
        keys.trust(&tuple.source_key).unwrap();
        ledger
            .cas(&tuple.migration_id, None, LedgerEntry::Aborted(tuple))
            .unwrap();
        assert!(source.settle(&other).is_err());
        let query = Certificate::sign(&keys, &keys.id(), CertKind::QueryOutcome, tuple).unwrap();
        let answered = run(async {
            let (here, _there) = tokio::io::duplex(1 << 16);
            let mut stream = FramedStream::new(here);
            let store = &target.0.store;
            answer(&target.0, store, ID, &peer(), &query, &mut stream).await
        });
        assert!(answered.is_err());
        assert_eq!(
            target.records().1.get(&tuple.migration_id),
            Ok(Some(LedgerEntry::Admitted(tuple)))
        );
        assert_eq!(source.mark().load(), Ok(Some(SourceMark::Activated(tuple))));
        // Conflicting evidence stays for a person to look at.
        source
            .mark()
            .cas(
                Some(&SourceMark::Activated(tuple)),
                Some(SourceMark::Quarantined {
                    tuple,
                    reason: QuarantineReason::ConflictingEvidence,
                }),
            )
            .unwrap();
        assert!(source.settle(&target).is_err());
        assert_fenced(&source.0);
    }

    #[test]
    fn a_new_attempt_clears_what_an_interrupted_one_left() {
        let (source, target) = (Fixture::new(), Fixture::new());
        let settings = &target.0;
        let ready = || prepare(settings, &settings.store, ID, &peer(), &network(), None);
        ready().unwrap();
        // The copy stopped before admission.
        let (root, lock) = new_jail(settings, MARK, &name(ID)).unwrap();
        drop(lock);
        fs::write(stage_path(settings, ID), "part").unwrap();
        ready().unwrap();
        assert!(!root.exists() && absent(&stage_path(settings, ID)).unwrap());
        // The helper died after admission. Its lock is gone, so nobody can
        // activate the attempt any more, and the source gets the guest back.
        let tuple = source.activated(&target);
        target.guest();
        ready().unwrap();
        assert!(absent(&disk_path(settings, ID)).unwrap());
        let (_, mut ledger) = target.records();
        assert_eq!(
            ledger.get(&tuple.migration_id),
            Ok(Some(LedgerEntry::Aborted(tuple)))
        );
        source.guest();
        source.group("populated 0\n");
        assert!(!source.settle(&target).unwrap().moved);
        // A crash between the fence and its ledger entry published no disk.
        let orphan = DestFence {
            migration_id: MigrationId([9; 16]),
            not_after_unix_s: unix_now() + 100,
        };
        ledger.set_dest_fence(&workspace(), orphan).unwrap();
        ready().unwrap();
        // With a disk, the ledger may have lost an entry that owns it.
        ledger.set_dest_fence(&workspace(), orphan).unwrap();
        fs::write(disk_path(settings, ID), "disk").unwrap();
        let error = ready().unwrap_err();
        assert!(error.contains("try again in"), "{error}");
        fs::remove_file(disk_path(settings, ID)).unwrap();
        ready().unwrap();
        // A jail without an authorization belongs to someone else.
        fs::remove_file(target.marker().with_extension("incoming")).unwrap();
        drop(new_jail(settings, MARK, &name(ID)).unwrap());
        assert!(ready().unwrap_err().contains("jail already exists"));
    }

    #[test]
    fn a_ledger_that_was_lost_waits_for_the_attempts_it_forgot() {
        let fixture = Fixture::new();
        let (_, mut ledger) = fixture.records();
        // A new key: no attempt can name it, so there is nothing to wait for.
        let floor = ledger.floor().unwrap();
        assert!((1..=unix_now()).contains(&floor));
        refresh_floor(&mut ledger, None).unwrap();
        // The key survived and the floor did not.
        fs::remove_file(fixture.marker().with_file_name("moves").join("floor")).unwrap();
        let (_, mut ledger) = fixture.records();
        refresh_floor(&mut ledger, None).unwrap();
        assert!(ledger.floor().unwrap() > unix_now() + 200);
        refresh_floor(&mut ledger, None).unwrap();
        // The host was off for months: this clock alone proves nothing, and
        // together with the other host's clock it does.
        let path = fixture.marker().with_file_name("moves").join("floor");
        let old = unix_now() - 90 * 24 * 60 * 60;
        fs::write(&path, old.to_string()).unwrap();
        assert_eq!(
            refresh_floor(&mut ledger, None),
            Err(CoreError::ImplausibleClock)
        );
        refresh_floor(&mut ledger, Some(unix_now())).unwrap();
        assert!(ledger.floor().unwrap() > old);
    }

    struct Probe<'a> {
        settings: &'a Settings,
        checked: bool,
    }

    impl MigrationStream for Probe<'_> {
        async fn send(&mut self, frame: MigrateFrame) -> Result<(), TransportError> {
            let disk = match frame {
                MigrateFrame::HotStart { .. } => disk_path(self.settings, ID),
                MigrateFrame::Accepted { .. } => stage_path(self.settings, ID),
                MigrateFrame::Failed { .. } if self.checked => return Ok(()),
                _ => panic!("unexpected frame {frame:?}"),
            };
            assert_eq!(ID[4..6], NEIGHBOUR[4..6]);
            // Fail immediately on a leaked shard before exercising blocking lock().
            drop(DiskOwnership::lock_with(self.settings, NEIGHBOUR, true).unwrap());
            drop(DiskOwnership::lock(self.settings, NEIGHBOUR).unwrap());
            assert!(DiskOwnership::lock_with(self.settings, ID, true).is_err());
            assert!(read_file(&disk).unwrap().try_lock().is_err());
            assert!(lock_guest(self.settings, ID).is_err());
            self.checked = true;
            Ok(())
        }

        async fn recv(&mut self) -> Result<MigrateFrame, TransportError> {
            Ok(MigrateFrame::Failed {
                message: "fixture refusal".into(),
                target_stopped: true,
            })
        }
    }

    #[test]
    fn active_hot_send_releases_shard_but_excludes_same_workspace() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let root = fixture.guest();
        fs::write(
            network_path(root.parent().unwrap()),
            network().address.to_string(),
        )
        .unwrap();
        let server = api(
            &root,
            &[
                ("GET /version ", r#"{"firecracker_version":"1.18.0"}"#),
                ("GET / ", r#"{"state":"Running"}"#),
                ("GET /machine-config ", r#"{"mem_size_mib":1}"#),
                ("GET / ", r#"{"state":"Running"}"#),
            ],
        );
        let mut probe = Probe {
            settings,
            checked: false,
        };
        let peer = peer();
        let sent = send_running(settings, &settings.store, ID, &peer, false, &mut probe);
        let error = run(sent).unwrap().unwrap_err();
        assert!(probe.checked && error.source_state == SourceState::Running);
        server.join().unwrap();
        require_unfenced(&DiskOwnership::lock(settings, ID).unwrap()).unwrap();
    }

    #[test]
    fn a_machine_with_a_gpu_of_the_host_is_refused_before_anything_changes() {
        for device in ["nvidia0", "vfio", "dri"] {
            let fixture = Fixture::new();
            let settings = &fixture.0;
            let devices = fixture.guest().join("dev");
            fs::create_dir_all(devices.join("net")).unwrap();
            for usual in ["kvm", "urandom", "userfaultfd"] {
                fs::write(devices.join(usual), "").unwrap();
            }
            let host = gpu::Host::current();
            require_no_gpu(settings, &host, ID).unwrap();
            fs::write(devices.join(device), "").unwrap();

            // A stream that panics on the first frame, and an API socket that nobody answers.
            let mut stream = Probe {
                settings,
                checked: false,
            };
            let peer = peer();
            let sent = send_running(settings, &settings.store, ID, &peer, true, &mut stream);
            let error = run(sent).unwrap_err();
            assert!(error.contains("uses a GPU of this host"), "{error}");
            assert!(!stream.checked);
            require_no_gpu(settings, &host, NEIGHBOUR).unwrap();
        }
    }

    #[test]
    fn every_guest_that_cannot_move_is_refused_with_its_reason() {
        let volumes = |settings: &Settings| {
            let apps = settings.store.join(".workload-data/apps");
            fs::create_dir_all(&apps).unwrap();
            apps.join(format!("{ID}.ext4"))
        };
        type Setup<'a> = &'a dyn Fn(&Fixture);
        let cases: [(Setup, &str); 4] = [
            (
                &|host| {
                    host.guest();
                    let owner = DiskOwnership::lock(&host.0, ID).unwrap();
                    owner.set(DiskOwner::Helper).unwrap();
                },
                "network block device",
            ),
            (
                &|host| {
                    host.guest();
                    let owner = DiskOwnership::lock(&host.0, ID).unwrap();
                    owner.set(DiskOwner::Backend).unwrap();
                },
                "network block device",
            ),
            (
                &|host| fs::write(volumes(&host.0), "").unwrap(),
                "runs from a container image",
            ),
            (&|_| (), "CX sessions"),
        ];
        for (setup, reason) in cases {
            let fixture = Fixture::new();
            let settings = &fixture.0;
            setup(&fixture);
            // A stream that panics on the first frame.
            let mut stream = Probe {
                settings,
                checked: false,
            };
            let peer = peer();
            let sent = send_running(settings, &settings.store, ID, &peer, true, &mut stream);
            let error = run(sent).unwrap_err();
            assert!(error.contains(reason), "{error}");
            assert!(!stream.checked && fixture.mark().load().unwrap().is_none());
        }
    }

    #[test]
    fn active_hot_receive_releases_shard_and_cleans_up_after_refusal() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let mut probe = Probe {
            settings,
            checked: false,
        };
        let (keys, ledger) = fixture.records();
        run(receive_authorized(
            settings,
            &settings.store,
            DiskOwnership::lock(settings, ID).unwrap(),
            admission(),
            &request(),
            (ledger, &keys),
            &mut probe,
        ))
        .unwrap();
        assert!(probe.checked);
        assert!(!settings.jail(&name(ID)).exists());
        assert_eq!(fs::read_dir(local::directory(settings)).unwrap().count(), 0);
        require_unfenced(&DiskOwnership::lock(settings, ID).unwrap()).unwrap();
    }

    #[test]
    fn an_arrival_removes_only_the_disk_it_published() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let transfer = Transfer::begin(DiskOwnership::lock(settings, ID).unwrap()).unwrap();
        drop(new_jail(settings, MARK, &name(ID)).unwrap());
        let stage = stage_path(settings, ID);
        let disk = new_file(&stage).unwrap();
        disk.try_lock().unwrap();
        image(&disk);
        let mut target = Incoming {
            host: fixture.vm(),
            transfer: &transfer,
            admission: admission(),
            gateway_mac: None,
            disk: &disk,
            disk_stage: &stage,
            memory_mib: 1,
        };
        let path = disk_path(settings, ID);
        fs::write(&path, b"existing").unwrap();
        assert!(target.publish().is_err());
        target.stop().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"existing");
        fs::remove_file(&path).unwrap();
        assert_eq!(target.publish().unwrap(), path);
        assert!(!stage.exists() && read_file(&path).unwrap().try_lock().is_err());
        for _ in 0..2 {
            target.stop().unwrap();
            assert!(!path.exists() && !settings.jail(&name(ID)).exists());
        }
    }

    #[test]
    fn a_withdrawn_admission_leaves_no_fence() {
        let (source, target) = (Fixture::new(), Fixture::new());
        let tuple = source.activated(&target);
        target.guest();
        let (keys, mut ledger) = target.records();
        let mut vm = target.vm();
        vm.arriving = true;
        withdraw_admission(&mut ledger, &mut vm, &keys, &tuple.migration_id).unwrap();
        assert!(absent(&disk_path(&target.0, ID)).unwrap());
        assert!(!target.0.jail(&name(ID)).exists());
        require_unfenced(&DiskOwnership::lock(&target.0, ID).unwrap()).unwrap();
    }
}
