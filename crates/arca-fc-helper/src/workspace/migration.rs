//! Privileged host operations for File snapshot transfer over the helper's pipes.
use super::*;
use arca_fc_migrate::hot_snapshot::SourceFence as _;
use arca_fc_migrate::{
    hot_snapshot::{self, Firecracker, MEMORY_FILE, Request, STATE_FILE, SourceState},
    transport::{FramedStream, MigrateFrame, MigrationStream},
};
use rustix::fs::{Mode, OFlags};
use std::fs::File;
use std::os::unix::fs::OpenOptionsExt as _;

type Pipes = FramedStream<tokio::io::Join<tokio::io::Stdin, tokio::io::Stdout>>;

fn pipes() -> Pipes {
    FramedStream::new(tokio::io::join(tokio::io::stdin(), tokio::io::stdout()))
}

fn run<T>(work: impl std::future::Future<Output = Result<T, String>>) -> Result<T, String> {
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

fn err(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn absent(path: &Path) -> Result<bool, String> {
    match path.symlink_metadata() {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(err(error)),
    }
}

fn read_file(path: &Path) -> Result<File, String> {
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

// Both .incoming and .moved stage through <id>.tmp. Only the ownership
// guard or its successor Transfer may reap this ID's unpublished file.
fn write_migration_mark(path: &Path, contents: &str) -> Result<(), String> {
    let temp = path.with_extension("tmp");
    match fs::remove_file(&temp) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(err(error)),
    }
    write_durable_mark(path, contents).map_err(|error| {
        // Never unlink a competing exclusive create or the published mark.
        if error.kind() != io::ErrorKind::AlreadyExists {
            let _ = fs::remove_file(temp);
        }
        err(error)
    })
}

fn remove_mark(path: &Path) -> Result<(), String> {
    if !absent(path)? {
        fs::remove_file(path).map_err(err)?;
    }
    File::open(path.parent().expect("mark directory"))
        .and_then(|dir| dir.sync_all())
        .map_err(err)
}

pub(super) fn require_unfenced(owner: &DiskOwnership) -> Result<(), String> {
    if !absent(&owner.marker.with_extension("moved"))? {
        return Err("workspace migration has fenced the source disk".into());
    }
    Ok(())
}

// Under the shard, hand exclusion for this ID to a dedicated flock. Every
// ownership admission probes it without waiting. Never reacquire the shard
// under a jail or disk lock, even to change a marker or roll back a transfer.
pub(super) fn check_transfer(marker: &Path) -> Result<(), String> {
    let path = marker.with_extension("transfer");
    if !absent(&path)? {
        let previous = read_file(&path)?;
        previous
            .try_lock()
            .map_err(|_| "workspace migration in progress")?;
        // Also reaps the lock file left by a crashed helper.
        fs::remove_file(path).map_err(err)?;
    }
    Ok(())
}

struct Transfer {
    marker: PathBuf,
    _lock: File,
}

impl Transfer {
    fn begin(owner: DiskOwnership) -> Result<Self, String> {
        let lock = new_file(&owner.marker.with_extension("transfer"))?;
        lock.try_lock().map_err(err)?;
        Ok(Self {
            marker: owner.marker,
            _lock: lock,
        })
    }
}

const ACTIVATED: &str = "migration activated";
const RETIRED: &str = "target resumed";
const RESUMING: &str = "source resume authorized";

// Only successful, durable removal of a retired disk permits reuse of the ID.
// Clean alone retains the disk and therefore must retain the interlock too.
pub(super) fn remove_local(
    owner: &DiskOwnership,
    remove: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let mark = owner.marker.with_extension("moved");
    if absent(&mark)? {
        return remove();
    }
    if fs::read_to_string(&mark).map_err(err)? != RETIRED {
        return Err("resolve the fenced migration before removing its disk".into());
    }
    remove()?;
    remove_mark(&mark)
}

// Evaluate both operations before combining their results, including when
// the same storage failure affects retirement and the final audit record.
fn combine<T>(first: Result<T, String>, second: Result<(), String>) -> Result<T, String> {
    match (first, second) {
        (Err(first), Err(second)) => Err(format!("{first}; {second}")),
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(value), Ok(())) => Ok(value),
    }
}

struct Fence<'a> {
    cgroups: &'a Path,
    settings: &'a Settings,
    transfer: &'a Transfer,
    jail_name: &'a str,
}

impl hot_snapshot::SourceFence for Fence<'_> {
    fn fence(&self) -> Result<(), String> {
        write_migration_mark(&self.transfer.marker.with_extension("moved"), ACTIVATED)
    }

    fn clear_fence(&self) -> Result<(), String> {
        remove_mark(&self.transfer.marker.with_extension("moved"))
    }

    fn retire(&self) -> Result<(), String> {
        let record = write_migration_mark(&self.transfer.marker.with_extension("moved"), RETIRED)
            .map_err(|error| format!("recording retirement: {error}"));
        let stop = stop_in(self.settings, self.cgroups, self.jail_name)
            .map_err(|error| format!("stopping source: {error}"));
        combine(record, stop)
    }
}

fn stop_in(settings: &Settings, cgroups: &Path, jail: &str) -> Result<(), String> {
    end_locked(settings, cgroups, Path::new(NET_DEVICES), IP, MARK, jail)
}

fn disk_path(settings: &Settings, id: &str) -> PathBuf {
    local::directory(settings).join(format!("ws-{id}.img"))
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

enum Attachment {
    Complete(Option<File>),
    Partial,
}

// Partial removal can unlink any subset of the jail entries. Keep the backing
// disk locked and check every surviving identity, even for a retired source.
fn inspect_attachment(
    settings: &Settings,
    id: &str,
    jail: &Path,
) -> Result<(File, Attachment), String> {
    let pool = jail.join("arca-pool");
    let missing_pool = absent(&pool)?;
    if !missing_pool && io::read_to_string(read_file(&pool)?).map_err(err)? != MARK {
        return Err("Firecracker jail is not a workspace".into());
    }
    let disk = read_file(&disk_path(settings, id))?;
    disk.try_lock().map_err(err)?;
    raw_image::validate(&disk).map_err(err)?;
    let root = jail.join("root");
    if absent(&root)? {
        return Ok((disk, Attachment::Partial));
    }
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
    let path = root.join(ROOT_DISK);
    if absent(&path)? {
        return Ok((disk, Attachment::Partial));
    }
    let rootfs = read_file(&path)?;
    let image = if same_disk(&rootfs)? {
        if has_data {
            return Err("unsupported extra data disk on imported workspace".into());
        }
        None
    } else {
        if rootfs.metadata().map_err(err)?.mode() & 0o222 != 0 {
            return Err("workspace disk does not match its local writable backing file".into());
        }
        if !has_data {
            return Ok((disk, Attachment::Partial));
        }
        Some(rootfs)
    };
    if missing_pool {
        return Ok((disk, Attachment::Partial));
    }
    Ok((disk, Attachment::Complete(image)))
}

fn attached_disk(
    settings: &Settings,
    id: &str,
    jail: &Path,
) -> Result<(File, Option<File>), String> {
    let (disk, attachment) = inspect_attachment(settings, id, jail)?;
    match attachment {
        Attachment::Complete(image) => Ok((disk, image)),
        Attachment::Partial => Err("incomplete workspace jail".into()),
    }
}

// A failed API probe is never evidence of death. Under the jail lock, use
// cgroup v2 subtree membership and rmdir, which itself refuses a live group.
// Never send cgroup.kill on this path, even for a RETIRED workspace.
fn remove_empty_group(
    cgroups: &Path,
    group: &Path,
    mut remove: impl FnMut(&Path) -> io::Result<()>,
) -> Result<(), String> {
    io::read_to_string(read_file(&cgroups.join("cgroup.controllers"))?).map_err(err)?;
    match group.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(err(error)),
        Ok(meta) if !meta.is_dir() => return Err("invalid workspace cgroup".into()),
        Ok(_) => (),
    }
    let events = io::read_to_string(read_file(&group.join("cgroup.events"))?).map_err(err)?;
    let mut empty = false;
    for line in events.lines() {
        match line.split_once(' ') {
            Some(("populated", "0")) if !empty => empty = true,
            Some(("populated", _)) => {
                return Err("workspace cgroup is populated or ambiguous".into());
            }
            Some((key, value)) if !key.is_empty() && value.parse::<u64>().is_ok() => (),
            _ => return Err("invalid workspace cgroup events".into()),
        }
    }
    if !empty {
        return Err("workspace cgroup is populated or its state is unknown".into());
    }
    remove_cgroup_until(Instant::now() + END_WAIT, || remove(group)).map_err(err)
}

fn audit(marker: &Path, action: Resolution, phase: &str) -> Result<(), String> {
    let mut log = File::options()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(marker.with_extension("resolutions"))
        .map_err(err)?;
    let event = json!({
        "timestamp_ms": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(err)?.as_millis(),
        "uid": rustix::process::getuid().as_raw(),
        "sudo_uid": std::env::var("SUDO_UID").ok().and_then(|uid| uid.parse::<u32>().ok()),
        "action": action.argument(), "phase": phase,
    });
    writeln!(log, "{event}")
        .and_then(|()| log.sync_all())
        .and_then(|()| File::open(marker.parent().expect("marker directory"))?.sync_all())
        .map_err(err)
}

pub(super) fn resolve(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    action: Resolution,
) -> Result<String, String> {
    resolve_with_state(settings, cgroups, id, action, Firecracker::state)
}

fn resolve_with_state(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    action: Resolution,
    state: impl FnOnce(&Firecracker) -> Result<String, String>,
) -> Result<String, String> {
    resolve_with_cleanup(settings, cgroups, id, action, state, |path| {
        fs::remove_dir(path)
    })
}

fn resolve_with_cleanup(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    action: Resolution,
    state: impl FnOnce(&Firecracker) -> Result<String, String>,
    remove_group: impl FnMut(&Path) -> io::Result<()>,
) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    let mark = owner.marker.with_extension("moved");
    if absent(&mark)? || owner.owner()?.is_some() {
        return Err("no fenced local migration to resolve".into());
    }
    let status = fs::read_to_string(&mark).map_err(err)?;
    match (status.as_str(), action) {
        (ACTIVATED | RESUMING, _) | (RETIRED, Resolution::RetireSource) => (),
        (RETIRED, _) => return Err("target resumed; source must remain retired".into()),
        _ => return Err("unknown migration fence".into()),
    }
    let transfer = Transfer::begin(owner)?;
    audit(&transfer.marker, action, "requested")?;
    let result = (|| {
        let jail_name = name(id);
        let jail = settings.jail(&jail_name);
        let lock = lock_jail_with(&jail, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
        if lock.is_none() {
            // A prior cleanup may already have stopped and removed this jail.
            if action != Resolution::RetireSource
                || !absent(&jail)?
                || !absent(&cgroup(cgroups, &jail_name))?
            {
                return Err("source jail is busy or missing".into());
            }
            io::read_to_string(read_file(&cgroups.join("cgroup.controllers"))?).map_err(err)?;
            write_migration_mark(&mark, RETIRED)?;
            return Ok(SourceState::Stopped);
        }
        if !local::private_dir(&local::directory(settings))? {
            return Err("missing local disk directory".into());
        }
        let (_disk, attachment) = inspect_attachment(settings, id, &jail)?;
        let vm = Firecracker {
            root: jail.join("root"),
            network_overrides: Vec::new(),
        };
        let observed = match attachment {
            Attachment::Complete(_) => state(&vm),
            Attachment::Partial if status == RETIRED => {
                Err("partially removed retired jail".into())
            }
            Attachment::Partial => return Err("incomplete workspace jail".into()),
        };
        if action == Resolution::RetireSource
            && let Err(probe) = &observed
        {
            remove_empty_group(cgroups, &cgroup(cgroups, &jail_name), remove_group)
                .map_err(|why| format!("{probe}; cannot confirm source cleanup: {why}"))?;
            // Persist retirement before removing any further identity evidence.
            write_migration_mark(&mark, RETIRED)?;
            clean_tap(settings, &jail, &jail_name)?;
            remove_jail(&jail)?;
            return Ok(SourceState::Stopped);
        }
        match observed?.as_str() {
            "Paused" => (),
            // A prior PATCH may have succeeded before the helper lost the
            // response or exited. Only finish a previously authorized resume.
            "Running" if status == RESUMING && action == Resolution::ResumeSource => {
                remove_mark(&mark)?;
                return Ok(SourceState::Running);
            }
            _ => return Err("fenced source must be Paused".into()),
        }
        match action {
            Resolution::RetireSource => {
                Fence {
                    settings,
                    cgroups,
                    transfer: &transfer,
                    jail_name: &jail_name,
                }
                .retire()?;
                Ok(SourceState::Stopped)
            }
            Resolution::ResumeSource => {
                // Operator attests that the destination is stopped and cannot activate.
                write_migration_mark(&mark, RESUMING)?;
                let resumed = arca_fc_api::call(
                    &vm.root.join(API_SOCKET),
                    "PATCH",
                    "/vm",
                    Some(&json!({"state":"Resumed"})),
                );
                if vm.state()? != "Running" {
                    return Err(resumed
                        .err()
                        .map(err)
                        .unwrap_or_else(|| "source did not resume".into()));
                }
                remove_mark(&mark)?;
                Ok(SourceState::Running)
            }
        }
    })();
    let outcome = audit(
        &transfer.marker,
        action,
        if result.is_ok() {
            "completed"
        } else {
            "failed"
        },
    );
    let source_state = combine(result, outcome)?;
    Ok(json!({"action": action.argument(), "source_state": source_state}).to_string())
}

async fn send_running(
    settings: &Settings,
    id: &str,
    precopy: bool,
    stream: &mut impl MigrationStream,
) -> Result<hot_snapshot::Outcome, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    require_unfenced(&owner)?;
    if owner.owner()?.is_some() || !local::private_dir(&local::directory(settings))? {
        return Err("migration requires a local writable workspace disk".into());
    }
    let transfer = Transfer::begin(owner)?;
    let jail_name = name(id);
    let jail = settings.jail(&jail_name);
    let _jail_lock = lock_jail_with(&jail, rustix::fs::FlockOperation::NonBlockingLockExclusive)?
        .ok_or("workspace jail is busy or missing")?;
    let (disk, rootfs) = attached_disk(settings, id, &jail)?;
    let rootfs_sha256 = match rootfs {
        Some(file) => Some(hot_snapshot::sha256(&file).await?),
        None => None,
    };
    let root = jail.join("root");
    let vm = Firecracker {
        root,
        network_overrides: Vec::new(),
    };
    let fence = Fence {
        settings,
        cgroups: Path::new(CGROUPS),
        transfer: &transfer,
        jail_name: &jail_name,
    };
    Ok(hot_snapshot::send_snapshot(
        stream,
        hot_snapshot::Source {
            vm: &vm,
            disk: &disk,
            workspace: id,
            guest_address: Some(current_address(&jail)?),
            rootfs_sha256,
            precopy,
            fence: &fence,
        },
    )
    .await)
}

pub(super) fn send(settings: &Settings, id: &str, precopy: bool) -> Result<String, String> {
    run(async {
        let mut stream = pipes();
        let result = send_running(settings, id, precopy, &mut stream)
            .await
            .unwrap_or_else(|cause| {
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    peer: String,
    network: WorkspaceNetwork,
    rootfs: Option<String>,
}

pub(super) fn prepare(
    settings: &Settings,
    id: &str,
    peer: &str,
    net: &WorkspaceNetwork,
    rootfs: Option<&str>,
) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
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
    write_migration_mark(
        &owner.marker.with_extension("incoming"),
        &serde_json::to_string(&admission).map_err(err)?,
    )?;
    Ok(String::new())
}

struct Incoming<'a> {
    settings: &'a Settings,
    id: &'a str,
    transfer: &'a Transfer,
    cgroups: &'a Path,
    admission: Admission,
    vm: Firecracker,
    disk: &'a File,
    disk_stage: &'a Path,
    published: bool,
    memory_mib: u64,
}

impl Incoming<'_> {
    fn publish(&mut self) -> Result<PathBuf, String> {
        raw_image::validate(self.disk).map_err(err)?;
        let disk = disk_path(self.settings, self.id);
        fs::hard_link(self.disk_stage, &disk).map_err(err)?;
        self.published = true;
        remove_mark(self.disk_stage)?;
        Ok(disk)
    }
}

impl hot_snapshot::Target for Incoming<'_> {
    fn prepare(&mut self) -> Result<(), String> {
        let disk = self.publish()?;
        let net = &self.admission.network;
        let uid = workspace_uid(self.settings.uid_base, net.address);
        let root = &self.vm.root;
        chown(&disk, uid, self.settings.gid)?;
        let drive = if self.admission.rootfs.is_some() {
            DATA_DISK
        } else {
            ROOT_DISK
        };
        fs::hard_link(&disk, root.join(drive)).map_err(err)?;
        for path in [MEMORY_FILE, STATE_FILE] {
            chown(&root.join(path), uid, self.settings.gid)?;
        }
        launch_with_console(
            self.settings,
            root,
            self.id,
            net,
            uid,
            Some(self.memory_mib),
        )?;
        arca_fc_api::wait_socket(&root.join(API_SOCKET), Duration::from_secs(10)).map_err(err)?;
        // One authorization covers one attempt that reaches the activation boundary.
        remove_mark(&self.transfer.marker.with_extension("incoming"))
    }

    fn vm(&self) -> &Firecracker {
        &self.vm
    }

    fn abort(&mut self) -> Result<(), String> {
        stop_in(self.settings, self.cgroups, &name(self.id))?;
        if self.published {
            remove_mark(&disk_path(self.settings, self.id))?;
            self.published = false;
        }
        Ok(())
    }
}

async fn accept(
    settings: &Settings,
    id: &str,
    peer: &str,
    stream: &mut impl MigrationStream,
) -> Result<(), String> {
    let request = tokio::time::timeout(Duration::from_secs(10), stream.recv())
        .await
        .map_err(err)?
        .map_err(err)?;
    let MigrateFrame::HotStart { request } = request else {
        return Err("missing hot migration request".into());
    };
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    require_unfenced(&owner)?;
    let admission: Admission = serde_json::from_slice(
        &fs::read(owner.marker.with_extension("incoming"))
            .map_err(|_| "workspace has no local migration authorization")?,
    )
    .map_err(err)?;
    if request.workspace != id
        || peer != admission.peer
        || request.guest_address != Some(admission.network.address)
    {
        return Err(
            "migration request differs from authorized workspace, peer or guest address".into(),
        );
    }
    owner.require_local(id)?;
    receive_authorized(
        settings,
        Path::new(CGROUPS),
        owner,
        admission,
        &request,
        stream,
    )
    .await
}

async fn receive_authorized(
    settings: &Settings,
    cgroups: &Path,
    owner: DiskOwnership,
    admission: Admission,
    request: &Request,
    stream: &mut impl MigrationStream,
) -> Result<(), String> {
    // accept verified the request ID against this ownership lock and admission.
    let id = &request.workspace;
    local::refuse_existing(settings, id)?;
    let jail_name = name(id);
    if !absent(&cgroup(cgroups, &jail_name))? {
        return Err("destination Firecracker cgroup still exists".into());
    }
    let transfer = Transfer::begin(owner)?;
    local::ensure_directory(settings)?;
    let disk_stage = local::directory(settings).join(format!(".ws-{id}.hot"));
    let staged = new_file(&disk_stage)?;
    let result = receive_into_jail(
        settings,
        cgroups,
        &transfer,
        admission,
        request,
        (&staged, &disk_stage),
        stream,
    )
    .await;
    match fs::remove_file(&disk_stage) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => eprintln!("arca-fc-helper: removing migration stage: {error}"),
    }
    result
}

async fn receive_into_jail(
    settings: &Settings,
    cgroups: &Path,
    transfer: &Transfer,
    admission: Admission,
    request: &Request,
    (disk, disk_stage): (&File, &Path),
    stream: &mut impl MigrationStream,
) -> Result<(), String> {
    let id = &request.workspace;
    let jail_name = name(id);
    let (root, _lock) = new_jail(settings, MARK, &jail_name)?;
    let setup = async {
        disk.try_lock().map_err(err)?;
        let rootfs = match &admission.rootfs {
            Some(image) => {
                snapshot::link_read_only(
                    &settings.images.join(file_ok(image)?),
                    &root.join(ROOT_DISK),
                )?;
                Some(hot_snapshot::sha256(&read_file(&root.join(ROOT_DISK))?).await?)
            }
            None => None,
        };
        if rootfs != request.rootfs_sha256 {
            return Err("destination rootfs SHA-256 differs from source".into());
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
            return Err(match stop_in(settings, cgroups, &jail_name) {
                Ok(()) => cause,
                Err(error) => format!("{cause}; cleaning destination jail: {error}"),
            });
        }
    };

    let vm = Firecracker {
        root,
        network_overrides: vec![("eth0".into(), workspace_tap(id))],
    };
    let mut target = Incoming {
        settings,
        id,
        transfer,
        cgroups,
        admission,
        vm,
        disk,
        disk_stage,
        published: false,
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
    )
    .await;
    if result.is_ok() {
        // Firecracker holds the mapped File memory open independently of the name.
        for path in [MEMORY_FILE, STATE_FILE] {
            if let Err(error) = fs::remove_file(target.vm.root.join(path)) {
                eprintln!("arca-fc-helper: removing verified snapshot stage: {error}");
            }
        }
    }
    // The engine already sent the terminal reply and performed any safe cleanup.
    if let Err(error) = result {
        eprintln!("arca-fc-helper: hot receive: {error}");
    }
    Ok(())
}

pub(super) fn receive(settings: &Settings, id: &str, peer: &str) -> Result<String, String> {
    run(async {
        let mut stream = pipes();
        if let Err(message) = accept(settings, id, peer, &mut stream).await {
            let reply = MigrateFrame::Failed {
                message: message.chars().take(512).collect(),
                target_stopped: false,
            };
            tokio::time::timeout(Duration::from_secs(10), stream.send(reply))
                .await
                .map_err(err)?
                .map_err(err)?;
        }
        Ok(String::new())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arca_fc_migrate::{hot_snapshot::Target as _, transport::TransportError};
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

    fn admission() -> Admission {
        Admission {
            peer: "a".repeat(64),
            network: network(),
            rootfs: None,
        }
    }

    fn request() -> Request {
        Request {
            workspace: ID.into(),
            guest_address: Some(network().address),
            rootfs_sha256: None,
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
            });
            fs::write(fixture.0.store.join("cgroup.controllers"), "").unwrap();
            local::ensure_directory(&fixture.0).unwrap();
            fixture
        }

        fn transfer(&self) -> Transfer {
            Transfer::begin(DiskOwnership::lock(&self.0, ID).unwrap()).unwrap()
        }

        fn source(&self) -> PathBuf {
            let (root, _lock) = new_jail(&self.0, MARK, &name(ID)).unwrap();
            let disk = disk_path(&self.0, ID);
            image(&new_file(&disk).unwrap());
            fs::hard_link(disk, root.join(ROOT_DISK)).unwrap();
            root
        }

        fn source_fence<'a>(&'a self, transfer: &'a Transfer, jail_name: &'a str) -> Fence<'a> {
            Fence {
                settings: &self.0,
                cgroups: &self.0.store,
                transfer,
                jail_name,
            }
        }

        fn fenced_jail(&self, status: &str) -> (PathBuf, PathBuf) {
            let root = self.source();
            let jail = root.parent().unwrap().to_owned();
            assert!(absent(&network_path(&jail)).unwrap());
            let transfer = self.transfer();
            let mark = transfer.marker.with_extension("moved");
            write_migration_mark(&mark, status).unwrap();
            (jail, mark)
        }

        fn unreachable(&self, action: Resolution) -> Result<String, String> {
            resolve_with_state(&self.0, &self.0.store, ID, action, |_| {
                Err("API unavailable".into())
            })
        }

        fn retire_paused(&self) -> Result<String, String> {
            resolve_with_state(&self.0, &self.0.store, ID, Resolution::RetireSource, |_| {
                Ok("Paused".into())
            })
        }
    }

    fn image(file: &File) {
        file.set_len(4096).unwrap();
        file.write_all_at(&[0x53, 0xef], 1080).unwrap();
    }

    #[test]
    fn retire_dead_source_with_absent_group_is_repeatable() {
        let fixture = Fixture::new();
        let (jail, mark) = fixture.fenced_jail(ACTIVATED);
        for _ in 0..2 {
            let reply = fixture.unreachable(Resolution::RetireSource).unwrap();
            assert!(reply.contains("stopped"));
            assert!(absent(&jail).unwrap());
            assert_eq!(fs::read_to_string(&mark).unwrap(), RETIRED);
            assert!(disk_path(&fixture.0, ID).is_file());
        }
    }

    #[test]
    fn retire_dead_source_removes_empty_group_without_kill() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let (jail, mark) = fixture.fenced_jail(RETIRED);
        let group = cgroup(&settings.store, &name(ID));
        fs::create_dir_all(&group).unwrap();
        fs::write(group.join("cgroup.events"), "populated 0\n").unwrap();
        fs::write(group.join("cgroup.kill"), "").unwrap();
        let retire = |remove: fn(&Path) -> io::Result<()>| {
            resolve_with_cleanup(
                settings,
                &settings.store,
                ID,
                Resolution::RetireSource,
                |_| Err("API unavailable".into()),
                remove,
            )
        };
        assert!(
            retire(|_| Err(io::Error::other("rmdir failed")))
                .unwrap_err()
                .contains("rmdir failed")
        );
        assert!(jail.is_dir() && group.is_dir());
        assert_eq!(fs::read_to_string(&mark).unwrap(), RETIRED);
        retire(|path| {
            // Emulate cgroupfs dropping its virtual files on rmdir.
            assert_eq!(fs::read(path.join("cgroup.kill"))?, b"");
            fs::remove_file(path.join("cgroup.kill"))?;
            fs::remove_file(path.join("cgroup.events"))?;
            fs::remove_dir(path)
        })
        .unwrap();
        assert!(absent(&group).unwrap() && absent(&jail).unwrap());
        assert_eq!(fs::read_to_string(mark).unwrap(), RETIRED);
    }

    #[test]
    fn retire_unreachable_source_refuses_uncertain_cgroups() {
        for status in [ACTIVATED, RETIRED] {
            let fixture = Fixture::new();
            let (jail, mark) = fixture.fenced_jail(status);
            let group = cgroup(&fixture.0.store, &name(ID));
            let refuse = || {
                let error = fixture.unreachable(Resolution::RetireSource).unwrap_err();
                assert!(error.contains("API unavailable") && error.contains("cannot confirm"));
                assert_eq!(fs::read_to_string(&mark).unwrap(), status);
                assert_eq!(fs::read_to_string(jail.join("arca-pool")).unwrap(), MARK);
                assert!(jail.join("root").join(ROOT_DISK).is_file());
            };
            fs::create_dir_all(&group).unwrap();
            let events = group.join("cgroup.events");
            let kill = group.join("cgroup.kill");
            fs::write(&kill, "").unwrap();
            refuse(); // Missing events.
            for text in [
                "populated 1\n",
                "frozen 0\n",
                "populated x\n",
                "populated 0\npopulated 1\n",
                "populated 0 extra\n",
                "populated 0\ninvalid\n",
            ] {
                fs::write(&events, text).unwrap();
                refuse();
                assert_eq!(fs::read(&kill).unwrap(), b"");
            }
            fs::write(&events, "populated 0\n").unwrap();
            let other = group.with_extension("other");
            fs::rename(&group, &other).unwrap();
            std::os::unix::fs::symlink(&other, &group).unwrap();
            refuse();
            fs::remove_file(&group).unwrap();
            fs::write(&group, "").unwrap();
            refuse();
            fs::remove_file(&group).unwrap();
            fs::remove_file(fixture.0.store.join("cgroup.controllers")).unwrap();
            refuse();
        }
    }

    #[test]
    fn retire_partial_jail_requires_retired_identity_and_empty_group() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let (jail, mark) = fixture.fenced_jail(ACTIVATED);
        let pool = jail.join("arca-pool");
        fs::remove_file(jail.join("root").join(ROOT_DISK)).unwrap();
        let retire = || fixture.unreachable(Resolution::RetireSource);
        assert!(retire().is_err());
        assert_eq!(fs::read_to_string(&mark).unwrap(), ACTIVATED);
        {
            let transfer = fixture.transfer();
            write_migration_mark(&transfer.marker.with_extension("moved"), RETIRED).unwrap();
        }
        fs::write(&pool, "another pool").unwrap();
        assert!(retire().unwrap_err().contains("not a workspace"));
        assert_eq!(fs::read_to_string(&pool).unwrap(), "another pool");
        fs::write(&pool, MARK).unwrap();
        let disk = read_file(&disk_path(settings, ID)).unwrap();
        disk.try_lock().unwrap();
        assert!(retire().is_err());
        drop(disk);
        let group = cgroup(&settings.store, &name(ID));
        fs::create_dir_all(&group).unwrap();
        fs::write(group.join("cgroup.events"), "populated 1\n").unwrap();
        assert!(retire().is_err());
        assert!(jail.is_dir());
        fs::remove_dir_all(group).unwrap();
        let jail_lock = lock_jail(&jail).unwrap().unwrap();
        assert!(retire().is_err());
        drop(jail_lock);
        retire().unwrap();
        assert!(absent(&jail).unwrap());
        assert_eq!(fs::read_to_string(mark).unwrap(), RETIRED);

        let fixture = Fixture::new();
        let (jail, mark) = fixture.fenced_jail(RETIRED);
        fs::remove_file(jail.join("arca-pool")).unwrap();
        fs::remove_dir_all(jail.join("root")).unwrap();
        let group = cgroup(&fixture.0.store, &name(ID));
        fs::create_dir_all(&group).unwrap();
        fs::write(group.join("cgroup.events"), "populated 1\n").unwrap();
        assert!(fixture.unreachable(Resolution::RetireSource).is_err());
        assert!(jail.is_dir());
        fs::remove_dir_all(group).unwrap();
        fixture.unreachable(Resolution::RetireSource).unwrap();
        assert!(absent(&jail).unwrap());
        assert_eq!(fs::read_to_string(mark).unwrap(), RETIRED);
    }

    #[test]
    fn resume_never_uses_dead_source_cleanup() {
        for status in [ACTIVATED, RESUMING, RETIRED] {
            let fixture = Fixture::new();
            let (jail, mark) = fixture.fenced_jail(status);
            let group = cgroup(&fixture.0.store, &name(ID));
            fs::create_dir_all(&group).unwrap();
            fs::write(group.join("cgroup.events"), "populated 0\n").unwrap();
            let error = fixture.unreachable(Resolution::ResumeSource).unwrap_err();
            if status == RETIRED {
                assert_eq!(error, "target resumed; source must remain retired");
            } else {
                assert_eq!(error, "API unavailable");
            }
            assert_eq!(fs::read_to_string(&mark).unwrap(), status);
            assert!(jail.is_dir() && group.is_dir());
            fs::remove_dir_all(&jail).unwrap();
            fs::remove_dir_all(group).unwrap();
            assert!(fixture.unreachable(Resolution::ResumeSource).is_err());
            assert_eq!(fs::read_to_string(mark).unwrap(), status);
        }
    }

    #[test]
    fn retirement_record_failure_still_removes_jail() {
        for via_resolve in [false, true] {
            let fixture = Fixture::new();
            let settings = &fixture.0;
            fixture.source();
            let transfer = fixture.transfer();
            let jail_name = name(ID);
            let jail = settings.jail(&jail_name);
            let mark = transfer.marker.with_extension("moved");
            let tmp = transfer.marker.with_extension("tmp");
            let fence = fixture.source_fence(&transfer, &jail_name);
            fence.fence().unwrap();
            // A directory is never reaped as an orphaned temporary file.
            fs::create_dir(&tmp).unwrap();
            let error = if via_resolve {
                drop(transfer);
                fixture.retire_paused().unwrap_err()
            } else {
                let _lock = lock_jail(&jail).unwrap().unwrap();
                let error = fence.retire().unwrap_err();
                drop(transfer);
                error
            };
            assert!(error.contains("recording retirement"));
            assert!(absent(&jail).unwrap());
            assert_eq!(fs::read_to_string(&mark).unwrap(), ACTIVATED);
            assert_eq!(
                resolve(settings, &settings.store, ID, Resolution::ResumeSource).unwrap_err(),
                "source jail is busy or missing"
            );
            fs::remove_dir(tmp).unwrap();
            resolve(settings, &settings.store, ID, Resolution::RetireSource).unwrap();
            assert_eq!(fs::read_to_string(mark).unwrap(), RETIRED);
        }
    }

    #[test]
    fn retirement_stop_failure_keeps_retired_mark() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let root = fixture.source();
        let transfer = fixture.transfer();
        let mark = transfer.marker.with_extension("moved");
        fixture.source_fence(&transfer, &name(ID)).fence().unwrap();
        drop(transfer);
        let controllers = settings.store.join("cgroup.controllers");
        fs::remove_file(&controllers).unwrap();
        let error = fixture.retire_paused().unwrap_err();
        assert!(error.contains("stopping source") && error.contains("cgroup.controllers"));
        assert_eq!(fs::read_to_string(&mark).unwrap(), RETIRED);
        assert!(root.is_dir());
        assert_eq!(
            resolve(settings, &settings.store, ID, Resolution::ResumeSource).unwrap_err(),
            "target resumed; source must remain retired"
        );
        fs::write(controllers, "").unwrap();
        fixture.retire_paused().unwrap();
        assert!(!root.exists());
        assert_eq!(fs::read_to_string(mark).unwrap(), RETIRED);
    }

    #[test]
    fn dual_retirement_failure_preserves_resumed_receipt() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let root = fixture.source();
        let transfer = fixture.transfer();
        let jail_name = name(ID);
        let _lock = lock_jail(&settings.jail(&jail_name)).unwrap().unwrap();
        let fence = fixture.source_fence(&transfer, &jail_name);
        fence.fence().unwrap();
        fs::create_dir(transfer.marker.with_extension("tmp")).unwrap();
        fs::remove_file(settings.store.join("cgroup.controllers")).unwrap();
        let mut receipt = hot_snapshot::Receipt {
            mode: "snapshot-pause".into(),
            precopy_ms: 0,
            initial_snapshot_pause_ms: 0,
            switchover_pause_ms: 0,
            total_ms: 0,
            memory_bytes: 0,
            disk_bytes: 0,
            disk_sha256: String::new(),
            disk_verified: true,
            target_resumed: false,
            source_cleanup_error: None,
            uffd_used: false,
            source_state: SourceState::Unknown,
        };
        receipt.record_resumed(&fence, || Ok("Paused".into()));
        assert!(receipt.target_resumed);
        let error = receipt.source_cleanup_error.unwrap();
        let mark_error = io::Error::from(rustix::io::Errno::ISDIR);
        assert!(error.contains(&format!("recording retirement: {mark_error}")));
        assert!(error.contains("stopping source") && error.contains("cgroup.controllers"));
        // PausedFenced still allows an operator-attested resume with ACTIVATED.
        assert_eq!(receipt.source_state, SourceState::PausedFenced);
        assert!(root.is_dir());
        assert_eq!(
            fs::read_to_string(transfer.marker.with_extension("moved")).unwrap(),
            ACTIVATED
        );
    }

    #[test]
    fn orphaned_mark_temp_is_reaped_only_for_locked_id() {
        let fixture = Fixture::new();
        let transfer = fixture.transfer();
        let neighbor =
            Transfer::begin(DiskOwnership::lock(&fixture.0, NEIGHBOUR).unwrap()).unwrap();
        let adjacent = neighbor.marker.with_extension("tmp");
        fs::write(&adjacent, "in progress").unwrap();
        let temp = transfer.marker.with_extension("tmp");
        let mark = transfer.marker.with_extension("moved");
        fs::write(&temp, "partial").unwrap();
        assert!(DiskOwnership::lock_with(&fixture.0, ID, true).is_err());
        assert_eq!(fs::read_to_string(&temp).unwrap(), "partial");
        let jail_name = name(ID);
        let fence = fixture.source_fence(&transfer, &jail_name);
        fence.fence().unwrap();
        assert!(absent(&temp).unwrap());
        assert_eq!(fs::read_to_string(&mark).unwrap(), ACTIVATED);
        assert_eq!(fs::read_to_string(adjacent).unwrap(), "in progress");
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

    #[test]
    fn migration_commands_round_trip() {
        let peer = admission().peer;
        for command in [
            WorkspaceCommand::HotSend {
                id: ID.into(),
                precopy: true,
            },
            WorkspaceCommand::HotSend {
                id: ID.into(),
                precopy: false,
            },
            WorkspaceCommand::HotReceive {
                id: ID.into(),
                peer: peer.clone(),
            },
            WorkspaceCommand::HotPrepare {
                id: ID.into(),
                peer: peer.clone(),
                network: network(),
                rootfs: None,
            },
            WorkspaceCommand::HotPrepare {
                id: ID.into(),
                peer,
                network: network(),
                rootfs: Some("base.ext4".into()),
            },
            WorkspaceCommand::HotResolve {
                id: ID.into(),
                action: Resolution::ResumeSource,
            },
            WorkspaceCommand::HotResolve {
                id: ID.into(),
                action: Resolution::RetireSource,
            },
        ] {
            let command = Command::Workspace(command);
            assert_eq!(Command::parse(&command.args()).unwrap(), command);
        }
        assert!(WorkspaceCommand::parse(&["hot-resolve", ID, "both"]).is_err());
        assert!(WorkspaceCommand::parse(&["hot-receive", ID, "bad"]).is_err());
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
            accept(settings, ID, peer, &mut stream).await
        })
        .unwrap_err()
    }

    #[test]
    fn admission_checks_each_authorized_field() {
        let Fixture(ref settings) = Fixture::new();
        let owner = DiskOwnership::lock(settings, ID).unwrap();
        let admission = admission();
        write_durable_mark(
            &owner.marker.with_extension("incoming"),
            &serde_json::to_string(&admission).unwrap(),
        )
        .unwrap();
        drop(owner);
        for (peer, req) in [
            ("b".repeat(64), request()),
            (
                admission.peer.clone(),
                Request {
                    workspace: NEIGHBOUR.into(),
                    ..request()
                },
            ),
            (
                admission.peer,
                Request {
                    guest_address: Some(Ipv4Addr::UNSPECIFIED),
                    ..request()
                },
            ),
        ] {
            assert!(refusal(settings, &peer, req).contains("differs from authorized"));
        }
        assert!(absent(&settings.jail(&name(ID))).unwrap());
    }

    fn assert_fenced(settings: &Settings) {
        let peer = admission().peer;
        assert!(
            boot_local(settings, ID, "kernel", None, &network(), None)
                .unwrap_err()
                .contains("fenced")
        );
        assert!(
            prepare(settings, ID, &peer, &network(), None)
                .unwrap_err()
                .contains("fenced")
        );
        assert!(refusal(settings, &peer, request()).contains("fenced"));
        let mut output = vec![];
        export_disk(settings, &settings.store, ID, &mut io::empty(), &mut output).unwrap();
        let reply: serde_json::Value = raw_image::read_frame(&mut output.as_slice()).unwrap();
        assert_eq!(reply["ok"], false);
        assert!(reply["error"].as_str().unwrap().contains("fenced"));
    }

    #[test]
    fn fence_survives_unlock_and_blocks_stale_disk_until_rollback() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        image(&new_file(&disk_path(settings, ID)).unwrap());
        let jail_name = name(ID);
        fixture
            .source_fence(&fixture.transfer(), &jail_name)
            .fence()
            .unwrap();
        assert_fenced(settings);
        let owner = DiskOwnership::lock(settings, ID).unwrap();
        assert!(remove_local(&owner, || panic!("unresolved disk removal")).is_err());
        drop(owner);
        fixture
            .source_fence(&fixture.transfer(), &jail_name)
            .clear_fence()
            .unwrap();
        require_unfenced(&DiskOwnership::lock(settings, ID).unwrap()).unwrap();
    }

    struct Probe<'a> {
        settings: &'a Settings,
        checked: bool,
    }

    impl MigrationStream for Probe<'_> {
        async fn send(&mut self, frame: MigrateFrame) -> Result<(), TransportError> {
            let disk = match frame {
                MigrateFrame::HotStart { .. } => disk_path(self.settings, ID),
                MigrateFrame::Ready => {
                    local::directory(self.settings).join(format!(".ws-{ID}.hot"))
                }
                MigrateFrame::Failed {
                    target_stopped: true,
                    ..
                } if self.checked => return Ok(()),
                _ => panic!("unexpected frame {frame:?}"),
            };
            assert_eq!(ID[4..6], NEIGHBOUR[4..6]);
            // Fail immediately on a leaked shard before exercising blocking lock().
            drop(DiskOwnership::lock_with(self.settings, NEIGHBOUR, true).unwrap());
            drop(DiskOwnership::lock(self.settings, NEIGHBOUR).unwrap());
            assert!(DiskOwnership::lock_with(self.settings, ID, true).is_err());
            assert!(read_file(&disk).unwrap().try_lock().is_err());
            assert!(
                lock_jail_with(
                    &self.settings.jail(&name(ID)),
                    rustix::fs::FlockOperation::NonBlockingLockExclusive
                )
                .unwrap()
                .is_none()
            );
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
        let root = fixture.source();
        fs::write(
            network_path(root.parent().unwrap()),
            network().address.to_string(),
        )
        .unwrap();
        let server = api(
            &root,
            &[
                ("GET / ", r#"{"state":"Running"}"#),
                ("GET /machine-config ", r#"{"mem_size_mib":1}"#),
                ("GET / ", r#"{"state":"Running"}"#),
            ],
        );
        let mut probe = Probe {
            settings,
            checked: false,
        };
        let result = run(send_running(settings, ID, false, &mut probe)).unwrap();
        assert!(probe.checked && result.is_err());
        server.join().unwrap();
        drop(DiskOwnership::lock(settings, ID).unwrap());
    }

    #[test]
    fn active_hot_receive_releases_shard_and_cleans_up_after_refusal() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let mut probe = Probe {
            settings,
            checked: false,
        };
        run(receive_authorized(
            settings,
            &settings.store,
            DiskOwnership::lock(settings, ID).unwrap(),
            admission(),
            &request(),
            &mut probe,
        ))
        .unwrap();
        assert!(probe.checked);
        assert!(!settings.jail(&name(ID)).exists());
        assert_eq!(fs::read_dir(local::directory(settings)).unwrap().count(), 0);
        drop(DiskOwnership::lock(settings, ID).unwrap());
    }

    #[test]
    fn incoming_publication_and_abort_remove_only_owned_files() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let transfer = fixture.transfer();
        let (root, _lock) = new_jail(settings, MARK, &name(ID)).unwrap();
        let stage = local::directory(settings).join("stage");
        let disk = new_file(&stage).unwrap();
        disk.try_lock().unwrap();
        image(&disk);
        let mut target = Incoming {
            settings,
            id: ID,
            transfer: &transfer,
            cgroups: &settings.store,
            admission: admission(),
            vm: Firecracker {
                root,
                network_overrides: vec![],
            },
            disk: &disk,
            disk_stage: &stage,
            published: false,
            memory_mib: 1,
        };
        let path = disk_path(settings, ID);
        fs::write(&path, b"existing").unwrap();
        assert!(target.publish().is_err());
        assert!(!target.published);
        assert_eq!(fs::read(&path).unwrap(), b"existing");
        fs::remove_file(&path).unwrap();
        assert_eq!(target.publish().unwrap(), path);
        assert!(!stage.exists() && target.published);
        assert!(read_file(&path).unwrap().try_lock().is_err());
        assert!(DiskOwnership::lock_with(settings, NEIGHBOUR, true).is_ok());
        target.abort().unwrap();
        assert!(!target.published && !path.exists() && !settings.jail(&name(ID)).exists());
    }

    #[test]
    fn interrupted_resume_only_clears_after_authorization_and_running_check() {
        let fixture = Fixture::new();
        let settings = &fixture.0;
        let root = fixture.source();
        let marker = DiskOwnership::lock(settings, ID).unwrap().marker;
        let mark = marker.with_extension("moved");
        write_durable_mark(&mark, ACTIVATED).unwrap();
        let server = api(
            &root,
            &[
                ("GET / ", r#"{"state":"Running"}"#),
                ("GET / ", r#"{"state":"Paused"}"#),
                ("PATCH /vm ", ""),
                ("GET / ", "{}"),
                ("GET / ", r#"{"state":"Running"}"#),
            ],
        );
        let resume = || resolve(settings, &settings.store, ID, Resolution::ResumeSource);
        assert!(resume().is_err());
        assert_eq!(fs::read_to_string(&mark).unwrap(), ACTIVATED);
        assert!(resume().is_err());
        assert_eq!(fs::read_to_string(&mark).unwrap(), RESUMING);
        assert_fenced(settings);
        assert!(resume().unwrap().contains("running"));
        assert!(absent(&mark).unwrap());
        server.join().unwrap();
    }

    #[test]
    fn resolve_paused_source_audits_resume_and_retirement() {
        for action in [Resolution::RetireSource, Resolution::ResumeSource] {
            let fixture = Fixture::new();
            let settings = &fixture.0;
            let root = fixture.source();
            assert!(resolve(settings, &settings.store, ID, action).is_err());
            let marker = DiskOwnership::lock(settings, ID).unwrap().marker;
            write_durable_mark(&marker.with_extension("moved"), ACTIVATED).unwrap();
            let server = api(
                &root,
                match action {
                    Resolution::RetireSource => &[("GET / ", r#"{"state":"Paused"}"#)],
                    Resolution::ResumeSource => &[
                        ("GET / ", r#"{"state":"Paused"}"#),
                        ("PATCH /vm ", ""),
                        ("GET / ", r#"{"state":"Running"}"#),
                    ],
                },
            );
            let reply = resolve(settings, &settings.store, ID, action).unwrap();
            server.join().unwrap();
            let audit = fs::read_to_string(marker.with_extension("resolutions")).unwrap();
            assert!(audit.contains("requested") && audit.contains("completed"));
            assert!(audit.contains(action.argument()));
            match action {
                Resolution::ResumeSource => {
                    assert!(reply.contains("running") && root.exists());
                    require_unfenced(&DiskOwnership::lock(settings, ID).unwrap()).unwrap();
                }
                Resolution::RetireSource => {
                    assert!(reply.contains("stopped") && !root.exists());
                    assert_fenced(settings);
                    assert!(
                        resolve(settings, &settings.store, ID, Resolution::ResumeSource)
                            .unwrap_err()
                            .contains("target resumed")
                    );
                    let owner = DiskOwnership::lock(settings, ID).unwrap();
                    assert!(remove_local(&owner, || Err("removal failed".into())).is_err());
                    assert!(require_unfenced(&owner).is_err());
                    remove_local(&owner, || remove_mark(&disk_path(settings, ID))).unwrap();
                    require_unfenced(&owner).unwrap();
                    local::refuse_existing(settings, ID).unwrap();
                    local::create(settings, ID).unwrap();
                    require_unfenced(&owner).unwrap();
                }
            }
        }
    }
}
