//! Firecracker migration protocol, with separate source and destination entry points.
#![forbid(unsafe_code)]

use crate::{
    MigrationLease, ServingStatus,
    cluster_move::{display, expect, recv, send},
    transport::{Chunk, MAX_CHUNK_BYTES, MigrateFrame, MigrationStream},
    uffd::{
        GuestRegionUffdMapping, MAX_MEMORY_BYTES, MIN_PAGE_BYTES, Page, PageFetcher, RegionMap,
        UffdBackend, UffdPager, UffdStats,
    },
};
use arca_fc_api::{self as api, API_SOCKET, validate_block_device_path};
use arca_storage::{StorageBackend, VolumeId};
use rustix::{
    fs::{FlockOperation, SeekFrom, flock, seek},
    io::Errno,
};
use serde_json::{Value, json};
use std::{
    fmt,
    fs::{File, OpenOptions, remove_file},
    future::Future,
    io::{self, Read, Write},
    ops::Range,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const COPY_CHUNK: u64 = 1024 * 1024;
const UFFD_SOCKET: &str = "migrate-uffd.sock";
const LOAD_STATE: &str = "migrate-load.state";

/// Hooks must complete within a bounded time.
pub trait GuestQuiesce: Send + Sync {
    fn fsfreeze(&self) -> Result<(), String>;
    fn fsthaw(&self) -> Result<(), String>;
}

/// Wrap an authenticated guest agent or guest execution hook that checks its exit status.
pub struct GuestQuiesceHook<F>(pub F);

impl<F: Fn(&str, &[&str]) -> Result<(), String> + Send + Sync> GuestQuiesce
    for GuestQuiesceHook<F>
{
    fn fsfreeze(&self) -> Result<(), String> {
        (self.0)("fsfreeze", &["/data"])
    }
    fn fsthaw(&self) -> Result<(), String> {
        (self.0)("fsthaw", &["/data"])
    }
}

#[derive(Debug, Copy, Clone)]
pub enum SnapshotKind {
    Full,
    Diff,
}

impl SnapshotKind {
    fn files(self) -> (&'static str, [&'static str; 2]) {
        match self {
            Self::Full => ("Full", ["migrate-full.mem", "migrate-full.state"]),
            Self::Diff => ("Diff", ["migrate-diff.mem", "migrate-diff.state"]),
        }
    }
}

pub struct SnapshotFiles {
    pub memory: File,
    pub state: File,
    cleanup: Option<SnapshotCleanup>,
}

impl SnapshotFiles {
    pub fn new(memory: File, state: File) -> Self {
        Self {
            memory,
            state,
            cleanup: None,
        }
    }
}

struct SnapshotCleanup {
    paths: [PathBuf; 2],
    armed: bool,
}

impl SnapshotCleanup {
    fn remove(&mut self) -> Result<(), String> {
        let errors: Vec<_> = self
            .paths
            .iter()
            .filter_map(|path| match remove_file(path) {
                Ok(()) => None,
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => Some(format!("removing {}: {error}", path.display())),
            })
            .collect();
        self.armed = !errors.is_empty();
        if self.armed {
            Err(errors.join("; "))
        } else {
            Ok(())
        }
    }
}

impl Drop for SnapshotCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.remove();
        }
    }
}

pub trait LiveFirecrackerClient: Send + Sync {
    fn verify_dirty_tracking(&self) -> Result<(), String>;
    /// Hold a per-jail guard while the source owns the fixed snapshot paths.
    fn lock_source_snapshots(&self) -> Result<Option<File>, String> {
        Ok(None)
    }
    /// Clients with fixed source snapshot paths must reject occupied paths before pause.
    fn check_snapshot_paths_free(&self) -> Result<(), String> {
        Ok(())
    }
    fn pause(&self) -> Result<(), String>;
    fn resume(&self) -> Result<(), String>;
    fn snapshot(&self, kind: SnapshotKind) -> Result<SnapshotFiles, String>;
    /// Close Firecracker's original block device while the VM is paused.
    fn release_data_drive(&self) -> Result<(), String>;
    fn stage_state(&self, state: &[u8]) -> Result<(), String>;
    fn load_snapshot_uffd(&self) -> Result<(), String>;
    fn patch_data_drive(&self, device: &Path) -> Result<(), String>;
    /// Stop the jail and close all of its device descriptors before returning success.
    fn stop_and_clean(&self) -> Result<(), String>;
}

pub trait PagerListener: Send {
    type Backend: UffdBackend;
    fn accept(
        &mut self,
    ) -> impl Future<Output = io::Result<(Self::Backend, Vec<GuestRegionUffdMapping>)>> + Send;
}

#[cfg(target_os = "linux")]
pub struct UnixPagerListener {
    socket: tokio::net::UnixListener,
    path: PathBuf,
}

#[cfg(target_os = "linux")]
impl UnixPagerListener {
    /// Bind inside the destination's private, pre-created jail before snapshot load.
    pub fn bind(root: &Path) -> io::Result<Self> {
        let path = root.join(UFFD_SOCKET);
        let socket = tokio::net::UnixListener::bind(&path)?;
        Ok(Self { socket, path })
    }
}
#[cfg(target_os = "linux")]
impl PagerListener for UnixPagerListener {
    type Backend = crate::uffd::LinuxUffdBackend;
    async fn accept(&mut self) -> io::Result<(Self::Backend, Vec<GuestRegionUffdMapping>)> {
        Self::Backend::accept(&self.socket).await
    }
}
#[cfg(target_os = "linux")]
impl Drop for UnixPagerListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Privileged jail operations supplied by the workspace owner. Paths returned
/// by these hooks are relative to Firecracker's jail root.
pub trait LiveJail: Send + Sync {
    fn offline_drive_path(&self) -> Result<String, String>;
    fn expose_drive(&self, block_device: &Path) -> Result<String, String>;
    fn stop_and_clean(&self) -> Result<(), String>;
}

pub struct UnixLiveFirecracker {
    pub root: PathBuf,
    pub network_overrides: Vec<(String, String)>,
    pub jail: Arc<dyn LiveJail>,
}

impl UnixLiveFirecracker {
    /// Enable tracking before InstanceStart, along with the other machine settings.
    pub fn configure_dirty_tracking(&self, mut machine_config: Value) -> Result<(), String> {
        machine_config
            .as_object_mut()
            .ok_or("expected machine configuration object")?
            .insert("track_dirty_pages".into(), json!(true));
        self.call("PUT", "/machine-config", machine_config)
    }

    fn call(&self, method: &str, path: &str, body: Value) -> Result<(), String> {
        let timeout = if path == "/snapshot/create" {
            Duration::from_secs(180)
        } else {
            api::CALL_TIMEOUT
        };
        api::call_waiting(
            &self.root.join(API_SOCKET),
            method,
            path,
            Some(&body),
            timeout,
        )
        .map(|_| ())
        .map_err(|error| {
            let log = api::firecracker_log(&self.root);
            if log.is_empty() {
                display(error)
            } else {
                format!("{error}; Firecracker logged: {log}")
            }
        })
    }

    fn patch_drive(&self, path: String) -> Result<(), String> {
        self.call(
            "PATCH",
            "/drives/data",
            json!({"drive_id": "data", "path_on_host": path}),
        )
    }
}

fn require_unused_snapshot_paths(paths: &[PathBuf; 2]) -> Result<(), String> {
    for path in paths {
        match path.symlink_metadata() {
            Ok(_) => return Err("migration snapshot paths already exist".into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(display(error)),
        }
    }
    Ok(())
}

fn open_snapshot_file(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(display)?;
    if !file.metadata().map_err(display)?.is_file() {
        return Err("migration snapshot is not a regular file".into());
    }
    Ok(file)
}

impl LiveFirecrackerClient for UnixLiveFirecracker {
    fn verify_dirty_tracking(&self) -> Result<(), String> {
        let config = api::call(&self.root.join(API_SOCKET), "GET", "/machine-config", None)
            .map_err(display)?;
        let config: Value = serde_json::from_str(&config).map_err(display)?;
        if config.get("track_dirty_pages").and_then(Value::as_bool) != Some(true) {
            return Err("source Firecracker dirty page tracking is disabled".into());
        }
        match api::call(&self.root.join(API_SOCKET), "GET", "/balloon", None) {
            Ok(_) => {
                Err("source Firecracker balloon devices are unsupported for live migration".into())
            }
            Err(error) => {
                let absence = error.0
                    .strip_prefix("Firecracker GET /balloon answered ")
                    .and_then(|response| response.split_once(": "))
                    .is_some_and(|(code, body)| {
                        if code == "404" {
                            return true;
                        }
                        if code != "400" {
                            return false;
                        }
                        let body: Value = serde_json::from_str(body).unwrap_or(Value::Null);
                        matches!(
                            body.get("fault_message").and_then(Value::as_str),
                            Some("Internal VMM error: Failed perform action on device: Device not found"
                                | "Balloon config error: No balloon device found."
                                | "No balloon device found.")
                        )
                    });
                if absence { Ok(()) } else { Err(display(error)) }
            }
        }
    }

    fn lock_source_snapshots(&self) -> Result<Option<File>, String> {
        let jail = File::open(&self.root).map_err(display)?;
        flock(&jail, FlockOperation::NonBlockingLockExclusive)
            .map_err(|error| format!("locking source migration snapshots: {error}"))?;
        Ok(Some(jail))
    }

    fn check_snapshot_paths_free(&self) -> Result<(), String> {
        for kind in [SnapshotKind::Full, SnapshotKind::Diff] {
            require_unused_snapshot_paths(&kind.files().1.map(|name| self.root.join(name)))?;
        }
        Ok(())
    }

    fn pause(&self) -> Result<(), String> {
        self.call("PATCH", "/vm", json!({"state": "Paused"}))
    }

    fn resume(&self) -> Result<(), String> {
        self.call("PATCH", "/vm", json!({"state": "Resumed"}))
    }

    fn snapshot(&self, kind: SnapshotKind) -> Result<SnapshotFiles, String> {
        let (kind, [mem, state]) = kind.files();
        let paths = [self.root.join(mem), self.root.join(state)];
        require_unused_snapshot_paths(&paths)?;
        let cleanup = SnapshotCleanup { paths, armed: true };
        self.call(
            "PUT",
            "/snapshot/create",
            json!({
                "snapshot_type": kind, "snapshot_path": state, "mem_file_path": mem,
                "sync_snapshot_files": false,
            }),
        )?;
        Ok(SnapshotFiles {
            memory: open_snapshot_file(&cleanup.paths[0])?,
            state: open_snapshot_file(&cleanup.paths[1])?,
            cleanup: Some(cleanup),
        })
    }

    fn release_data_drive(&self) -> Result<(), String> {
        self.patch_drive(self.jail.offline_drive_path()?)
    }

    fn stage_state(&self, state: &[u8]) -> Result<(), String> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.root.join(LOAD_STATE))
            .map_err(display)?
            .write_all(state)
            .map_err(display)
    }

    fn load_snapshot_uffd(&self) -> Result<(), String> {
        let network_overrides: Vec<_> = self
            .network_overrides
            .iter()
            .map(|(id, tap)| json!({"iface_id":id, "host_dev_name":tap}))
            .collect();
        self.call(
            "PUT",
            "/snapshot/load",
            json!({
                "snapshot_path": LOAD_STATE,
                "mem_backend": {"backend_type":"Uffd", "backend_path": UFFD_SOCKET},
                "network_overrides": network_overrides,
                "track_dirty_pages": true, "resume_vm": false,
            }),
        )
    }

    fn patch_data_drive(&self, device: &Path) -> Result<(), String> {
        validate_block_device_path(device)?;
        self.patch_drive(self.jail.expose_drive(device)?)
    }

    fn stop_and_clean(&self) -> Result<(), String> {
        self.jail.stop_and_clean()
    }
}

pub struct LiveSource<'a> {
    pub fc: &'a dyn LiveFirecrackerClient,
    pub quiesce: &'a dyn GuestQuiesce,
    pub storage: &'a dyn StorageBackend,
    pub volume: &'a VolumeId,
    /// Still valid on the source if demotion partially fails. Used to reattach
    /// the source device before resuming it in rollback.
    pub source_lease: &'a dyn MigrationLease,
    /// Stop renewing the source lease and relinquish it to the witness.
    pub release_source_lease: &'a (dyn Fn() -> Result<(), String> + Sync),
    pub max_precopy_bytes: u64,
    pub io_timeout: Duration,
}

pub struct LiveTarget<'a> {
    pub fc: Arc<dyn LiveFirecrackerClient>,
    pub quiesce: Arc<dyn GuestQuiesce>,
    pub storage: &'a dyn StorageBackend,
    pub volume: &'a VolumeId,
    pub target_lease: &'a dyn MigrationLease,
    pub io_timeout: Duration,
    /// Time to wait for the source to release its drive, demote and release its lease.
    pub activate_timeout: Duration,
}

impl<'a> LiveTarget<'a> {
    pub fn new(
        fc: Arc<dyn LiveFirecrackerClient>,
        quiesce: Arc<dyn GuestQuiesce>,
        storage: &'a dyn StorageBackend,
        volume: &'a VolumeId,
        target_lease: &'a dyn MigrationLease,
        io_timeout: Duration,
    ) -> Self {
        Self {
            fc,
            quiesce,
            storage,
            volume,
            target_lease,
            io_timeout,
            activate_timeout: Duration::from_secs(30).max(io_timeout.saturating_mul(4)),
        }
    }
}

#[derive(Debug)]
pub enum MigrateError {
    Preparation(String),
    AbortedSourceResumed {
        cause: String,
    },
    SourceRollbackFailed {
        cause: String,
        cleanup: Vec<String>,
    },
    TargetFailedAfterDemote {
        cause: String,
        cleanup: Vec<String>,
    },
    /// Activation was attempted, but the target's serving state is unknown.
    TargetStatusUnknownAfterActivate {
        cause: String,
    },
    SourceCleanupFailed(String),
}

impl fmt::Display for MigrateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for MigrateError {}

#[derive(Debug)]
pub struct LiveMigrationStats {
    pub initial_snapshot_pause: Duration,
    pub switchover_pause: Duration,
    pub switchover_pause_ms: u64,
    pub status: ServingStatus,
}

#[derive(Debug)]
pub struct TargetLiveOutcome {
    pub stats: UffdStats,
    pub status: ServingStatus,
}

pub async fn execute_live_migration(
    stream: &mut impl MigrationStream,
    source: LiveSource<'_>,
) -> Result<LiveMigrationStats, MigrateError> {
    let _snapshot_lock = source
        .fc
        .lock_source_snapshots()
        .map_err(MigrateError::Preparation)?;
    source
        .fc
        .check_snapshot_paths_free()
        .map_err(MigrateError::Preparation)?;
    source
        .fc
        .verify_dirty_tracking()
        .map_err(MigrateError::Preparation)?;
    let started = Instant::now();
    let full = source
        .fc
        .pause()
        .and_then(|()| source.fc.snapshot(SnapshotKind::Full));
    let resumed = source.fc.resume();
    let initial_snapshot_pause = started.elapsed();
    let mut full = match (full, resumed) {
        (Ok(files), Ok(())) => files,
        (Err(cause), Ok(())) => return Err(MigrateError::AbortedSourceResumed { cause }),
        (result, Err(error)) => {
            return Err(MigrateError::SourceRollbackFailed {
                cause: result
                    .err()
                    .unwrap_or_else(|| "initial snapshot resume".into()),
                cleanup: vec![error],
            });
        }
    };
    let timeout = source.io_timeout;
    let bytes = full
        .memory
        .metadata()
        .map_err(display)
        .map_err(MigrateError::Preparation)?
        .len();
    if !valid_size(bytes) {
        return Err(MigrateError::Preparation(
            "invalid guest memory size".into(),
        ));
    }
    let precopy_end = source.max_precopy_bytes.min(bytes) / MIN_PAGE_BYTES * MIN_PAGE_BYTES;
    async {
        send(stream, timeout, MigrateFrame::MemoryHeader { bytes }).await?;
        for offset in (0..precopy_end).step_by(COPY_CHUNK as usize) {
            send_memory(
                stream,
                timeout,
                &full.memory,
                offset..(offset + COPY_CHUNK).min(precopy_end),
                false,
            )
            .await?;
        }
        send(stream, timeout, MigrateFrame::PreCopyDone).await?;
        expect(stream, timeout, MigrateFrame::PreCopyDone).await
    }
    .await
    .map_err(MigrateError::Preparation)?;

    let mut rollback = SourceRollback {
        source: &source,
        armed: true,
        frozen: false,
        pause_attempted: false,
        drive_release_attempted: false,
    };
    let mut pause_started = None;
    let switchover: Result<_, String> = async {
        source.quiesce.fsfreeze()?;
        rollback.frozen = true;
        pause_started = Some(Instant::now());
        rollback.pause_attempted = true;
        source.fc.pause()?;
        let diff = source.fc.snapshot(SnapshotKind::Diff)?;
        if diff.memory.metadata().map_err(display)?.len() != bytes {
            return Err("final memory snapshot size changed".into());
        }
        let ranges = sparse_ranges(&diff.memory, bytes)?;
        for extent in &ranges {
            for offset in (extent.start..extent.end).step_by(COPY_CHUNK as usize) {
                send_memory(
                    stream,
                    timeout,
                    &diff.memory,
                    offset..(offset + COPY_CHUNK).min(extent.end),
                    true,
                )
                .await?;
            }
        }
        let mut state = Vec::new();
        diff.state
            .take((MAX_CHUNK_BYTES + 1) as u64)
            .read_to_end(&mut state)
            .map_err(display)?;
        if state.is_empty() {
            return Err("empty Firecracker state".into());
        }
        send(
            stream,
            timeout,
            MigrateFrame::VmState {
                chunk: Chunk::new(&state).map_err(display)?,
            },
        )
        .await?;
        expect(stream, timeout, MigrateFrame::Ready).await?;
        rollback.drive_release_attempted = true;
        source.fc.release_data_drive()?;
        source
            .storage
            .demote_secondary(source.volume)
            .map_err(display)?;
        Ok((diff.memory, ranges, diff.cleanup))
    }
    .await;
    let (diff, ranges, mut diff_cleanup) = match switchover {
        Ok(captured) => {
            rollback.armed = false;
            captured
        }
        Err(cause) => {
            let cleanup = rollback.recover();
            return Err(if cleanup.is_empty() {
                MigrateError::AbortedSourceResumed { cause }
            } else {
                MigrateError::SourceRollbackFailed { cause, cleanup }
            });
        }
    };
    // Preserve the snapshots while the post-demote outcome is uncertain.
    for cleanup in [&mut full.cleanup, &mut diff_cleanup].into_iter().flatten() {
        cleanup.armed = false;
    }

    let mut resumed = None;
    let mut post_copy_complete = false;
    let mut activation_attempted = false;
    let mut target_confirmed_stopped = false;
    let result: Result<_, String> = async {
        (source.release_source_lease)()?;
        activation_attempted = true;
        send(stream, timeout, MigrateFrame::Activate).await?;
        loop {
            let frame = tokio::time::timeout(timeout, stream.recv())
                .await
                .map_err(display)?
                .map_err(display)?;
            match frame {
                MigrateFrame::FetchPageRequest { offset, len } if !post_copy_complete => {
                    let len = u64::from(len);
                    if !(MIN_PAGE_BYTES..=MAX_CHUNK_BYTES as u64).contains(&len)
                        || !len.is_power_of_two()
                        || !offset.is_multiple_of(len)
                    {
                        return Err("invalid page fetch geometry".into());
                    }
                    let end = checked_range(offset, len, bytes)?;
                    let mut page = read_memory(&full.memory, offset..end)?;
                    for range in overlapping(&ranges, offset..end) {
                        diff.read_exact_at(
                            &mut page
                                [(range.start - offset) as usize..(range.end - offset) as usize],
                            range.start,
                        )
                        .map_err(display)?;
                    }
                    send(
                        stream,
                        timeout,
                        MigrateFrame::FetchPageResponse {
                            offset,
                            chunk: Chunk::new(&page).map_err(display)?,
                        },
                    )
                    .await?;
                }
                MigrateFrame::Resumed if resumed.is_none() => {
                    resumed = Some(pause_started.expect("source paused").elapsed())
                }
                MigrateFrame::KeepAlive if !post_copy_complete => {}
                MigrateFrame::PostCopyComplete if resumed.is_some() && !post_copy_complete => {
                    post_copy_complete = true;
                }
                MigrateFrame::MigrationDone if post_copy_complete => {
                    return Ok(ServingStatus::Acknowledged);
                }
                MigrateFrame::Failed {
                    message,
                    target_stopped,
                } if !post_copy_complete => {
                    target_confirmed_stopped = target_stopped;
                    return Err(message);
                }
                _ => return Err("unexpected post-copy frame".into()),
            }
        }
    }
    .await;
    let status = match result {
        Ok(status) => status,
        Err(cause) if post_copy_complete => ServingStatus::ServingUnacknowledged { cause },
        Err(cause) if activation_attempted && !target_confirmed_stopped => {
            return Err(MigrateError::TargetStatusUnknownAfterActivate { cause });
        }
        Err(cause) => {
            return Err(MigrateError::TargetFailedAfterDemote {
                cause,
                cleanup: Vec::new(),
            });
        }
    };
    let switchover_pause = resumed.expect("post-copy completed after resume");
    let mut cleanup_errors = Vec::new();
    for cleanup in [&mut full.cleanup, &mut diff_cleanup].into_iter().flatten() {
        if let Err(error) = cleanup.remove() {
            cleanup_errors.push(error);
        }
    }
    if let Err(error) = source.fc.stop_and_clean() {
        cleanup_errors.push(error);
    }
    if !cleanup_errors.is_empty() {
        return Err(MigrateError::SourceCleanupFailed(cleanup_errors.join("; ")));
    }
    Ok(LiveMigrationStats {
        initial_snapshot_pause,
        switchover_pause,
        switchover_pause_ms: u64::try_from(switchover_pause.as_millis()).unwrap_or(u64::MAX),
        status,
    })
}

struct SourceRollback<'a> {
    source: &'a LiveSource<'a>,
    armed: bool,
    frozen: bool,
    pause_attempted: bool,
    drive_release_attempted: bool,
}

impl SourceRollback<'_> {
    fn recover(&mut self) -> Vec<String> {
        self.armed = false;
        let source = self.source;
        if self.drive_release_attempted {
            let result = (|| {
                let device = source
                    .storage
                    .attach_primary(source.volume, &source.source_lease.current()?)
                    .map_err(display)?;
                validate_block_device_path(&device)?;
                source.fc.patch_data_drive(&device)
            })();
            if let Err(error) = result {
                return vec![format!("restoring source drive: {error}")];
            }
        }
        let mut cleanup = Vec::new();
        if self.pause_attempted
            && let Err(error) = source.fc.resume()
        {
            cleanup.push(format!("resuming source: {error}"));
        }
        if self.frozen
            && let Err(error) = source.quiesce.fsthaw()
        {
            cleanup.push(format!("thawing source: {error}"));
        }
        cleanup
    }
}
impl Drop for SourceRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.recover();
        }
    }
}

fn checked_range(offset: u64, len: u64, total: u64) -> Result<u64, String> {
    if !offset.is_multiple_of(MIN_PAGE_BYTES) || !valid_size(len) {
        return Err("invalid memory chunk alignment or size".into());
    }
    crate::delta::checked_end(offset, len, 0, total).map_err(display)
}

fn valid_size(len: u64) -> bool {
    len != 0 && len <= MAX_MEMORY_BYTES && len.is_multiple_of(MIN_PAGE_BYTES)
}

fn sparse_ranges(file: &File, bytes: u64) -> Result<Vec<Range<u64>>, String> {
    let mut ranges = Vec::new();
    let mut offset = 0;
    while offset < bytes {
        let data = match seek(file, SeekFrom::Data(offset)) {
            Ok(data) => data,
            Err(Errno::NXIO) => break,
            Err(error) => return Err(format!("finding dirty memory extent: {error}")),
        };
        let end = seek(file, SeekFrom::Hole(data)).map_err(display)?;
        if data < offset || end <= data || checked_range(data, end - data, bytes)? != end {
            return Err("invalid dirty memory extent".into());
        }
        ranges.push(data..end);
        offset = end;
    }
    Ok(ranges)
}

fn overlapping(ranges: &[Range<u64>], query: Range<u64>) -> impl Iterator<Item = Range<u64>> {
    ranges[ranges.partition_point(|range| range.end <= query.start)..]
        .iter()
        .take_while(move |range| range.start < query.end)
        .map(move |range| range.start.max(query.start)..range.end.min(query.end))
}

fn read_memory(file: &File, range: Range<u64>) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0; (range.end - range.start) as usize];
    file.read_exact_at(&mut buffer, range.start)
        .map_err(display)?;
    Ok(buffer)
}

async fn send_memory(
    stream: &mut impl MigrationStream,
    timeout: Duration,
    file: &File,
    range: Range<u64>,
    diff: bool,
) -> Result<(), String> {
    let offset = range.start;
    let chunk = Chunk::new(&read_memory(file, range)?).map_err(display)?;
    send(
        stream,
        timeout,
        if diff {
            MigrateFrame::DiffPage { offset, chunk }
        } else {
            MigrateFrame::PreCopyPage { offset, chunk }
        },
    )
    .await
}

struct Staging {
    file: File,
    base_end: u64,
    overlay: Vec<Range<u64>>,
    bytes: u64,
}

impl Staging {
    fn write(&mut self, offset: u64, chunk: Chunk, diff: bool) -> Result<(), String> {
        let end = checked_range(offset, u64::from(chunk.raw_len), self.bytes)?;
        if diff {
            if let Some(last) = self.overlay.last_mut() {
                if offset < last.end {
                    return Err("overlapping dirty page chunks".into());
                }
                if offset == last.end {
                    last.end = end;
                } else {
                    self.overlay.push(offset..end);
                }
            } else {
                self.overlay.push(offset..end);
            }
        } else {
            if offset != self.base_end {
                return Err("non-contiguous pre-copy offset".into());
            }
            self.base_end = end;
        }
        self.file
            .write_all_at(&chunk.decode().map_err(display)?, offset)
            .map_err(display)
    }

    fn contains(&self, page: Page) -> bool {
        let mut position = (page.file_offset + page.len).min(self.base_end.max(page.file_offset));
        for range in overlapping(&self.overlay, position..page.file_offset + page.len) {
            if range.start != position {
                break;
            }
            position = range.end;
        }
        position == page.file_offset + page.len
    }
}

struct FetchRequest {
    page: Page,
    reply: oneshot::Sender<Vec<u8>>,
}

struct StagedPages {
    staging: Staging,
    tx: mpsc::Sender<FetchRequest>,
}

impl PageFetcher for StagedPages {
    async fn fetch(&mut self, page: Page) -> io::Result<(Vec<u8>, bool)> {
        if self.staging.contains(page) {
            return Ok((
                read_memory(
                    &self.staging.file,
                    page.file_offset..page.file_offset + page.len,
                )
                .map_err(io::Error::other)?,
                false,
            ));
        }
        let (reply, response) = oneshot::channel();
        self.tx
            .send(FetchRequest { page, reply })
            .await
            .map_err(io::Error::other)?;
        Ok((response.await.map_err(io::Error::other)?, true))
    }
}

/// The cache must be a private file discarded by the caller after migration.
/// The listener must be bound inside the destination jail before this call.
pub async fn receive_live_migration(
    stream: &mut impl MigrationStream,
    cache: File,
    mut listener: impl PagerListener,
    target: LiveTarget<'_>,
) -> Result<TargetLiveOutcome, MigrateError> {
    let timeout = target.io_timeout;
    let mut rollback = TargetRollback {
        target: &target,
        cancelled: Arc::new(AtomicBool::new(false)),
        armed: true,
        attach_attempted: false,
        vm: None,
        vm_finished: None,
    };
    let staged: Result<_, String> = async {
        let MigrateFrame::MemoryHeader { bytes } = recv(stream, timeout).await? else {
            return Err("expected memory header".into());
        };
        if !valid_size(bytes) {
            return Err("invalid guest memory size".into());
        }
        cache.set_len(bytes).map_err(display)?;
        let mut staging = Staging {
            file: cache,
            base_end: 0,
            overlay: Vec::new(),
            bytes,
        };
        loop {
            match recv(stream, timeout).await? {
                MigrateFrame::PreCopyPage { offset, chunk } => {
                    staging.write(offset, chunk, false)?
                }
                MigrateFrame::PreCopyDone => break,
                _ => return Err("unexpected pre-copy frame".into()),
            }
        }
        send(stream, timeout, MigrateFrame::PreCopyDone).await?;
        loop {
            match recv(stream, timeout).await? {
                MigrateFrame::DiffPage { offset, chunk } => staging.write(offset, chunk, true)?,
                MigrateFrame::VmState { chunk } if chunk.raw_len > 0 => {
                    target.fc.stage_state(&chunk.decode().map_err(display)?)?;
                    break;
                }
                _ => return Err("unexpected dirty memory frame".into()),
            }
        }
        send(stream, timeout, MigrateFrame::Ready).await?;
        expect(stream, target.activate_timeout, MigrateFrame::Activate).await?;
        Ok(staging)
    }
    .await;
    let staging = match staged {
        Ok(staging) => staging,
        Err(cause) => {
            let cleanup = rollback.clean().await;
            let cause = if cleanup.errors.is_empty() {
                cause
            } else {
                format!("{cause} {:?}", cleanup.errors)
            };
            send_failure(stream, timeout, &cause, cleanup.stopped).await;
            return Err(MigrateError::Preparation(cause));
        }
    };

    let activated: Result<_, String> = async {
        let lease = target.target_lease.current()?;
        rollback.attach_attempted = true;
        let device = target
            .storage
            .attach_primary(target.volume, &lease)
            .map_err(display)?;
        validate_block_device_path(&device)?;
        let (resumed, resume_ack) = oneshot::channel();
        let (request_tx, request_rx) = mpsc::channel(1);
        let fc = target.fc.clone();
        let quiesce = target.quiesce.clone();
        let cancel = rollback.cancelled.clone();
        let background = Arc::new(AtomicBool::new(false));
        let resumed_vm = background.clone();
        let (finished, vm_finished) = std::sync::mpsc::channel();
        rollback.vm_finished = Some(vm_finished);
        rollback.vm = Some(tokio::task::spawn_blocking(
            move || -> Result<Option<String>, String> {
                let _finished = finished;
                fc.load_snapshot_uffd()?;
                if cancel.load(Ordering::Acquire) {
                    return Err("target load cancelled".into());
                }
                fc.patch_data_drive(&device)?;
                if cancel.load(Ordering::Acquire) {
                    return Err("target resume cancelled".into());
                }
                fc.resume()?;
                resumed_vm.store(true, Ordering::Release);
                let _ = resumed.send(());
                Ok(quiesce
                    .fsthaw()
                    .err()
                    .map(|error| format!("thawing target: {error}")))
            },
        ));
        let pager = async {
            let (backend, mappings) = tokio::time::timeout(timeout, listener.accept())
                .await
                .map_err(display)?
                .map_err(display)?;
            let map = RegionMap::new(mappings, staging.bytes).map_err(display)?;
            if map.memory_bytes() != staging.bytes {
                return Err("guest mapping size differs from snapshot".into());
            }
            let mut fetcher = StagedPages {
                staging,
                tx: request_tx,
            };
            let mut pager = UffdPager::new(backend, map);
            // Keep the UFFD alive until the VM has resumed or been stopped.
            let stats = pager
                .feed_when(&mut fetcher, || background.load(Ordering::Acquire))
                .await
                .map_err(display)?;
            Ok((stats, pager))
        };
        let ((stats, _pager), service) = tokio::try_join!(
            pager,
            service_target(stream, timeout, request_rx, resume_ack, &mut rollback.vm),
        )?;
        Ok((stats, service))
    }
    .await;

    match activated {
        Ok((stats, service)) => {
            rollback.armed = false;
            let result = async {
                if let Some(cause) = service.control_lost {
                    return Err(match service.thaw_error {
                        Some(error) => format!("{cause}. {error}"),
                        None => cause,
                    });
                }
                if let Some(cause) = service.thaw_error {
                    send_failure(stream, timeout, &cause, false).await;
                    return Err(cause);
                }
                send(stream, timeout, MigrateFrame::PostCopyComplete).await?;
                send(stream, timeout, MigrateFrame::MigrationDone).await
            }
            .await;
            let status = match result {
                Ok(()) => ServingStatus::Acknowledged,
                Err(cause) => ServingStatus::ServingUnacknowledged { cause },
            };
            Ok(TargetLiveOutcome { stats, status })
        }
        Err(cause) => {
            let cleanup = rollback.clean().await;
            send_failure(
                stream,
                timeout,
                &format!("{cause} {:?}", cleanup.errors),
                cleanup.stopped,
            )
            .await;
            Err(MigrateError::TargetFailedAfterDemote {
                cause,
                cleanup: cleanup.errors,
            })
        }
    }
}

struct TargetRollback<'a> {
    target: &'a LiveTarget<'a>,
    cancelled: Arc<AtomicBool>,
    armed: bool,
    attach_attempted: bool,
    vm: Option<JoinHandle<Result<Option<String>, String>>>,
    vm_finished: Option<std::sync::mpsc::Receiver<()>>,
}

struct TargetCleanup {
    stopped: bool,
    errors: Vec<String>,
}

impl TargetRollback<'_> {
    async fn clean(&mut self) -> TargetCleanup {
        self.cancelled.store(true, Ordering::Release);
        if let Some(vm) = &mut self.vm {
            let _ = vm.await;
            self.vm = None;
        }
        self.stop()
    }

    fn stop(&mut self) -> TargetCleanup {
        self.armed = false;
        let target = self.target;
        if let Err(error) = target.fc.stop_and_clean() {
            return TargetCleanup {
                stopped: false,
                errors: vec![format!("stopping target: {error}")],
            };
        }
        let mut errors = Vec::new();
        if self.attach_attempted
            && let Err(error) = target.storage.demote_secondary(target.volume)
        {
            errors.push(format!("demoting target: {error}"));
        }
        TargetCleanup {
            stopped: true,
            errors,
        }
    }
}

impl Drop for TargetRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.cancelled.store(true, Ordering::Release);
            // Drop cannot await. Wait for the blocking task to leave the jail
            // before removing it, including when the caller cancels clean().
            if let Some(finished) = self.vm_finished.take() {
                let _ = finished.recv();
            }
            self.stop();
        }
    }
}

async fn send_failure(
    stream: &mut impl MigrationStream,
    timeout: Duration,
    cause: &str,
    target_stopped: bool,
) {
    let message: String = cause.chars().take(240).collect();
    let _ = send(
        stream,
        timeout,
        MigrateFrame::Failed {
            message,
            target_stopped,
        },
    )
    .await;
}

#[derive(Default)]
struct TargetService {
    control_lost: Option<String>,
    thaw_error: Option<String>,
}

async fn service_target(
    stream: &mut impl MigrationStream,
    timeout: Duration,
    mut requests: mpsc::Receiver<FetchRequest>,
    mut resumed: oneshot::Receiver<()>,
    vm: &mut Option<JoinHandle<Result<Option<String>, String>>>,
) -> Result<TargetService, String> {
    let mut service = TargetService::default();
    let (mut resume_observed, mut fetches_done) = (false, false);
    let keepalive_interval = (timeout / 3).max(Duration::from_millis(1));
    let mut next_keepalive = tokio::time::Instant::now() + keepalive_interval;
    while !(resume_observed && vm.is_none() && fetches_done) {
        tokio::select! {
            biased;
            result = async { vm.as_mut().expect("pending VM task").await }, if vm.is_some() => {
                *vm = None;
                service.thaw_error = result.map_err(display)??;
            }
            result = &mut resumed, if !resume_observed => {
                result.map_err(display)?;
                resume_observed = true;
                if service.control_lost.is_none() {
                    service.control_lost = send(stream, timeout, MigrateFrame::Resumed)
                        .await.map_err(|error| format!("sending Resumed: {error}")).err();
                    next_keepalive = tokio::time::Instant::now() + keepalive_interval;
                }
            }
            request = requests.recv(), if !fetches_done => {
                if let Some(FetchRequest { page, reply }) = request {
                    if let Some(cause) = service.control_lost {
                        return Err(format!("cannot fetch remote page after control channel loss: {cause}"));
                    }
                    send(stream, timeout, MigrateFrame::FetchPageRequest { offset: page.file_offset, len: page.len as u32 }).await?;
                    next_keepalive = tokio::time::Instant::now() + keepalive_interval;
                    match recv(stream, timeout).await? {
                        MigrateFrame::FetchPageResponse { offset, chunk } if offset == page.file_offset && u64::from(chunk.raw_len) == page.len => {
                            reply.send(chunk.decode().map_err(display)?).map_err(|_| "page request cancelled")?;
                        }
                        _ => return Err("unexpected remote page response".into()),
                    }
                } else {
                    fetches_done = true;
                }
            }
            _ = tokio::time::sleep_until(next_keepalive), if service.control_lost.is_none() => {
                service.control_lost = send(stream, timeout, MigrateFrame::KeepAlive)
                    .await.map_err(|error| format!("sending KeepAlive: {error}")).err();
                next_keepalive = tokio::time::Instant::now() + keepalive_interval;
            }
        }
    }
    Ok(service)
}
