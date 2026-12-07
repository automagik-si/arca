//! Firecracker migration protocol, with separate source and destination entry points.
#![forbid(unsafe_code)]

use crate::{
    MigrationLease,
    cluster_move::{display, expect, recv, send},
    transport::{Chunk, MAX_CHUNK_BYTES, MigrateFrame, MigrationStream},
    uffd::{
        GuestRegionUffdMapping, MAX_MEMORY_BYTES, MIN_PAGE_BYTES, Page, PageFetcher, RegionMap,
        UffdBackend, UffdPager, UffdStats,
    },
};
use arca_microvm::snapshot::{FirecrackerApi, UnixFirecracker};
use arca_runners::firecracker::{
    api,
    helper::{API_SOCKET, workspace::validate_block_device_path},
};
use arca_storage::{StorageBackend, VolumeId};
use rustix::{
    fs::{SeekFrom, seek},
    io::Errno,
};
use serde_json::{Value, json};
use std::{
    fmt,
    fs::{File, OpenOptions},
    future::Future,
    io::{self, Read, Write},
    ops::Range,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};

const COPY_CHUNK: u64 = 1024 * 1024;
const UFFD_SOCKET: &str = "migrate-uffd.sock";
const LOAD_STATE: &str = "migrate-load.state";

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

pub struct SnapshotFiles {
    pub memory: File,
    pub state: File,
}

pub trait LiveFirecrackerClient: Send + Sync {
    fn verify_dirty_tracking(&self) -> Result<(), String>;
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
        UnixFirecracker
            .call(&self.root, method, path, body)
            .map_err(display)
    }

    fn patch_drive(&self, path: String) -> Result<(), String> {
        self.call(
            "PATCH",
            "/drives/data",
            json!({"drive_id": "data", "path_on_host": path}),
        )
    }
}

impl LiveFirecrackerClient for UnixLiveFirecracker {
    fn verify_dirty_tracking(&self) -> Result<(), String> {
        let config = api::call(&self.root.join(API_SOCKET), "GET", "/machine-config", None)
            .map_err(display)?;
        let config: Value = serde_json::from_str(&config).map_err(display)?;
        if config.get("track_dirty_pages").and_then(Value::as_bool) != Some(true) {
            return Err("source Firecracker dirty page tracking is disabled".into());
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
        let (kind, mem, state) = match kind {
            SnapshotKind::Full => ("Full", "migrate-full.mem", "migrate-full.state"),
            SnapshotKind::Diff => ("Diff", "migrate-diff.mem", "migrate-diff.state"),
        };
        if self.root.join(mem).try_exists().map_err(display)?
            || self.root.join(state).try_exists().map_err(display)?
        {
            return Err("migration snapshot paths already exist".into());
        }
        self.call(
            "PUT",
            "/snapshot/create",
            json!({
                "snapshot_type": kind, "snapshot_path": state, "mem_file_path": mem,
                "sync_snapshot_files": false,
            }),
        )?;
        Ok(SnapshotFiles {
            memory: File::open(self.root.join(mem)).map_err(display)?,
            state: File::open(self.root.join(state)).map_err(display)?,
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
}

#[derive(Debug)]
pub enum MigrateError {
    Preparation(String),
    AbortedSourceResumed { cause: String },
    SourceRollbackFailed { cause: String, cleanup: Vec<String> },
    TargetFailedAfterDemote { cause: String, cleanup: Vec<String> },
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
}

pub async fn execute_live_migration(
    stream: &mut impl MigrationStream,
    source: LiveSource<'_>,
) -> Result<LiveMigrationStats, MigrateError> {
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
    let full = match (full, resumed) {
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
        drive_release_attempted: false,
    };
    let mut pause_started = None;
    let switchover: Result<_, String> = async {
        source.quiesce.fsfreeze()?;
        pause_started = Some(Instant::now());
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
        Ok((diff.memory, ranges))
    }
    .await;
    let (diff, ranges) = match switchover {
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

    let result: Result<_, String> = async {
        (source.release_source_lease)()?;
        send(stream, timeout, MigrateFrame::Activate).await?;
        let mut resumed = None;
        loop {
            match recv(stream, timeout).await? {
                MigrateFrame::FetchPageRequest { offset, len } => {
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
                MigrateFrame::MigrationDone => {
                    return resumed.ok_or_else(|| "target did not acknowledge resume".into());
                }
                _ => return Err("unexpected post-copy frame".into()),
            }
        }
    }
    .await;
    let switchover_pause = result.map_err(|cause| MigrateError::TargetFailedAfterDemote {
        cause,
        cleanup: Vec::new(),
    })?;
    source
        .fc
        .stop_and_clean()
        .map_err(MigrateError::SourceCleanupFailed)?;
    Ok(LiveMigrationStats {
        initial_snapshot_pause,
        switchover_pause,
        switchover_pause_ms: u64::try_from(switchover_pause.as_millis()).unwrap_or(u64::MAX),
    })
}

struct SourceRollback<'a> {
    source: &'a LiveSource<'a>,
    armed: bool,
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
        if let Err(error) = source.fc.resume() {
            cleanup.push(format!("resuming source: {error}"));
        }
        if let Err(error) = source.quiesce.fsthaw() {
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
) -> Result<UffdStats, MigrateError> {
    let timeout = target.io_timeout;
    let mut rollback = TargetRollback {
        target: &target,
        cancelled: Arc::new(AtomicBool::new(false)),
        armed: true,
        attach_attempted: false,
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
        expect(stream, timeout, MigrateFrame::Activate).await?;
        Ok(staging)
    }
    .await;
    let staging = match staged {
        Ok(staging) => staging,
        Err(cause) => {
            let cleanup = rollback.clean();
            let cause = if cleanup.is_empty() {
                cause
            } else {
                format!("{cause} {cleanup:?}")
            };
            send_failure(stream, timeout, &cause).await;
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
        let vm = tokio::task::spawn_blocking(move || -> Result<(), String> {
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
            quiesce.fsthaw()
        });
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
        let ((stats, _pager), ()) = tokio::try_join!(
            pager,
            service_target(stream, timeout, request_rx, resume_ack, vm),
        )?;
        Ok(stats)
    }
    .await;

    match activated {
        Ok(stats) => {
            rollback.armed = false;
            send(stream, timeout, MigrateFrame::MigrationDone)
                .await
                .map_err(|cause| MigrateError::TargetFailedAfterDemote {
                    cause,
                    cleanup: Vec::new(),
                })?;
            Ok(stats)
        }
        Err(cause) => {
            let cleanup = rollback.clean();
            send_failure(stream, timeout, &format!("{cause} {cleanup:?}")).await;
            Err(MigrateError::TargetFailedAfterDemote { cause, cleanup })
        }
    }
}

struct TargetRollback<'a> {
    target: &'a LiveTarget<'a>,
    cancelled: Arc<AtomicBool>,
    armed: bool,
    attach_attempted: bool,
}

impl TargetRollback<'_> {
    fn clean(&mut self) -> Vec<String> {
        self.armed = false;
        self.cancelled.store(true, Ordering::Release);
        let target = self.target;
        let result = target
            .fc
            .stop_and_clean()
            .map_err(|error| format!("stopping target: {error}"));
        result
            .and_then(|()| {
                if self.attach_attempted {
                    target
                        .storage
                        .demote_secondary(target.volume)
                        .map_err(|error| format!("demoting target: {error}"))?;
                }
                Ok(())
            })
            .err()
            .into_iter()
            .collect()
    }
}

impl Drop for TargetRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.clean();
        }
    }
}

async fn send_failure(stream: &mut impl MigrationStream, timeout: Duration, cause: &str) {
    let message: String = cause.chars().take(240).collect();
    let _ = send(stream, timeout, MigrateFrame::Failed { message }).await;
}

async fn service_target(
    stream: &mut impl MigrationStream,
    timeout: Duration,
    mut requests: mpsc::Receiver<FetchRequest>,
    mut resumed: oneshot::Receiver<()>,
    mut vm: tokio::task::JoinHandle<Result<(), String>>,
) -> Result<(), String> {
    let (mut acknowledged, mut vm_done, mut fetches_done) = (false, false, false);
    while !(acknowledged && vm_done && fetches_done) {
        tokio::select! {
            biased;
            result = &mut vm, if !vm_done => {
                result.map_err(display)??;
                vm_done = true;
            }
            result = &mut resumed, if !acknowledged => {
                result.map_err(display)?;
                send(stream, timeout, MigrateFrame::Resumed).await?;
                acknowledged = true;
            }
            request = requests.recv(), if !fetches_done => {
                if let Some(FetchRequest { page, reply }) = request {
                    send(stream, timeout, MigrateFrame::FetchPageRequest { offset: page.file_offset, len: page.len as u32 }).await?;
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
        }
    }
    Ok(())
}
