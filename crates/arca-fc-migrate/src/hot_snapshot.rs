//! Planned migration of a locally backed microVM using Firecracker File snapshots.
use crate::{
    cluster_move::{display, expect, recv, send},
    delta::checked_end,
    transport::{Chunk, MAX_CHUNK_BYTES, MigrateFrame, MigrationStream},
};
use arca_fc_api::{API_SOCKET, call, call_waiting};
use rustix::{
    fs::{FallocateFlags, OFlags, SeekFrom, fallocate, fstatvfs, seek},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions, remove_file},
    io::{self, Read},
    net::Ipv4Addr,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const IO_TIMEOUT: Duration = Duration::from_secs(120);
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(180);
const FINAL_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_DISK_BYTES: u64 = 512 << 30;
pub const MAX_MEMORY_MIB: u64 = 64 << 10;
const MIB: u64 = 1 << 20;
const PAGE_BYTES: u64 = 4096;

pub const MEMORY_FILE: &str = "hot.memory";
pub const STATE_FILE: &str = "hot.state";
const DIFF_MEMORY: &str = "hot.diff.memory";
const DIFF_STATE: &str = "hot.diff.state";

type Hash = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub workspace: String,
    pub guest_address: Option<Ipv4Addr>,
    pub rootfs_sha256: Option<Hash>,
    pub memory_mib: u64,
    pub precopy_disk: bool,
    pub precopy_memory: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Running,
    PausedFenced,
    Paused,
    Stopped,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub mode: String,
    pub precopy_ms: u64,
    pub initial_snapshot_pause_ms: u64,
    pub switchover_pause_ms: u64,
    pub total_ms: u64,
    /// Uncompressed data in memory frames, summed across both rounds.
    pub memory_bytes: u64,
    /// Uncompressed data in disk frames, summed across both rounds.
    pub disk_bytes: u64,
    pub disk_sha256: String,
    pub disk_verified: bool,
    pub target_resumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_cleanup_error: Option<String>,
    pub uffd_used: bool,
    pub source_state: SourceState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub cause: String,
    pub source_state: SourceState,
}

pub type Outcome = Result<Receipt, Failure>;

/// The local owner must exclude lifecycle operations for the lifetime of a transfer.
pub trait SourceFence: Sync {
    /// Persist a restart interlock before any activation frame can reach the target.
    fn fence(&self) -> Result<(), String>;
    fn clear_fence(&self) -> Result<(), String>;
    /// End the fenced VM after the target confirms it is running.
    fn retire(&self) -> Result<(), String>;
}

impl Receipt {
    /// Resumed commits the move. A local cleanup failure cannot undo it.
    pub fn record_resumed(
        &mut self,
        fence: &dyn SourceFence,
        state: impl FnOnce() -> Result<String, String>,
    ) {
        self.target_resumed = true;
        self.source_state = match fence.retire() {
            Ok(()) => SourceState::Stopped,
            Err(error) => {
                self.source_cleanup_error = Some(error.chars().take(512).collect());
                match state().as_deref() {
                    Ok("Paused") => SourceState::PausedFenced,
                    Ok("Running") => SourceState::Running,
                    _ => SourceState::Unknown,
                }
            }
        };
    }
}

pub struct Source<'a> {
    pub vm: &'a Firecracker,
    pub disk: &'a File,
    pub workspace: &'a str,
    pub guest_address: Option<Ipv4Addr>,
    pub rootfs_sha256: Option<Hash>,
    pub precopy: bool,
    pub fence: &'a dyn SourceFence,
}

/// The adapter supplies empty, exclusive files in a protected staging area.
pub struct Staging<'a> {
    pub disk: &'a File,
    pub memory: &'a File,
    pub state: &'a File,
}

pub trait Target: Send {
    /// Install verified files and start a fresh Firecracker process.
    fn prepare(&mut self) -> Result<(), String>;
    /// Return the socket and paths for the fresh process.
    fn vm(&self) -> &Firecracker;
    /// Stop the process and remove staging. Success must confirm the VM is gone.
    fn abort(&mut self) -> Result<(), String>;
}

pub struct Firecracker {
    pub root: PathBuf,
    pub network_overrides: Vec<(String, String)>,
}

impl Firecracker {
    pub fn state(&self) -> Result<String, String> {
        self.get("/", "state")?
            .as_str()
            .map(str::to_owned)
            .ok_or("invalid Firecracker instance state".into())
    }

    fn get(&self, path: &str, key: &str) -> Result<Value, String> {
        let reply = call(&self.root.join(API_SOCKET), "GET", path, None).map_err(display)?;
        let mut reply: Value = serde_json::from_str(&reply).map_err(display)?;
        Ok(reply[key].take())
    }

    fn set_state(&self, state: &str) -> Result<(), String> {
        call(
            &self.root.join(API_SOCKET),
            "PATCH",
            "/vm",
            Some(&json!({"state": state})),
        )
        .map(|_| ())
        .map_err(display)
    }

    fn snapshot(&self, files: &SnapshotPaths, diff: bool) -> Result<(), String> {
        call_waiting(
            &self.root.join(API_SOCKET),
            "PUT",
            "/snapshot/create",
            Some(&json!({
                "snapshot_type": if diff { "Diff" } else { "Full" },
                "mem_file_path": files.memory,
                "snapshot_path": files.state,
                "sync_snapshot_files": true,
            })),
            SNAPSHOT_TIMEOUT,
        )
        .map(|_| ())
        .map_err(display)
    }

    fn load(&self, track_dirty_pages: bool) -> Result<(), String> {
        let overrides: Vec<_> = self
            .network_overrides
            .iter()
            .map(|(id, tap)| json!({"iface_id": id, "host_dev_name": tap}))
            .collect();
        call_waiting(
            &self.root.join(API_SOCKET),
            "PUT",
            "/snapshot/load",
            Some(&json!({
                "snapshot_path": STATE_FILE,
                "mem_backend": {"backend_type": "File", "backend_path": MEMORY_FILE},
                "network_overrides": overrides,
                "track_dirty_pages": track_dirty_pages,
                "resume_vm": true,
            })),
            SNAPSHOT_TIMEOUT,
        )
        .map(|_| ())
        .map_err(display)
    }
}

struct SnapshotPaths<'a> {
    root: &'a Path,
    memory: &'static str,
    state: &'static str,
}

impl<'a> SnapshotPaths<'a> {
    fn new(root: &'a Path, memory: &'static str, state: &'static str) -> Result<Self, String> {
        for name in [memory, state] {
            match root.join(name).symlink_metadata() {
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(display(error)),
                Ok(_) => return Err("Firecracker snapshot path is in use".into()),
            }
        }
        Ok(Self {
            root,
            memory,
            state,
        })
    }
}

impl Drop for SnapshotPaths<'_> {
    fn drop(&mut self) {
        for name in [self.memory, self.state] {
            let _ = remove_file(self.root.join(name));
        }
    }
}

struct Pause<'a> {
    vm: &'a Firecracker,
    fence: &'a dyn SourceFence,
    reversible: bool,
    marked: bool,
}

impl Pause<'_> {
    fn start(&mut self) -> Result<(), String> {
        // A failed HTTP exchange can still have changed the VM state.
        self.reversible = true;
        self.vm.set_state("Paused")
    }

    fn rollback(&mut self) -> Result<(), String> {
        if self.marked {
            self.fence.clear_fence()?;
            self.marked = false;
        }
        let resumed = self.vm.set_state("Resumed");
        if self.vm.state()?.as_str() != "Running" {
            return resumed.and(Err("source did not return to Running".into()));
        }
        self.reversible = false;
        Ok(())
    }
}

impl Drop for Pause<'_> {
    fn drop(&mut self) {
        if self.reversible {
            let _ = self.rollback();
        }
    }
}

pub async fn send_snapshot(stream: &mut impl MigrationStream, source: Source<'_>) -> Outcome {
    let mut pause = Pause {
        vm: source.vm,
        fence: source.fence,
        reversible: false,
        marked: false,
    };
    match transfer(stream, source, &mut pause).await {
        Ok(receipt) => Ok(receipt),
        Err(mut cause) => {
            if pause.reversible
                && let Err(error) = pause.rollback()
            {
                cause.push_str(&format!("; source rollback failed: {error}"));
                // Report the state from this attempt. Drop handles cancellation only.
                pause.reversible = false;
            }
            let source_state = match pause.vm.state().as_deref() {
                Ok("Running") => SourceState::Running,
                Ok("Paused") if pause.marked => SourceState::PausedFenced,
                Ok("Paused") => SourceState::Paused,
                _ => SourceState::Unknown,
            };
            Err(Failure {
                cause: cause.chars().take(512).collect(),
                source_state,
            })
        }
    }
}

async fn transfer(
    stream: &mut impl MigrationStream,
    source: Source<'_>,
    pause: &mut Pause<'_>,
) -> Result<Receipt, String> {
    let started = Instant::now();
    let vm = source.vm;
    if vm.state()? != "Running" {
        return Err("source Firecracker must be Running".into());
    }
    let disk_bytes = source.disk.metadata().map_err(display)?.len();
    if !(2048..=MAX_DISK_BYTES).contains(&disk_bytes) {
        return Err("invalid source disk size".into());
    }
    let memory_mib = vm
        .get("/machine-config", "mem_size_mib")?
        .as_u64()
        .filter(|mib| (1..=MAX_MEMORY_MIB).contains(mib))
        .ok_or("invalid Firecracker memory size")?;
    // Diff extents must preserve holes at Firecracker's dirty-page granularity.
    let precopy_memory = source.precopy
        && vm.get("/machine-config", "track_dirty_pages")? == true
        && fstatvfs(File::open(&vm.root).map_err(display)?)
            .is_ok_and(|fs| fs.f_frsize != 0 && PAGE_BYTES.is_multiple_of(fs.f_frsize));
    let full = SnapshotPaths::new(&vm.root, MEMORY_FILE, STATE_FILE)?;
    let diff = SnapshotPaths::new(&vm.root, DIFF_MEMORY, DIFF_STATE)?;
    let mut receipt = Receipt {
        mode: "snapshot-pause".into(),
        precopy_ms: 0,
        initial_snapshot_pause_ms: 0,
        switchover_pause_ms: 0,
        total_ms: 0,
        memory_bytes: 0,
        disk_bytes: 0,
        disk_sha256: String::new(),
        disk_verified: false,
        target_resumed: false,
        source_cleanup_error: None,
        uffd_used: false,
        source_state: SourceState::Unknown,
    };
    send(
        stream,
        IO_TIMEOUT,
        MigrateFrame::HotStart {
            request: Request {
                workspace: source.workspace.into(),
                guest_address: source.guest_address,
                rootfs_sha256: source.rootfs_sha256,
                memory_mib,
                precopy_disk: source.precopy,
                precopy_memory,
            },
        },
    )
    .await?;
    expect(stream, IO_TIMEOUT, MigrateFrame::Ready).await?;

    let memory_bytes = memory_mib * MIB;
    let precopy_started = Instant::now();
    let mut disk = DiskRound::new(source.disk, disk_bytes);
    if source.precopy {
        receipt.disk_bytes += disk.send(stream, false).await?.0;
    }
    let baseline = if precopy_memory {
        let initial_pause = Instant::now();
        pause.start()?;
        vm.snapshot(&full, false)?;
        pause.rollback()?;
        receipt.initial_snapshot_pause_ms = millis(initial_pause.elapsed());
        let baseline = open_snapshot(&vm.root.join(full.memory), true)?;
        receipt.memory_bytes += send_memory(stream, &baseline, None, memory_bytes).await?;
        Some(baseline)
    } else {
        None
    };
    if source.precopy {
        receipt.precopy_ms = millis(precopy_started.elapsed());
    }

    let switchover = Instant::now();
    pause.start()?;
    let snapshot = if baseline.is_some() { &diff } else { &full };
    vm.snapshot(snapshot, baseline.is_some())?;
    source.disk.sync_all().map_err(display)?;
    let (bytes_sent, disk_hash) = disk.send(stream, true).await?;
    receipt.disk_bytes += bytes_sent;
    send(
        stream,
        IO_TIMEOUT,
        MigrateFrame::VolumeChecksum {
            total_bytes: disk_bytes,
            sha256: disk_hash,
        },
    )
    .await?;

    let final_memory = open_snapshot(&vm.root.join(snapshot.memory), false)?;
    receipt.memory_bytes +=
        send_memory(stream, &final_memory, baseline.as_ref(), memory_bytes).await?;
    let mem_hash = sha256(baseline.as_ref().unwrap_or(&final_memory)).await?;
    send(
        stream,
        IO_TIMEOUT,
        MigrateFrame::MemoryChecksum {
            bytes: memory_bytes,
            sha256: mem_hash,
        },
    )
    .await?;
    let state = open_snapshot(&vm.root.join(snapshot.state), false)?;
    let mut body = Vec::new();
    state
        .take(MAX_CHUNK_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(display)?;
    if body.is_empty() {
        return Err("empty Firecracker VM state".into());
    }
    let chunk = Chunk::new(&body).map_err(display)?;
    send(stream, IO_TIMEOUT, MigrateFrame::VmState { chunk }).await?;
    expect(stream, FINAL_TIMEOUT, MigrateFrame::Ready).await?;
    receipt.disk_verified = true;

    pause.marked = true;
    source.fence.fence()?;
    // From this point an ambiguous delivery cannot safely resume the source.
    pause.reversible = false;
    send(stream, IO_TIMEOUT, MigrateFrame::Activate).await?;
    match timed_frame(stream, SNAPSHOT_TIMEOUT + IO_TIMEOUT).await? {
        MigrateFrame::Resumed => (),
        MigrateFrame::Failed {
            message,
            target_stopped,
        } => {
            pause.reversible = target_stopped;
            return Err(message);
        }
        _ => return Err("invalid activation result; source remains fenced".into()),
    }
    receipt.switchover_pause_ms = millis(switchover.elapsed());
    receipt.disk_sha256 = hex_digest(disk_hash);
    receipt.record_resumed(source.fence, || vm.state());
    receipt.total_ms = millis(started.elapsed());
    Ok(receipt)
}

pub async fn receive_snapshot(
    stream: &mut impl MigrationStream,
    request: &Request,
    staging: Staging<'_>,
    target: &mut impl Target,
) -> Result<(), String> {
    let mut load_attempted = false;
    let result = async {
        if !(1..=MAX_MEMORY_MIB).contains(&request.memory_mib) {
            return Err("invalid requested Firecracker memory size".into());
        }
        for file in [staging.disk, staging.memory, staging.state] {
            if file.metadata().map_err(display)?.len() != 0 {
                return Err("snapshot staging must be empty".into());
            }
        }
        send(stream, IO_TIMEOUT, MigrateFrame::Ready).await?;
        let mut disk_size = None;
        if request.precopy_disk {
            disk_size = Some(receive_disk(stream, staging.disk, None, false).await?);
        }
        let memory_bytes = request.memory_mib * MIB;
        if request.precopy_memory {
            receive_memory(stream, staging.memory, memory_bytes, false).await?;
        }
        let disk_bytes = receive_disk(stream, staging.disk, disk_size, true).await?;
        let MigrateFrame::VolumeChecksum {
            total_bytes,
            sha256: disk_hash,
        } = recv(stream, IO_TIMEOUT).await?
        else {
            return Err("missing final volume checksum".into());
        };
        receive_memory(stream, staging.memory, memory_bytes, request.precopy_memory).await?;
        let MigrateFrame::MemoryChecksum {
            bytes,
            sha256: memory_hash,
        } = recv(stream, FINAL_TIMEOUT).await?
        else {
            return Err("missing final memory checksum".into());
        };
        let MigrateFrame::VmState { chunk } = recv(stream, IO_TIMEOUT).await? else {
            return Err("missing Firecracker VM state".into());
        };
        let state = chunk.decode().map_err(display)?;
        if state.is_empty() {
            return Err("empty Firecracker VM state".into());
        }
        if total_bytes != disk_bytes || sha256(staging.disk).await? != disk_hash {
            return Err("final disk SHA-256 or size mismatch".into());
        }
        if bytes != memory_bytes || sha256(staging.memory).await? != memory_hash {
            return Err("final memory SHA-256 or size mismatch".into());
        }
        staging.state.write_all_at(&state, 0).map_err(display)?;
        for file in [staging.disk, staging.memory, staging.state] {
            file.sync_all().map_err(display)?;
        }
        target.prepare()?;
        expect_fresh(target.vm())?;
        send(stream, IO_TIMEOUT, MigrateFrame::Ready).await?;
        expect(stream, IO_TIMEOUT, MigrateFrame::Activate).await?;
        load_attempted = true;
        let load = target.vm().load(request.precopy_memory);
        match target.vm().state().as_deref() {
            Ok("Running") => Ok(()),
            Ok("Not started")
                if load.as_ref().is_err_and(|error| {
                    error.starts_with("Firecracker PUT /snapshot/load answered 4")
                }) =>
            {
                load_attempted = false;
                load
            }
            _ => load.and(Err("cannot confirm target Firecracker is Running".into())),
        }
    }
    .await;

    if let Err(mut message) = result {
        // A load may have executed guest writes even if its response was lost.
        // Preserve those files and the source interlock when activation is uncertain.
        let safe = if load_attempted {
            false
        } else {
            match target.abort() {
                Ok(()) => true,
                Err(error) => {
                    message.push_str(&format!("; stopping target: {error}"));
                    false
                }
            }
        };
        let _ = send(
            stream,
            IO_TIMEOUT,
            MigrateFrame::Failed {
                message: message.chars().take(512).collect(),
                target_stopped: safe,
            },
        )
        .await;
        return Err(message);
    }

    // A running target owns the copy even if the acknowledgement is lost.
    send(stream, IO_TIMEOUT, MigrateFrame::Resumed).await
}

fn expect_fresh(vm: &Firecracker) -> Result<(), String> {
    if vm.state()? != "Not started" {
        return Err("target Firecracker must be fresh".into());
    }
    Ok(())
}

struct DiskRound<'a> {
    file: &'a File,
    bytes: u64,
    baseline: Vec<Hash>,
}

impl<'a> DiskRound<'a> {
    fn new(file: &'a File, bytes: u64) -> Self {
        Self {
            file,
            bytes,
            baseline: Vec::new(),
        }
    }

    async fn send(
        &mut self,
        stream: &mut impl MigrationStream,
        final_round: bool,
    ) -> Result<(u64, Hash), String> {
        let warm = !self.baseline.is_empty();
        send(
            stream,
            if final_round {
                FINAL_TIMEOUT
            } else {
                IO_TIMEOUT
            },
            MigrateFrame::ExtentHeader {
                total_bytes: self.bytes,
                round: u32::from(warm),
                final_round,
            },
        )
        .await?;
        let mut disk_hash = Sha256::new();
        let mut data_bytes = 0;
        let mut buffer = vec![0; MAX_CHUNK_BYTES];
        let mut data = next_data(self.file, 0, self.bytes, false)?;
        for (index, offset) in (0..self.bytes).step_by(MAX_CHUNK_BYTES).enumerate() {
            let n = (self.bytes - offset).min(MAX_CHUNK_BYTES as u64);
            let bytes = &mut buffer[..n as usize];
            if data >= offset + n {
                bytes.fill(0);
            } else {
                self.file.read_exact_at(bytes, offset).map_err(display)?;
                data = next_data(self.file, offset + n, self.bytes, false)?;
            }
            if final_round {
                disk_hash.update(&*bytes);
            }
            let hash = Sha256::digest(&*bytes).into();
            if !final_round {
                self.baseline.push(hash);
            } else if warm && self.baseline[index] == hash {
                tokio::task::yield_now().await;
                continue;
            }
            let frame = if bytes.iter().all(|&byte| byte == 0) {
                MigrateFrame::ZeroExtent { offset, len: n }
            } else {
                data_bytes += n;
                MigrateFrame::ExtentChunk {
                    offset,
                    chunk: Chunk::new(bytes).map_err(display)?,
                }
            };
            send(stream, IO_TIMEOUT, frame).await?;
        }
        if self.file.metadata().map_err(display)?.len() != self.bytes {
            return Err("source disk size changed during migration".into());
        }
        send(stream, IO_TIMEOUT, MigrateFrame::RoundDone).await?;
        Ok((data_bytes, disk_hash.finalize().into()))
    }
}

async fn receive_disk(
    stream: &mut impl MigrationStream,
    disk: &File,
    previous: Option<u64>,
    final_round: bool,
) -> Result<u64, String> {
    let MigrateFrame::ExtentHeader {
        total_bytes,
        round,
        final_round: final_flag,
    } = recv(stream, FINAL_TIMEOUT).await?
    else {
        return Err("missing disk round header".into());
    };
    if !(2048..=MAX_DISK_BYTES).contains(&total_bytes)
        || round != u32::from(previous.is_some())
        || final_flag != final_round
        || previous.is_some_and(|old| old != total_bytes)
    {
        return Err("invalid disk round header".into());
    }
    if previous.is_none() {
        disk.set_len(total_bytes).map_err(display)?;
    }
    let mut cursor = 0;
    loop {
        let (offset, len, chunk) = match recv(stream, IO_TIMEOUT).await? {
            MigrateFrame::ExtentChunk { offset, chunk } => {
                (offset, u64::from(chunk.raw_len), Some(chunk))
            }
            MigrateFrame::ZeroExtent { offset, len } => (offset, len, None),
            MigrateFrame::RoundDone if previous.is_some() || cursor == total_bytes => {
                return Ok(total_bytes);
            }
            _ => return Err("invalid or incomplete disk extent round".into()),
        };
        if (previous.is_none() && offset != cursor) || len > MAX_CHUNK_BYTES as u64 {
            return Err("invalid disk extent".into());
        }
        cursor = checked_end(offset, len, cursor, total_bytes).map_err(display)?;
        if let Some(chunk) = chunk {
            disk.write_all_at(&chunk.decode().map_err(display)?, offset)
                .map_err(display)?;
        } else if previous.is_some() {
            zero(disk, offset, len)?;
        }
    }
}

fn zero(file: &File, offset: u64, len: u64) -> Result<(), String> {
    match fallocate(
        file,
        FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
        offset,
        len,
    ) {
        Ok(()) => return Ok(()),
        Err(Errno::OPNOTSUPP | Errno::INVAL | Errno::NOSYS) => (),
        Err(error) => return Err(display(error)),
    }
    let zeros = [0; 65536];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(zeros.len() as u64);
        file.write_all_at(&zeros[..n as usize], offset + done)
            .map_err(display)?;
        done += n;
    }
    Ok(())
}

async fn send_memory(
    stream: &mut impl MigrationStream,
    memory: &File,
    baseline: Option<&File>,
    bytes: u64,
) -> Result<u64, String> {
    if memory.metadata().map_err(display)?.len() != bytes {
        return Err("snapshot memory size differs from machine configuration".into());
    }
    send(stream, FINAL_TIMEOUT, MigrateFrame::MemoryHeader { bytes }).await?;
    let mut offset = 0;
    let mut sent = 0;
    let mut buffer = vec![0; MAX_CHUNK_BYTES];
    while offset < bytes {
        offset = next_data(memory, offset, bytes, baseline.is_some())?;
        if offset == bytes {
            break;
        }
        let end = match seek(memory, SeekFrom::Hole(offset)) {
            Ok(end) if offset < end && end <= bytes => end,
            Err(Errno::INVAL | Errno::OPNOTSUPP) if baseline.is_none() => bytes,
            _ => return Err("cannot locate the end of a snapshot memory extent".into()),
        };
        if !offset.is_multiple_of(PAGE_BYTES) || !end.is_multiple_of(PAGE_BYTES) {
            return Err("snapshot memory extent is not page aligned".into());
        }
        while offset < end {
            let n = (end - offset).min(MAX_CHUNK_BYTES as u64);
            let raw = &mut buffer[..n as usize];
            memory.read_exact_at(raw, offset).map_err(display)?;
            let chunk = Chunk::new(raw).map_err(display)?;
            let frame = if let Some(base) = baseline {
                base.write_all_at(raw, offset).map_err(display)?;
                MigrateFrame::DiffPage { offset, chunk }
            } else {
                MigrateFrame::PreCopyPage { offset, chunk }
            };
            send(stream, IO_TIMEOUT, frame).await?;
            offset += n;
            sent += n;
        }
    }
    send(stream, IO_TIMEOUT, MigrateFrame::PreCopyDone).await?;
    Ok(sent)
}

async fn receive_memory(
    stream: &mut impl MigrationStream,
    memory: &File,
    bytes: u64,
    diff: bool,
) -> Result<(), String> {
    expect(stream, FINAL_TIMEOUT, MigrateFrame::MemoryHeader { bytes }).await?;
    if !diff {
        memory.set_len(bytes).map_err(display)?;
    }
    let mut cursor = 0;
    loop {
        let (offset, chunk) = match recv(stream, IO_TIMEOUT).await? {
            MigrateFrame::PreCopyDone => return Ok(()),
            MigrateFrame::PreCopyPage { offset, chunk } if !diff => (offset, chunk),
            MigrateFrame::DiffPage { offset, chunk } if diff => (offset, chunk),
            _ => return Err("unexpected memory frame".into()),
        };
        let len = u64::from(chunk.raw_len);
        if !offset.is_multiple_of(PAGE_BYTES) || !len.is_multiple_of(PAGE_BYTES) {
            return Err("memory frame is not page aligned".into());
        }
        cursor = checked_end(offset, len, cursor, bytes).map_err(display)?;
        memory
            .write_all_at(&chunk.decode().map_err(display)?, offset)
            .map_err(display)?;
    }
}

fn next_data(file: &File, offset: u64, bytes: u64, require_sparse: bool) -> Result<u64, String> {
    if offset == bytes {
        return Ok(bytes);
    }
    match seek(file, SeekFrom::Data(offset)) {
        Ok(data) if data >= offset && data < bytes => Ok(data),
        Err(Errno::NXIO) => Ok(bytes),
        Err(Errno::INVAL | Errno::OPNOTSUPP) if !require_sparse => Ok(offset),
        _ => Err("cannot locate snapshot data extent".into()),
    }
}

fn open_snapshot(path: &Path, writable: bool) -> Result<File, String> {
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(display)?;
    if !file.metadata().map_err(display)?.is_file() {
        return Err("snapshot is not a regular file".into());
    }
    Ok(file)
}

pub async fn sha256(file: &File) -> Result<Hash, String> {
    let size = file.metadata().map_err(display)?.len();
    let mut buf = vec![0; MAX_CHUNK_BYTES];
    let mut hash = Sha256::new();
    for offset in (0..size).step_by(buf.len()) {
        let n = (size - offset).min(buf.len() as u64) as usize;
        file.read_exact_at(&mut buf[..n], offset).map_err(display)?;
        hash.update(&buf[..n]);
        tokio::task::yield_now().await;
    }
    Ok(hash.finalize().into())
}

fn hex_digest(bytes: Hash) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        write!(&mut hex, "{byte:02x}").expect("writing to a string");
    }
    hex
}

async fn timed_frame(
    stream: &mut impl MigrationStream,
    limit: Duration,
) -> Result<MigrateFrame, String> {
    tokio::time::timeout(limit, stream.recv())
        .await
        .map_err(display)?
        .map_err(display)
}

fn millis(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}
