//! Planned migration of a locally backed microVM using Firecracker File snapshots.
use crate::v2_core::{
    AttemptTuple, Clock, Digest32, KeyId, MigrationId, ProofAuthority, SourceStore, TargetLedger,
    VmError, VmState, WorkspaceId,
};
use crate::{
    cluster_move::{display, expect, recv, send},
    delta::checked_end,
    handover::{self, Arrival, Guest, Settled, Signer, short},
    host::HostFacts,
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
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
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

/// What the target checks before the source stops anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub workspace: WorkspaceId,
    pub migration_id: MigrationId,
    pub source_key: KeyId,
    pub host: HostFacts,
    pub guest_address: Option<Ipv4Addr>,
    /// The guest's gateway keeps its link address, which the guest has cached.
    pub gateway_mac: Option<[u8; 6]>,
    pub rootfs_sha256: Option<Digest32>,
    /// Space the disk occupies now, not its size.
    pub disk_used_bytes: u64,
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
pub struct Source<'a> {
    pub disk: &'a File,
    pub workspace: WorkspaceId,
    pub migration_id: MigrationId,
    pub host: HostFacts,
    pub guest_address: Option<Ipv4Addr>,
    /// The guest's gateway keeps its link address, which the guest has cached.
    pub gateway_mac: Option<[u8; 6]>,
    pub rootfs_sha256: Option<Digest32>,
    pub precopy: bool,
    /// Compare the target's key with the one this host trusts for that peer.
    pub trust: &'a (dyn Fn(&KeyId) -> Result<(), String> + Sync),
}

/// The adapter supplies empty, exclusive files in a protected staging area.
pub struct Staging<'a> {
    pub disk: &'a File,
    pub memory: &'a File,
    pub state: &'a File,
}

#[derive(Clone)]
pub struct Firecracker {
    pub root: PathBuf,
    pub network_overrides: Vec<(String, String)>,
    /// Step the guest's clock over the pause when it is loaded here. Firecracker
    /// refuses this for a snapshot from a host without [`HostFacts::tsc_clock`].
    pub clock_realtime: bool,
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

    /// The running process's version, which wrote any snapshot of its guest.
    pub fn version(&self) -> Result<String, String> {
        self.get("/version", "firecracker_version")?
            .as_str()
            .map(str::to_owned)
            .ok_or("invalid Firecracker version".into())
    }

    /// The state of a guest that this process holds. A process without one,
    /// or one that does not answer, is not proof that the guest is dead.
    pub fn vm_state(&self) -> Result<VmState, VmError> {
        match self.state().as_deref() {
            Ok("Running") => Ok(VmState::Running),
            Ok("Paused") => Ok(VmState::Paused),
            _ => Err(VmError::Unavailable),
        }
    }

    pub fn pause(&self) -> Result<(), String> {
        self.set_state("Paused")
    }

    pub fn resume(&self) -> Result<(), String> {
        self.set_state("Resumed")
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
                // They only live until the target has them.
                "sync_snapshot_files": false,
            })),
            SNAPSHOT_TIMEOUT,
        )
        .map(|_| ())
        .map_err(display)
    }

    /// Load the verified snapshot into this fresh process and keep it paused.
    pub fn load_paused(&self) -> Result<(), String> {
        if self.state()? != "Not started" {
            return Err("target Firecracker must be fresh".into());
        }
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
                // So that the guest can move on, or back, with a short pause.
                "track_dirty_pages": true,
                "resume_vm": false,
                "clock_realtime": self.clock_realtime,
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
        // The caller excludes other moves, so these are from one that was killed.
        for name in [memory, state] {
            match remove_file(root.join(name)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(display(error));
                }
                _ => (),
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

struct Pause<'a, G: Guest> {
    guest: &'a mut G,
    reversible: bool,
}

impl<G: Guest> Pause<'_, G> {
    fn start(&mut self) -> Result<(), String> {
        // A failed HTTP exchange can still have changed the VM state.
        self.reversible = true;
        self.guest.api().pause()
    }

    fn rollback(&mut self) -> Result<(), String> {
        let resumed = self.guest.api().resume();
        if self.guest.api().state()?.as_str() != "Running" {
            return resumed.and(Err("source did not return to Running".into()));
        }
        self.reversible = false;
        Ok(())
    }
}

impl<G: Guest> Drop for Pause<'_, G> {
    fn drop(&mut self) {
        if self.reversible {
            let _ = self.rollback();
        }
    }
}

pub async fn send_snapshot<A: ProofAuthority, C: Clock>(
    stream: &mut impl MigrationStream,
    source: Source<'_>,
    guest: &mut impl Guest,
    store: &mut impl SourceStore,
    signer: &Signer<'_, A, C>,
) -> Outcome {
    let mut pause = Pause {
        guest,
        reversible: false,
    };
    match transfer(stream, source, &mut pause, store, signer).await {
        Ok(receipt) => Ok(receipt),
        Err(mut cause) => {
            if pause.reversible
                && let Err(error) = pause.rollback()
            {
                cause.push_str(&format!("; source rollback failed: {error}"));
                // Report the state from this attempt. Drop handles cancellation only.
                pause.reversible = false;
            }
            let source_state = match pause.guest.api().vm_state() {
                Ok(VmState::Running) => SourceState::Running,
                Ok(VmState::Paused) if !matches!(store.load(), Ok(None)) => {
                    SourceState::PausedFenced
                }
                Ok(VmState::Paused) => SourceState::Paused,
                _ => SourceState::Unknown,
            };
            Err(Failure {
                cause: short(&cause),
                source_state,
            })
        }
    }
}

async fn transfer<A: ProofAuthority, C: Clock>(
    stream: &mut impl MigrationStream,
    source: Source<'_>,
    pause: &mut Pause<'_, impl Guest>,
    store: &mut impl SourceStore,
    signer: &Signer<'_, A, C>,
) -> Result<Receipt, String> {
    let started = Instant::now();
    let vm = &pause.guest.api().clone();
    if vm.state()? != "Running" {
        return Err("source Firecracker must be Running".into());
    }
    if !matches!(store.load(), Ok(None)) {
        return Err("an earlier move of this workspace is not settled".into());
    }
    let disk_meta = source.disk.metadata().map_err(display)?;
    let disk_bytes = disk_meta.len();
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
                workspace: source.workspace,
                migration_id: source.migration_id,
                source_key: signer.key,
                host: source.host,
                disk_used_bytes: disk_meta.blocks() * 512,
                guest_address: source.guest_address,
                gateway_mac: source.gateway_mac,
                rootfs_sha256: source.rootfs_sha256,
                memory_mib,
                precopy_disk: source.precopy,
                precopy_memory,
            },
        },
    )
    .await?;
    let MigrateFrame::Accepted { key: target_key } = recv(stream, FINAL_TIMEOUT).await? else {
        return Err("the target did not accept the request".into());
    };
    (source.trust)(&target_key)?;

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
    let state_hash = Sha256::digest(&body).into();
    let chunk = Chunk::new(&body).map_err(display)?;
    send(stream, IO_TIMEOUT, MigrateFrame::VmState { chunk }).await?;
    expect(stream, FINAL_TIMEOUT, MigrateFrame::Ready).await?;
    receipt.disk_verified = true;

    let attempt = AttemptTuple {
        workspace_id: source.workspace,
        migration_id: source.migration_id,
        source_key: signer.key,
        target_key,
        snapshot_digest: snapshot_digest(disk_bytes, disk_hash, memory_bytes, mem_hash, state_hash),
        not_after_unix_s: 0,
    };
    let Settled {
        source_state,
        cleanup_error,
        ..
    } = handover::give(
        stream,
        pause.guest,
        store,
        signer,
        attempt,
        &mut pause.reversible,
    )
    .await?;
    receipt.target_resumed = true;
    receipt.source_state = source_state;
    receipt.source_cleanup_error = cleanup_error;
    receipt.switchover_pause_ms = millis(switchover.elapsed());
    receipt.disk_sha256 = Digest32(disk_hash).to_string();
    receipt.total_ms = millis(started.elapsed());
    Ok(receipt)
}

/// Bind the one signed digest to all three parts of the copy.
fn snapshot_digest(
    disk_bytes: u64,
    disk: Hash,
    memory_bytes: u64,
    memory: Hash,
    state: Hash,
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(b"arca-fc-snapshot:");
    hash.update(disk_bytes.to_be_bytes());
    hash.update(disk);
    hash.update(memory_bytes.to_be_bytes());
    hash.update(memory);
    hash.update(state);
    Digest32(hash.finalize().into())
}

/// The caller compared the request with its own authorization, the two hosts
/// and the source's key. An error before the handover leaves nothing behind
/// that `arrival.stop` does not remove.
pub async fn receive_snapshot<A: ProofAuthority, C: Clock>(
    stream: &mut impl MigrationStream,
    request: &Request,
    staging: Staging<'_>,
    arrival: &mut impl Arrival,
    ledger: &mut impl TargetLedger,
    signer: &Signer<'_, A, C>,
) -> Result<(), String> {
    let snapshot_digest = match receive_copy(stream, request, staging, signer.key).await {
        Ok(digest) => digest,
        Err(message) => {
            handover::refuse(stream, &message).await;
            return Err(message);
        }
    };
    let expected = AttemptTuple {
        workspace_id: request.workspace,
        migration_id: request.migration_id,
        source_key: request.source_key,
        target_key: signer.key,
        snapshot_digest,
        not_after_unix_s: 0,
    };
    handover::take(stream, arrival, ledger, signer, expected).await
}

async fn receive_copy(
    stream: &mut impl MigrationStream,
    request: &Request,
    staging: Staging<'_>,
    key: KeyId,
) -> Result<Digest32, String> {
    if !(1..=MAX_MEMORY_MIB).contains(&request.memory_mib) {
        return Err("invalid requested Firecracker memory size".into());
    }
    for file in [staging.disk, staging.memory, staging.state] {
        if file.metadata().map_err(display)?.len() != 0 {
            return Err("snapshot staging must be empty".into());
        }
    }
    send(stream, IO_TIMEOUT, MigrateFrame::Accepted { key }).await?;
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
    // Only the disk has to survive a power loss. Memory and state are useless
    // without the process that is about to load them.
    staging.disk.sync_all().map_err(display)?;
    send(stream, IO_TIMEOUT, MigrateFrame::Ready).await?;
    Ok(snapshot_digest(
        disk_bytes,
        disk_hash,
        memory_bytes,
        memory_hash,
        Sha256::digest(&state).into(),
    ))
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

pub(crate) fn zero(file: &File, offset: u64, len: u64) -> Result<(), String> {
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

pub(crate) fn next_data(
    file: &File,
    offset: u64,
    bytes: u64,
    require_sparse: bool,
) -> Result<u64, String> {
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

fn millis(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}
