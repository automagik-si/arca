//! Source and destination halves of a storage-independent cluster move.
#![forbid(unsafe_code)]

use crate::{
    MigrationLease,
    delta::{
        BlockDeltaSource, BlockDeltaTarget, BlockExtent, ExtentKind, checked_end, validate_extents,
    },
    live::GuestQuiesce,
    transport::{Chunk, MAX_CHUNK_BYTES, MigrateFrame, MigrationStream},
};
use arca_storage::{StorageBackend, VolumeId};
use sha2::{Digest, Sha256};
use std::{
    fmt, io,
    path::Path,
    time::{Duration, Instant},
};

const BLOCK_CHUNK: usize = 1024 * 1024;
const MAX_VOLUME_BYTES: u64 = 64 << 40;
const MAX_ROUNDS: u32 = 64;

#[derive(Debug)]
pub enum SourceFenceError {
    StillPrimary(String),
    Unknown(String),
}

pub trait ClusterMoveSource: GuestQuiesce {
    /// Stop the source writer and fence its volume. StillPrimary certifies that
    /// the source can be thawed safely. Use Unknown on ambiguous failure.
    fn fence_source(&self) -> Result<(), SourceFenceError>;
}

pub trait ClusterMoveTarget: Sync {
    /// Boot the guest and return only after it is ready to serve.
    fn launch(&self, device: &Path) -> Result<(), String>;
    fn drain_retry_proxy(&self) -> Result<(), String>;
    /// Return success only after the guest can no longer access the device.
    fn stop(&self) -> Result<(), String>;
}

pub struct ClusterMovePlan<'a> {
    /// Unique ASCII prefix within the source volume's snapshot namespace.
    pub snapshot_prefix: &'a str,
    pub max_catchup_rounds: u32,
    pub convergence_threshold_bytes: u64,
    pub io_timeout: Duration,
}

pub struct ClusterTarget<'a> {
    pub storage: &'a dyn StorageBackend,
    pub volume: &'a VolumeId,
    pub lease: &'a dyn MigrationLease,
    pub cutover: &'a dyn ClusterMoveTarget,
    pub io_timeout: Duration,
}

#[derive(Debug, Default)]
pub struct ClusterMoveStats {
    pub catchup_rounds: u32,
    pub data_bytes: u64,
    pub zero_bytes: u64,
    pub cutover_duration: Duration,
}

#[derive(Debug)]
pub struct ClusterMoveError {
    pub cause: String,
    pub source_may_be_fenced: bool,
    pub cleanup: Vec<String>,
}

impl fmt::Display for ClusterMoveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cluster move: {}", self.cause)?;
        for error in &self.cleanup {
            write!(f, "; {error}")?;
        }
        Ok(())
    }
}
impl std::error::Error for ClusterMoveError {}

impl ClusterMoveError {
    fn new(cause: impl fmt::Display, source_may_be_fenced: bool) -> Self {
        Self {
            cause: cause.to_string(),
            source_may_be_fenced,
            cleanup: Vec::new(),
        }
    }
}

struct SourceSnapshots<'a, S: BlockDeltaSource> {
    source: &'a mut S,
    snapshots: Vec<String>,
}

impl<S: BlockDeltaSource> SourceSnapshots<'_, S> {
    fn create(&mut self, name: &str) -> io::Result<()> {
        self.source.snapshot_create(name)?;
        self.snapshots.push(name.into());
        Ok(())
    }

    fn remove(&mut self, name: &str) -> io::Result<()> {
        self.source.snapshot_remove(name)?;
        self.snapshots.retain(|snapshot| snapshot != name);
        Ok(())
    }

    fn cleanup(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        self.snapshots
            .retain(|name| match self.source.snapshot_remove(name) {
                Ok(()) => false,
                Err(error) => {
                    errors.push(format!("removing snapshot {name}: {error}"));
                    true
                }
            });
        errors
    }
}

impl<S: BlockDeltaSource> Drop for SourceSnapshots<'_, S> {
    fn drop(&mut self) {
        self.cleanup();
    }
}

struct SourceQuiesce<'a> {
    source: &'a dyn ClusterMoveSource,
    freeze_attempted: bool,
    fenced: bool,
}

impl SourceQuiesce<'_> {
    fn thaw(&mut self) -> Result<(), String> {
        if self.freeze_attempted && !self.fenced {
            self.freeze_attempted = false;
            self.source.fsthaw()?;
        }
        Ok(())
    }
}

impl Drop for SourceQuiesce<'_> {
    fn drop(&mut self) {
        let _ = self.thaw();
    }
}

/// Run against a peer running receive_cluster_move. After fencing the source,
/// loss of contact cannot safely be treated as an abort.
pub async fn execute_cluster_move(
    stream: &mut impl MigrationStream,
    source: &mut impl BlockDeltaSource,
    cutover: &dyn ClusterMoveSource,
    plan: ClusterMovePlan<'_>,
) -> Result<ClusterMoveStats, ClusterMoveError> {
    let bytes = source.total_bytes();
    if !(1..=MAX_VOLUME_BYTES).contains(&bytes) || plan.max_catchup_rounds > MAX_ROUNDS {
        return Err(ClusterMoveError::new(
            "invalid volume size or round limit",
            false,
        ));
    }
    let mut source = SourceSnapshots {
        source,
        snapshots: Vec::new(),
    };
    let mut stats = ClusterMoveStats::default();
    let mut quiesce = SourceQuiesce {
        source: cutover,
        freeze_attempted: false,
        fenced: false,
    };
    let result: Result<(), String> = async {
        let mut previous = format!("{}-0", plan.snapshot_prefix);
        source.create(&previous).map_err(display)?;
        let mut round = RoundSender {
            stream,
            timeout: plan.io_timeout,
            bytes,
            stats: &mut stats,
        };
        round.send(source.source, None, &previous, 0, false).await?;

        for index in 1..=plan.max_catchup_rounds {
            let name = format!("{}-{index}", plan.snapshot_prefix);
            source.create(&name).map_err(display)?;
            let dirty = round
                .send(source.source, Some(&previous), &name, index, false)
                .await?;
            source.remove(&previous).map_err(display)?;
            previous = name;
            round.stats.catchup_rounds = index;
            if dirty <= plan.convergence_threshold_bytes {
                break;
            }
        }

        let started = Instant::now();
        quiesce.freeze_attempted = true;
        cutover.fsfreeze()?;
        let name = format!("{}-final", plan.snapshot_prefix);
        source.create(&name).map_err(display)?;
        round
            .send(
                source.source,
                Some(&previous),
                &name,
                round.stats.catchup_rounds + 1,
                true,
            )
            .await?;
        let digest = checksum(bytes, |offset, buf| {
            source.source.read_exact_at(&name, offset, buf)
        })
        .await
        .map_err(display)?;
        send(
            round.stream,
            plan.io_timeout,
            MigrateFrame::VolumeChecksum {
                total_bytes: bytes,
                sha256: digest,
            },
        )
        .await?;
        expect(round.stream, plan.io_timeout, MigrateFrame::Ready).await?;
        match cutover.fence_source() {
            Ok(()) => quiesce.fenced = true,
            Err(SourceFenceError::StillPrimary(error)) => return Err(error),
            Err(SourceFenceError::Unknown(error)) => {
                quiesce.fenced = true;
                return Err(error);
            }
        }
        send(round.stream, plan.io_timeout, MigrateFrame::Activate).await?;
        expect(round.stream, plan.io_timeout, MigrateFrame::MigrationDone).await?;
        stats.cutover_duration = started.elapsed();
        Ok(())
    }
    .await;
    let mut cleanup = Vec::new();
    if let Err(error) = quiesce.thaw() {
        cleanup.push(format!("thawing source: {error}"));
    }
    cleanup.extend(source.cleanup());
    match result {
        Ok(()) if cleanup.is_empty() => Ok(stats),
        Ok(()) => Err(ClusterMoveError {
            cause: "target serving, source cleanup failed".into(),
            source_may_be_fenced: true,
            cleanup,
        }),
        Err(cause) => Err(ClusterMoveError {
            cause,
            source_may_be_fenced: quiesce.fenced,
            cleanup,
        }),
    }
}

struct RoundSender<'a, S> {
    stream: &'a mut S,
    timeout: Duration,
    bytes: u64,
    stats: &'a mut ClusterMoveStats,
}

impl<S: MigrationStream> RoundSender<'_, S> {
    async fn send(
        &mut self,
        source: &mut impl BlockDeltaSource,
        previous: Option<&str>,
        snapshot: &str,
        round: u32,
        final_round: bool,
    ) -> Result<u64, String> {
        let extents = source.extents(previous, snapshot).map_err(display)?;
        validate_extents(&extents, self.bytes).map_err(display)?;
        send(
            self.stream,
            self.timeout,
            MigrateFrame::ExtentHeader {
                total_bytes: self.bytes,
                round,
                final_round,
            },
        )
        .await?;
        let mut cursor = 0;
        let mut dirty = 0;
        let mut buffer = vec![0; BLOCK_CHUNK];
        for BlockExtent { offset, len, kind } in extents {
            if previous.is_none() && offset > cursor {
                self.zero(cursor, offset - cursor).await?;
            }
            dirty += len;
            cursor = offset + len;
            if kind == ExtentKind::Zero {
                self.zero(offset, len).await?;
                continue;
            }
            let mut next = offset;
            while next < cursor {
                let len = (cursor - next).min(BLOCK_CHUNK as u64);
                let page = &mut buffer[..len as usize];
                source
                    .read_exact_at(snapshot, next, page)
                    .map_err(display)?;
                if page.iter().all(|&b| b == 0) {
                    self.zero(next, len).await?;
                } else {
                    let chunk = Chunk::new(page).map_err(display)?;
                    send(
                        self.stream,
                        self.timeout,
                        MigrateFrame::ExtentChunk {
                            offset: next,
                            chunk,
                        },
                    )
                    .await?;
                    self.stats.data_bytes += len;
                }
                next += len;
            }
        }
        if previous.is_none() && cursor < self.bytes {
            self.zero(cursor, self.bytes - cursor).await?;
        }
        send(self.stream, self.timeout, MigrateFrame::RoundDone).await?;
        expect(self.stream, self.timeout, MigrateFrame::RoundDone).await?;
        Ok(dirty)
    }

    async fn zero(&mut self, offset: u64, len: u64) -> Result<(), String> {
        send(
            self.stream,
            self.timeout,
            MigrateFrame::ZeroExtent { offset, len },
        )
        .await?;
        self.stats.zero_bytes += len;
        Ok(())
    }
}

pub async fn receive_cluster_move(
    stream: &mut impl MigrationStream,
    mut staging: impl BlockDeltaTarget,
    target: ClusterTarget<'_>,
) -> Result<(), ClusterMoveError> {
    stage(stream, &mut staging, target.io_timeout)
        .await
        .map_err(|cause| ClusterMoveError::new(cause, false))?;
    staging
        .finish()
        .map_err(|cause| ClusterMoveError::new(cause, false))?;
    drop(staging);
    send(stream, target.io_timeout, MigrateFrame::Ready)
        .await
        .map_err(|cause| ClusterMoveError::new(cause, false))?;
    expect(stream, target.io_timeout, MigrateFrame::Activate)
        .await
        .map_err(|cause| ClusterMoveError::new(cause, false))?;

    let result = (|| {
        let device = target
            .storage
            .attach_primary(target.volume, &target.lease.current()?)
            .map_err(display)?;
        arca_runners::firecracker::helper::workspace::validate_block_device_path(&device)?;
        target.cutover.launch(&device)?;
        target.cutover.drain_retry_proxy()
    })();
    if let Err(cause) = result {
        let mut error = ClusterMoveError::new(cause, true);
        match target.cutover.stop() {
            Ok(()) => {
                if let Err(demote) = target.storage.demote_secondary(target.volume) {
                    error.cleanup.push(format!("demoting target: {demote}"));
                }
            }
            Err(stop) => error.cleanup.push(format!("stopping target: {stop}")),
        }
        return Err(error);
    }
    // Once routing has moved, a disconnected source must not stop the healthy target.
    send(stream, target.io_timeout, MigrateFrame::MigrationDone)
        .await
        .map_err(|cause| ClusterMoveError::new(cause, true))
}

async fn stage(
    stream: &mut impl MigrationStream,
    target: &mut impl BlockDeltaTarget,
    timeout: Duration,
) -> Result<(), String> {
    let bytes = target.total_bytes().map_err(display)?;
    if !(1..=MAX_VOLUME_BYTES).contains(&bytes) {
        return Err("invalid destination size".into());
    }
    let mut final_seen = false;
    for expected in 0..=MAX_ROUNDS + 1 {
        let MigrateFrame::ExtentHeader {
            total_bytes,
            round,
            final_round,
        } = recv(stream, timeout).await?
        else {
            return Err("expected extent round header".into());
        };
        if round != expected || total_bytes != bytes || (round == 0 && final_round) {
            return Err("unexpected extent round or volume size".into());
        }
        let mut cursor = 0;
        loop {
            let (offset, len, data) = match recv(stream, timeout).await? {
                MigrateFrame::ExtentChunk { offset, chunk } => {
                    (offset, u64::from(chunk.raw_len), Some(chunk))
                }
                MigrateFrame::ZeroExtent { offset, len } => (offset, len, None),
                MigrateFrame::RoundDone => break,
                _ => return Err("unexpected extent frame".into()),
            };
            if round == 0 && offset != cursor {
                return Err("initial round must cover the full destination".into());
            }
            cursor = checked_end(offset, len, cursor, bytes).map_err(display)?;
            if let Some(chunk) = data {
                target
                    .write_all_at(offset, &chunk.decode().map_err(display)?)
                    .map_err(display)?;
            } else {
                target.zero(offset, len).map_err(display)?;
            }
        }
        if round == 0 && cursor != bytes {
            return Err("incomplete initial round".into());
        }
        send(stream, timeout, MigrateFrame::RoundDone).await?;
        if final_round {
            final_seen = true;
            break;
        }
    }
    if !final_seen {
        return Err("missing final extent round".into());
    }
    target.sync().map_err(display)?;
    let staged_hash = checksum(bytes, |offset, buf| target.read_exact_at(offset, buf))
        .await
        .map_err(display)?;
    let MigrateFrame::VolumeChecksum {
        total_bytes,
        sha256,
    } = recv(stream, timeout).await?
    else {
        return Err("expected final volume checksum".into());
    };
    if total_bytes != bytes
        || target.total_bytes().map_err(display)? != bytes
        || staged_hash != sha256
    {
        return Err("final volume length or checksum mismatch".into());
    }
    Ok(())
}

async fn checksum(
    bytes: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<[u8; 32]> {
    let mut buf = vec![0; MAX_CHUNK_BYTES];
    let mut hash = Sha256::new();
    let mut offset = 0;
    while offset < bytes {
        let len = (bytes - offset).min(buf.len() as u64) as usize;
        read(offset, &mut buf[..len])?;
        hash.update(&buf[..len]);
        offset += len as u64;
        tokio::task::yield_now().await;
    }
    Ok(hash.finalize().into())
}

pub(crate) fn display(error: impl fmt::Display) -> String {
    error.to_string()
}

pub(crate) async fn recv(
    stream: &mut impl MigrationStream,
    timeout: Duration,
) -> Result<MigrateFrame, String> {
    match tokio::time::timeout(timeout, stream.recv())
        .await
        .map_err(display)?
        .map_err(display)?
    {
        MigrateFrame::Failed { message } => Err(message),
        frame => Ok(frame),
    }
}
pub(crate) async fn send(
    stream: &mut impl MigrationStream,
    timeout: Duration,
    frame: MigrateFrame,
) -> Result<(), String> {
    tokio::time::timeout(timeout, stream.send(frame))
        .await
        .map_err(display)?
        .map_err(display)
}
pub(crate) async fn expect(
    stream: &mut impl MigrationStream,
    timeout: Duration,
    expected: MigrateFrame,
) -> Result<(), String> {
    if recv(stream, timeout).await? != expected {
        return Err(format!("expected {expected:?}"));
    }
    Ok(())
}
