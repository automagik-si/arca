//! Source and destination halves of a storage-independent cluster move.
#![forbid(unsafe_code)]

use crate::{
    MigrationLease, ServingStatus,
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
use tokio::runtime::{Handle, RuntimeFlavor};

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
    pub config: ClusterMoveConfig,
}

pub struct ClusterTarget<'a> {
    pub storage: &'a dyn StorageBackend,
    pub volume: &'a VolumeId,
    pub lease: &'a dyn MigrationLease,
    pub cutover: &'a dyn ClusterMoveTarget,
    pub config: ClusterMoveConfig,
    /// The device to attach for direct DRBD, RBD, or LV staging. Use `None`
    /// for a Ceph image whose kernel device may change when it is remapped.
    pub expected_device: Option<&'a Path>,
}

#[derive(Debug, Clone, Copy)]
pub struct ClusterMoveConfig {
    pub io_timeout: Duration,
    /// Allow for both peers to read and hash the entire volume.
    pub checksum_timeout: Duration,
    /// Allow the destination to cold boot and finish routing cutover.
    pub cutover_boot_timeout: Duration,
}

impl Default for ClusterMoveConfig {
    fn default() -> Self {
        Self {
            io_timeout: Duration::from_secs(15),
            checksum_timeout: Duration::from_secs(3600),
            cutover_boot_timeout: Duration::from_secs(300),
        }
    }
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

/// Run a hook that may wait for a disk, a program or a guest. Tokio lets one worker at a time watch every socket and
/// timer, and a hook that held that worker would stop them all. On a multi-thread runtime another thread takes over
/// meanwhile; a current-thread one has no other. The hooks borrow from the caller, so `spawn_blocking` cannot take them.
/// Inside a `LocalSet` on a multi-thread runtime this panics, because tokio allows no `block_in_place` there.
fn blocking<T>(hook: impl FnOnce() -> T) -> T {
    match Handle::try_current().map(|runtime| runtime.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(hook),
        _ => hook(),
    }
}

/// Owns the staging target, so that every way out of a move closes it exactly once and through `blocking`: an error, a
/// cancelled move and a runtime that shuts down as well. Closing may run a program, such as `rbd unmap`. It stays on the
/// thread that drops the move, because a runtime that shuts down would never start it as a task of its own.
struct Staging<T: BlockDeltaTarget>(Option<T>);

impl<T: BlockDeltaTarget> Staging<T> {
    fn target(&mut self) -> &mut T {
        self.0.as_mut().expect("taken only to close it")
    }

    /// Finish the target and drop it.
    fn finish(mut self) -> io::Result<()> {
        let mut target = self.0.take().expect("taken only to close it");
        blocking(move || target.finish())
    }
}

impl<T: BlockDeltaTarget> Drop for Staging<T> {
    fn drop(&mut self) {
        if let Some(target) = self.0.take() {
            blocking(move || drop(target));
        }
    }
}

struct SourceSnapshots<'a, S: BlockDeltaSource> {
    source: &'a mut S,
    snapshots: Vec<String>,
}

impl<S: BlockDeltaSource> SourceSnapshots<'_, S> {
    fn create(&mut self, name: &str) -> io::Result<()> {
        blocking(|| self.source.snapshot_create(name))?;
        self.snapshots.push(name.into());
        Ok(())
    }

    fn remove(&mut self, name: &str) -> io::Result<()> {
        blocking(|| self.source.snapshot_remove(name))?;
        self.snapshots.retain(|snapshot| snapshot != name);
        Ok(())
    }

    fn cleanup(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        self.snapshots.retain(
            |name| match blocking(|| self.source.snapshot_remove(name)) {
                Ok(()) => false,
                Err(error) => {
                    errors.push(format!("removing snapshot {name}: {error}"));
                    true
                }
            },
        );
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
    frozen: bool,
    fenced: bool,
}

impl SourceQuiesce<'_> {
    fn thaw(&mut self) -> Result<(), String> {
        if self.frozen && !self.fenced {
            self.frozen = false;
            blocking(|| self.source.fsthaw())?;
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
        frozen: false,
        fenced: false,
    };
    let result: Result<(), String> = async {
        let mut previous = format!("{}-0", plan.snapshot_prefix);
        source.create(&previous).map_err(display)?;
        let mut round = RoundSender {
            stream,
            timeout: plan.config.io_timeout,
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
        blocking(|| cutover.fsfreeze())?;
        quiesce.frozen = true;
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
            plan.config.io_timeout,
            MigrateFrame::VolumeChecksum {
                total_bytes: bytes,
                sha256: digest,
            },
        )
        .await?;
        expect(
            round.stream,
            plan.config.checksum_timeout,
            MigrateFrame::Ready,
        )
        .await?;
        match blocking(|| cutover.fence_source()) {
            Ok(()) => quiesce.fenced = true,
            Err(SourceFenceError::StillPrimary(error)) => return Err(error),
            Err(SourceFenceError::Unknown(error)) => {
                quiesce.fenced = true;
                return Err(error);
            }
        }
        send(round.stream, plan.config.io_timeout, MigrateFrame::Activate).await?;
        expect(
            round.stream,
            plan.config.cutover_boot_timeout,
            MigrateFrame::MigrationDone,
        )
        .await?;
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
        let extents = blocking(|| source.extents(previous, snapshot)).map_err(display)?;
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
                blocking(|| source.read_exact_at(snapshot, next, page)).map_err(display)?;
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

/// Stage a volume, then serve it. A move that is dropped, even before its first poll, still closes `staging`.
pub fn receive_cluster_move(
    stream: &mut impl MigrationStream,
    staging: impl BlockDeltaTarget,
    target: ClusterTarget<'_>,
) -> impl Future<Output = Result<ServingStatus, ClusterMoveError>> {
    let staging = Staging(Some(staging));
    async move { receive(stream, staging, target).await }
}

async fn receive(
    stream: &mut impl MigrationStream,
    mut staging: Staging<impl BlockDeltaTarget>,
    target: ClusterTarget<'_>,
) -> Result<ServingStatus, ClusterMoveError> {
    if staging.target().staged_device() != target.expected_device {
        return Err(ClusterMoveError::new(
            "staging device differs from the planned cutover device",
            false,
        ));
    }
    stage(stream, staging.target(), target.config)
        .await
        .map_err(|cause| ClusterMoveError::new(cause, false))?;
    staging
        .finish()
        .map_err(|cause| ClusterMoveError::new(cause, false))?;
    send(stream, target.config.io_timeout, MigrateFrame::Ready)
        .await
        .map_err(|cause| ClusterMoveError::new(cause, false))?;
    expect(
        stream,
        target.config.cutover_boot_timeout,
        MigrateFrame::Activate,
    )
    .await
    .map_err(|cause| ClusterMoveError::new(cause, false))?;

    let result = blocking(|| {
        let device = target
            .storage
            .attach_primary(target.volume, &target.lease.current()?)
            .map_err(display)?;
        if let Some(staged_device) = target.expected_device {
            if device != staged_device {
                return Err("attached device differs from the verified staging device".into());
            }
        } else {
            arca_mvm_engine::helper::workspace::validate_block_device_path(&device)?;
            if device
                .as_os_str()
                .as_encoded_bytes()
                .starts_with(b"/dev/drbd")
            {
                return Err("DRBD requires staging through the active DRBD device".into());
            }
        }
        target.cutover.launch(&device)?;
        target.cutover.drain_retry_proxy()
    });
    if let Err(cause) = result {
        let mut error = ClusterMoveError::new(cause, true);
        blocking(|| match target.cutover.stop() {
            Ok(()) => {
                if let Err(demote) = target.storage.demote_secondary(target.volume) {
                    error.cleanup.push(format!("demoting target: {demote}"));
                }
            }
            Err(stop) => error.cleanup.push(format!("stopping target: {stop}")),
        });
        return Err(error);
    }
    // Once routing has moved, a disconnected source must not stop the healthy target.
    Ok(
        match send(
            stream,
            target.config.io_timeout,
            MigrateFrame::MigrationDone,
        )
        .await
        {
            Ok(()) => ServingStatus::Acknowledged,
            Err(cause) => ServingStatus::ServingUnacknowledged { cause },
        },
    )
}

async fn stage(
    stream: &mut impl MigrationStream,
    target: &mut impl BlockDeltaTarget,
    config: ClusterMoveConfig,
) -> Result<(), String> {
    let timeout = config.io_timeout;
    let bytes = blocking(|| target.total_bytes()).map_err(display)?;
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
                let data = chunk.decode().map_err(display)?;
                blocking(|| target.write_all_at(offset, &data)).map_err(display)?;
            } else {
                blocking(|| target.zero(offset, len)).map_err(display)?;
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
    blocking(|| target.sync()).map_err(display)?;
    let staged_hash = checksum(bytes, |offset, buf| target.read_exact_at(offset, buf))
        .await
        .map_err(display)?;
    let MigrateFrame::VolumeChecksum {
        total_bytes,
        sha256,
    } = recv(stream, config.checksum_timeout).await?
    else {
        return Err("expected final volume checksum".into());
    };
    if total_bytes != bytes
        || blocking(|| target.total_bytes()).map_err(display)? != bytes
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
        blocking(|| {
            read(offset, &mut buf[..len])?;
            hash.update(&buf[..len]);
            io::Result::Ok(())
        })?;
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
        MigrateFrame::Failed { message, .. } => Err(message),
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
