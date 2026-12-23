//! Cold move of a guest whose disk is a local file.
//!
//! The disk goes over in rounds, and each round is a connection of its own: the
//! target sends the hash of every block it already holds, and the source answers
//! with the blocks that differ. So a round that was cut goes on where it was,
//! and the last round, with the guest stopped, reads the disk once on both hosts
//! at the same time and sends little. Then the two hosts sign the handover, and
//! the guest boots on the target on trial ([`crate::v2_core::begin_trial`]).
use crate::{
    cluster_move::{display, expect, recv, send},
    handover::{self, Signer},
    hot_snapshot::{next_data, zero},
    transport::{Chunk, MAX_CHUNK_BYTES, MigrateFrame, MigrationStream, TransportError},
    v2_core::{
        AttemptTuple, Clock, Digest32, KeyId, LedgerEntry, MigrationId, ProofAuthority, SourceMark,
        SourceStore, TargetLedger, VmControl, VmError, VmState, WorkspaceId,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs::File, os::unix::fs::FileExt, sync::LazyLock, time::Duration};

/// A disk whose size this version was not tried with is refused before a copy.
pub const MAX_DISK_BYTES: u64 = 2 << 40;
const BLOCK: u64 = MAX_CHUNK_BYTES as u64;
/// Hashes go over for this many blocks at a time, and the source reports after each such part.
const PART: usize = 64;
/// What one [`MigrateFrame::KeepAlive`] of a round stands for: this many bytes were compared.
pub const PART_BYTES: u64 = BLOCK * PART as u64;
const READERS: usize = 4;
/// Without any progress for this long the other host counts as lost.
const IO_TIMEOUT: Duration = Duration::from_secs(120);

type Hash = [u8; 32];

static ZERO_BLOCK: LazyLock<Hash> =
    LazyLock::new(|| Sha256::digest(vec![0; MAX_CHUNK_BYTES]).into());

/// What one host's records and disks say about a machine. The root helper answers `cold-status` with it, and that
/// host's Arca decides by it, so both use this one type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub guest: GuestState,
    /// The fence of a machine that is leaving this host, or left it.
    pub mark: Option<Mark>,
    /// The fence of a machine that is arriving here. It is gone as soon as the trial has an outcome.
    pub arrival: Option<Arrival>,
    /// This host still takes the machine from the plan that its Arca admitted.
    pub admitted: bool,
    pub bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub staged_bytes: Option<u64>,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestState {
    Running,
    Paused,
    Stopped,
    /// Nothing proves that it runs or that it is dead.
    Unknown,
}

impl From<Result<VmState, VmError>> for GuestState {
    fn from(state: Result<VmState, VmError>) -> Self {
        match state {
            Ok(VmState::Running) => Self::Running,
            Ok(VmState::Paused) => Self::Paused,
            Ok(VmState::Stopped) => Self::Stopped,
            Err(_) => Self::Unknown,
        }
    }
}

/// The name of a [`SourceMark`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mark {
    Activated,
    RollbackVerified,
    Quarantined,
    Retired,
}

impl From<&SourceMark> for Mark {
    fn from(mark: &SourceMark) -> Self {
        match mark {
            SourceMark::Activated(_) => Self::Activated,
            SourceMark::RollbackVerified(_) => Self::RollbackVerified,
            SourceMark::Quarantined { .. } => Self::Quarantined,
            SourceMark::Retired(_) => Self::Retired,
        }
    }
}

/// The name of a [`LedgerEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arrival {
    Admitted,
    Committed,
    Resumed,
    Aborted,
    RollbackAcknowledged,
    Uncertain,
    Trying,
    Held,
}

impl From<&LedgerEntry> for Arrival {
    fn from(entry: &LedgerEntry) -> Self {
        match entry {
            LedgerEntry::Admitted(_) => Self::Admitted,
            LedgerEntry::Committed(_) => Self::Committed,
            LedgerEntry::Resumed(_) => Self::Resumed,
            LedgerEntry::Aborted(_) => Self::Aborted,
            LedgerEntry::RollbackAcknowledged(_) => Self::RollbackAcknowledged,
            LedgerEntry::Uncertain(_) => Self::Uncertain,
            LedgerEntry::Trying(_) => Self::Trying,
            LedgerEntry::Held(_) => Self::Held,
        }
    }
}

/// What the target compares with its own admission before it takes a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub workspace: WorkspaceId,
    pub migration_id: MigrationId,
    pub source_key: KeyId,
    /// The plan that the owner approved.
    pub plan: Digest32,
    pub clock_unix_s: u64,
    pub disk_bytes: u64,
    /// The guest is stopped and is handed over after this round.
    pub last: bool,
}

/// How a round ended for the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Round {
    /// Uncompressed data that the target did not have yet.
    pub sent_bytes: u64,
    /// The source is fenced. Only the target's signature says what comes next.
    pub handed_over: bool,
}

pub struct Source<'a> {
    pub disk: &'a File,
    pub request: Request,
    /// Compare the target's key with the one this host trusts for that peer.
    pub trust: &'a (dyn Fn(&KeyId) -> Result<(), String> + Sync),
}

/// The target's copy. `base` is an older copy of the same disk, kept as it is.
pub struct Staging {
    pub disk: File,
    pub base: Option<File>,
}

/// The stopped guest of the source, in the terms of the transitions: "paused"
/// says that it may start here again, and nothing else starts it meanwhile.
struct Halted<'a, V>(&'a mut V);

impl<V: VmControl> VmControl for Halted<'_, V> {
    fn state(&self) -> Result<VmState, VmError> {
        match self.0.state()? {
            VmState::Stopped => Ok(VmState::Paused),
            VmState::Running | VmState::Paused => Err(VmError::UnexpectedState),
        }
    }

    fn pause(&mut self) -> Result<(), VmError> {
        self.state().map(|_| ())
    }

    fn load_paused(&mut self) -> Result<(), VmError> {
        Err(VmError::UnexpectedState)
    }

    // Arca boots the guest again once no mark is left.
    fn resume(&mut self) -> Result<(), VmError> {
        Err(VmError::UnexpectedState)
    }

    fn stop(&mut self) -> Result<(), VmError> {
        self.0.stop()
    }
}

fn block_len(offset: u64, bytes: u64) -> usize {
    (bytes - offset).min(BLOCK) as usize
}

/// Hash the blocks from `first` on, at most one part. With `copy_to` every block goes there too.
fn hash_part(
    file: &File,
    copy_to: Option<&File>,
    first: u64,
    bytes: u64,
) -> Result<Vec<Hash>, String> {
    let blocks = bytes.div_ceil(BLOCK).saturating_sub(first).min(PART as u64) as usize;
    let mut hashes = vec![[0; 32]; blocks];
    let share = blocks.div_ceil(READERS).max(1);
    std::thread::scope(|scope| {
        let readers: Vec<_> = hashes
            .chunks_mut(share)
            .enumerate()
            .map(|(reader, hashes)| {
                let from = first + (reader * share) as u64;
                scope.spawn(move || hash_blocks(file, copy_to, from, bytes, hashes))
            })
            .collect();
        readers.into_iter().try_for_each(|reader| {
            reader
                .join()
                .map_err(|_| "a disk reader stopped".to_string())?
        })
    })?;
    Ok(hashes)
}

fn hash_blocks(
    file: &File,
    copy_to: Option<&File>,
    first: u64,
    bytes: u64,
    hashes: &mut [Hash],
) -> Result<(), String> {
    let mut buffer = vec![0; MAX_CHUNK_BYTES];
    let mut data = next_data(file, first * BLOCK, bytes, false)?;
    for (block, hash) in (first..).zip(hashes) {
        let offset = block * BLOCK;
        let n = block_len(offset, bytes);
        if data >= offset + n as u64 {
            *hash = zero_hash(n);
            if let Some(copy) = copy_to {
                zero(copy, offset, n as u64)?;
            }
            continue;
        }
        let buffer = &mut buffer[..n];
        file.read_exact_at(buffer, offset).map_err(display)?;
        *hash = Sha256::digest(&*buffer).into();
        if let Some(copy) = copy_to {
            copy.write_all_at(buffer, offset).map_err(display)?;
        }
        data = next_data(file, offset + n as u64, bytes, false)?;
    }
    Ok(())
}

fn zero_hash(len: usize) -> Hash {
    if len == MAX_CHUNK_BYTES {
        *ZERO_BLOCK
    } else {
        Sha256::digest(vec![0; len]).into()
    }
}

/// The one digest that both hosts sign: the plan, the size and every block.
struct DiskDigest(Sha256);

impl DiskDigest {
    fn new(request: &Request) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"arca-cold-disk:");
        hash.update(request.plan.0);
        hash.update(request.disk_bytes.to_be_bytes());
        Self(hash)
    }

    fn part(&mut self, hashes: &[Hash]) {
        self.0.update(hashes.as_flattened());
    }

    fn finish(self) -> Hash {
        self.0.finalize().into()
    }
}

/// Send one round, and after the last one hand the guest over. An error means
/// that the target can never have been allowed to start the guest.
pub async fn send_round<A: ProofAuthority, C: Clock>(
    stream: &mut impl MigrationStream,
    source: Source<'_>,
    guest: &mut impl VmControl,
    store: &mut impl SourceStore,
    signer: &Signer<'_, A, C>,
) -> Result<Round, String> {
    let Source {
        disk,
        request,
        trust,
    } = source;
    let bytes = request.disk_bytes;
    if !matches!(store.load(), Ok(None)) {
        return Err("an earlier move of this workspace is not settled".into());
    }
    if !(2048..=MAX_DISK_BYTES).contains(&bytes) {
        return Err("invalid source disk size".into());
    }
    if request.last && guest.state() != Ok(VmState::Stopped) {
        return Err("the guest must be stopped for the last round".into());
    }
    let start = MigrateFrame::ColdStart {
        request: request.clone(),
    };
    send(stream, IO_TIMEOUT, start).await?;
    let MigrateFrame::Accepted { key: target_key } = recv(stream, IO_TIMEOUT).await? else {
        return Err("the target did not accept the request".into());
    };
    trust(&target_key)?;

    let mut digest = DiskDigest::new(&request);
    let mut sent_bytes = 0;
    let mut buffer = vec![0; MAX_CHUNK_BYTES];
    for first in (0..bytes.div_ceil(BLOCK)).step_by(PART) {
        let theirs = match recv(stream, IO_TIMEOUT).await? {
            MigrateFrame::BlockHashes { first: from, chunk } if from == first => {
                chunk.decode().map_err(display)?
            }
            _ => return Err("the target did not say which blocks it has".into()),
        };
        let ours = hash_part(disk, None, first, bytes)?;
        if theirs.len() != ours.as_flattened().len() {
            return Err("the target named another number of blocks".into());
        }
        for (block, (our, their)) in (first..).zip(ours.iter().zip(theirs.as_chunks::<32>().0)) {
            if our == their {
                continue;
            }
            let offset = block * BLOCK;
            let buffer = &mut buffer[..block_len(offset, bytes)];
            disk.read_exact_at(buffer, offset).map_err(display)?;
            let frame = if buffer.iter().all(|&byte| byte == 0) {
                MigrateFrame::ZeroExtent {
                    offset,
                    len: buffer.len() as u64,
                }
            } else {
                sent_bytes += buffer.len() as u64;
                MigrateFrame::ExtentChunk {
                    offset,
                    chunk: Chunk::new(buffer).map_err(display)?,
                }
            };
            send(stream, IO_TIMEOUT, frame).await?;
        }
        digest.part(&ours);
        send(stream, IO_TIMEOUT, MigrateFrame::KeepAlive).await?;
    }
    if disk.metadata().map_err(display)?.len() != bytes {
        return Err("source disk size changed during migration".into());
    }
    send(stream, IO_TIMEOUT, MigrateFrame::RoundDone).await?;
    if !request.last {
        expect(stream, IO_TIMEOUT, MigrateFrame::RoundDone).await?;
        return Ok(Round {
            sent_bytes,
            handed_over: false,
        });
    }
    let sha256 = digest.finish();
    let checksum = MigrateFrame::VolumeChecksum {
        total_bytes: bytes,
        sha256,
    };
    send(stream, IO_TIMEOUT, checksum).await?;
    // The target writes its copy to the disk before it answers.
    expect(stream, handover::REPLY_TIMEOUT * 5, MigrateFrame::Ready).await?;
    let attempt = AttemptTuple {
        workspace_id: request.workspace,
        migration_id: request.migration_id,
        source_key: signer.key,
        target_key,
        snapshot_digest: Digest32(sha256),
        not_after_unix_s: 0,
    };
    let given = handover::give(
        stream,
        &mut Halted(guest),
        store,
        signer,
        attempt,
        &mut true,
    )
    .await;
    match (given, store.load()) {
        (Err(cause), Ok(None)) => Err(cause),
        // The target answers once it has seen the guest run. Until then the mark fences this host.
        _ => Ok(Round {
            sent_bytes,
            handed_over: true,
        }),
    }
}

/// Both directions of one connection, which a round uses at the same time.
pub struct Duplex<R, W> {
    pub reader: R,
    pub writer: W,
}

impl<R: MigrationStream, W: MigrationStream> MigrationStream for Duplex<R, W> {
    async fn send(&mut self, frame: MigrateFrame) -> Result<(), TransportError> {
        self.writer.send(frame).await
    }

    async fn recv(&mut self) -> Result<MigrateFrame, TransportError> {
        self.reader.recv().await
    }
}

/// Take one round into `staging`. The caller compared the request with its own
/// admission and the source's key. After `Ok` of the last round the source is
/// fenced and the guest may boot here on trial.
pub async fn receive_round<A: ProofAuthority, C: Clock>(
    stream: &mut Duplex<impl MigrationStream, impl MigrationStream>,
    request: &Request,
    staging: Staging,
    guest: &mut impl VmControl,
    ledger: &mut impl TargetLedger,
    signer: &Signer<'_, A, C>,
) -> Result<(), String> {
    let bytes = request.disk_bytes;
    if !(2048..=MAX_DISK_BYTES).contains(&bytes) {
        return Err("invalid source disk size".into());
    }
    let Staging { disk, base } = staging;
    if disk.metadata().map_err(display)?.len() != bytes {
        disk.set_len(bytes).map_err(display)?;
    }
    let base = base.filter(|base| base.metadata().is_ok_and(|meta| meta.len() == bytes));
    let accepted = MigrateFrame::Accepted { key: signer.key };
    send(&mut stream.writer, IO_TIMEOUT, accepted).await?;

    let (known, mut arrived) = tokio::sync::mpsc::unbounded_channel::<Vec<Hash>>();
    let (reading, copying) = (
        disk.try_clone().map_err(display)?,
        disk.try_clone().map_err(display)?,
    );
    let writer = &mut stream.writer;
    // Ahead of the source, which changes a block only after it saw the block's hash.
    let announce = async move {
        for first in (0..bytes.div_ceil(BLOCK)).step_by(PART) {
            let file = base
                .as_ref()
                .unwrap_or(&reading)
                .try_clone()
                .map_err(display)?;
            let copy = base
                .is_some()
                .then(|| copying.try_clone())
                .transpose()
                .map_err(display)?;
            let hashes =
                tokio::task::spawn_blocking(move || hash_part(&file, copy.as_ref(), first, bytes))
                    .await
                    .map_err(display)??;
            let chunk = Chunk::new(hashes.as_flattened()).map_err(display)?;
            let _ = known.send(hashes);
            send(
                writer,
                IO_TIMEOUT,
                MigrateFrame::BlockHashes { first, chunk },
            )
            .await?;
        }
        Ok::<_, String>(())
    };
    let mut digest = DiskDigest::new(request);
    let reader = &mut stream.reader;
    let take = async {
        for first in (0..bytes.div_ceil(BLOCK)).step_by(PART) {
            // The source answers a part after it got the part's hashes.
            let mut frame = recv(reader, IO_TIMEOUT).await?;
            let mut hashes = arrived.recv().await.ok_or("the copy here cannot be read")?;
            while frame != MigrateFrame::KeepAlive {
                let (offset, len, data) = match frame {
                    MigrateFrame::ExtentChunk { offset, chunk } => {
                        let data = chunk.decode().map_err(display)?;
                        (offset, data.len() as u64, Some(data))
                    }
                    MigrateFrame::ZeroExtent { offset, len } => (offset, len, None),
                    MigrateFrame::Failed { message, .. } => return Err(message),
                    _ => return Err("unexpected frame in a disk round".into()),
                };
                let hash = (offset / BLOCK)
                    .checked_sub(first)
                    .and_then(|index| hashes.get_mut(index as usize))
                    .filter(|_| offset % BLOCK == 0 && len == block_len(offset, bytes) as u64)
                    .ok_or("the source sent a block out of turn")?;
                match data {
                    Some(data) => {
                        *hash = Sha256::digest(&data).into();
                        disk.write_all_at(&data, offset).map_err(display)?;
                    }
                    None => {
                        *hash = zero_hash(len as usize);
                        zero(&disk, offset, len)?;
                    }
                }
                frame = recv(reader, IO_TIMEOUT).await?;
            }
            digest.part(&hashes);
        }
        expect(reader, IO_TIMEOUT, MigrateFrame::RoundDone).await
    };
    tokio::try_join!(announce, take)?;
    if !request.last {
        return send(stream, IO_TIMEOUT, MigrateFrame::RoundDone).await;
    }
    let sha256 = digest.finish();
    expect(
        stream,
        IO_TIMEOUT,
        MigrateFrame::VolumeChecksum {
            total_bytes: bytes,
            sha256,
        },
    )
    .await
    .map_err(|_| "the copy differs from the source's disk")?;
    tokio::task::spawn_blocking(move || disk.sync_all())
        .await
        .map_err(display)?
        .map_err(display)?;
    send(stream, IO_TIMEOUT, MigrateFrame::Ready).await?;
    let expected = AttemptTuple {
        workspace_id: request.workspace,
        migration_id: request.migration_id,
        source_key: request.source_key,
        target_key: signer.key,
        snapshot_digest: Digest32(sha256),
        not_after_unix_s: 0,
    };
    handover::take_trial(stream, guest, ledger, signer, expected).await
}
