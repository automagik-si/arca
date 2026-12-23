//! Integrity-checked frames for an authenticated, dedicated migration stream.
#![forbid(unsafe_code)]

use crate::lz4;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, future::Future, io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MIGRATE_ALPN: &[u8] = b"arca/fc-migrate/1";
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const _: () = assert!(arca_uffd::MAX_PAGE_BYTES as usize <= MAX_CHUNK_BYTES);
// A move request carries the CPU's feature list.
const MAX_HEADER_BYTES: usize = 16 << 10;
const DIGEST_BYTES: usize = 32;

#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    Json(serde_json::Error),
    InvalidFrame(&'static str),
    VerifyError,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "migration stream: {error}"),
            Self::Json(error) => write!(f, "migration header: {error}"),
            Self::InvalidFrame(reason) => f.write_str(reason),
            Self::VerifyError => f.write_str("migration frame integrity verification failed"),
        }
    }
}
impl std::error::Error for TransportError {}
impl From<io::Error> for TransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<serde_json::Error> for TransportError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chunk {
    pub raw_len: u32,
    pub sha256: [u8; DIGEST_BYTES],
    #[serde(skip)]
    pub lz4_payload: Vec<u8>,
}

impl Chunk {
    pub fn new(raw: &[u8]) -> Result<Self, TransportError> {
        if raw.len() > MAX_CHUNK_BYTES {
            return Err(TransportError::InvalidFrame("chunk exceeds limit"));
        }
        Ok(Self {
            raw_len: raw.len() as u32,
            sha256: Sha256::digest(raw).into(),
            lz4_payload: lz4::compress(raw),
        })
    }

    pub fn decode(&self) -> Result<Vec<u8>, TransportError> {
        let len = self.raw_len as usize;
        if len > MAX_CHUNK_BYTES {
            return Err(TransportError::InvalidFrame(
                "uncompressed chunk exceeds limit",
            ));
        }
        let raw =
            lz4::decompress(&self.lz4_payload, len).map_err(|_| TransportError::VerifyError)?;
        if raw.len() != len || Sha256::digest(&raw).as_slice() != self.sha256 {
            return Err(TransportError::VerifyError);
        }
        Ok(raw)
    }
}

/// Why a target cannot prove how an attempt ended. The source changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoProof {
    Uncertain,
    Busy,
    Unknown,
    /// A cold move: the guest boots there on trial.
    Trying,
    /// A cold move: the guest may have done work there. The owner decides.
    Held,
}

impl fmt::Display for NoProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Uncertain => {
                "the target took the guest but does not see it running; start it there, then settle the move"
            }
            Self::Busy => "the target is still working on this move; settle it again in a moment",
            Self::Unknown => "the target has no record of this move",
            Self::Trying => "the target is still checking the guest; settle it again in a moment",
            Self::Held => {
                "the guest ran on the target, may have done work there and is stopped on both hosts; the owner chooses which disk to keep"
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum MigrateFrame {
    HotStart {
        request: crate::hot_snapshot::Request,
    },
    MemoryChecksum {
        bytes: u64,
        sha256: [u8; DIGEST_BYTES],
    },
    /// The target may take the guest and names its key.
    Accepted {
        key: crate::v2_core::KeyId,
    },
    /// One round of a cold move, see [`crate::cold`].
    ColdStart {
        request: crate::cold::Request,
    },
    /// The hashes of the blocks that the target holds, from block `first` on.
    BlockHashes {
        first: u64,
        chunk: Chunk,
    },
    // Used between the source helper and its caller.
    ColdResult {
        result: Result<crate::cold::Round, String>,
    },
    Attempt {
        tuple: crate::v2_core::AttemptTuple,
    },
    Proof {
        cert: crate::v2_core::Certificate,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    NoProof {
        reason: NoProof,
    },
    // Used between the source helper and operator CLI.
    HotResult {
        result: crate::hot_snapshot::Outcome,
    },
    SettleResult {
        result: Result<crate::handover::Settled, String>,
    },
    MemoryHeader {
        bytes: u64,
    },
    PreCopyPage {
        offset: u64,
        chunk: Chunk,
    },
    DiffPage {
        offset: u64,
        chunk: Chunk,
    },
    PreCopyDone,
    VmState {
        chunk: Chunk,
    },
    FetchPageRequest {
        offset: u64,
        len: u32,
    },
    FetchPageResponse {
        offset: u64,
        chunk: Chunk,
    },
    Ready,
    Activate,
    Resumed,
    KeepAlive,
    PostCopyComplete,
    MigrationDone,
    Failed {
        message: String,
        target_stopped: bool,
    },
    ExtentHeader {
        total_bytes: u64,
        round: u32,
        final_round: bool,
    },
    ExtentChunk {
        offset: u64,
        chunk: Chunk,
    },
    ZeroExtent {
        offset: u64,
        len: u64,
    },
    RoundDone,
    VolumeChecksum {
        total_bytes: u64,
        sha256: [u8; DIGEST_BYTES],
    },
}

impl MigrateFrame {
    fn chunk_mut(&mut self) -> Option<&mut Chunk> {
        match self {
            Self::PreCopyPage { chunk, .. }
            | Self::DiffPage { chunk, .. }
            | Self::VmState { chunk }
            | Self::FetchPageResponse { chunk, .. }
            | Self::BlockHashes { chunk, .. }
            | Self::ExtentChunk { chunk, .. } => Some(chunk),
            _ => None,
        }
    }
}

pub trait MigrationStream: Send {
    fn send(
        &mut self,
        frame: MigrateFrame,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;
    /// Consumers must call `Chunk::decode` before using chunk bytes. The frame
    /// digest covers the compressed wire data, and decoding verifies the raw data.
    fn recv(&mut self) -> impl Future<Output = Result<MigrateFrame, TransportError>> + Send;
}

pub struct FramedStream<S>(S);

impl<S> FramedStream<S> {
    pub fn new(stream: S) -> Self {
        Self(stream)
    }

    pub fn into_inner(self) -> S {
        self.0
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> MigrationStream for FramedStream<S> {
    async fn send(&mut self, mut frame: MigrateFrame) -> Result<(), TransportError> {
        let payload = frame
            .chunk_mut()
            .map(|chunk| std::mem::take(&mut chunk.lz4_payload))
            .unwrap_or_default();
        let header = serde_json::to_vec(&frame)?;
        let sizes = frame_sizes(header.len(), payload.len())?;
        let mut hash = Sha256::new();
        hash.update(sizes);
        hash.update(&header);
        hash.update(&payload);
        self.0.write_all(&sizes).await?;
        self.0.write_all(&header).await?;
        self.0.write_all(&payload).await?;
        self.0.write_all(&hash.finalize()).await?;
        self.0.flush().await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<MigrateFrame, TransportError> {
        let mut sizes = [0; 8];
        self.0.read_exact(&mut sizes).await?;
        let (header_len, payload_len) = (
            u32::from_be_bytes(sizes[..4].try_into().expect("header size")) as usize,
            u32::from_be_bytes(sizes[4..].try_into().expect("payload size")) as usize,
        );
        frame_sizes(header_len, payload_len)?;
        let mut header = vec![0; header_len];
        self.0.read_exact(&mut header).await?;
        // Only allocate for bytes received. A peer declaring a large, truncated
        // payload cannot trigger an allocation of the declared size upfront.
        let mut payload = Vec::new();
        let count = (&mut self.0)
            .take(payload_len as u64)
            .read_to_end(&mut payload)
            .await?;
        if count != payload_len {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let mut digest = [0; DIGEST_BYTES];
        self.0.read_exact(&mut digest).await?;
        let mut hash = Sha256::new();
        hash.update(sizes);
        hash.update(&header);
        hash.update(&payload);
        if hash.finalize().as_slice() != digest {
            return Err(TransportError::VerifyError);
        }
        let mut frame: MigrateFrame = serde_json::from_slice(&header)?;
        match frame.chunk_mut() {
            Some(chunk) => {
                chunk.lz4_payload = payload;
            }
            None if !payload.is_empty() => {
                return Err(TransportError::InvalidFrame("unexpected frame payload"));
            }
            None => {}
        }
        Ok(frame)
    }
}

fn frame_sizes(header: usize, payload: usize) -> Result<[u8; 8], TransportError> {
    if !(1..=MAX_HEADER_BYTES).contains(&header)
        || payload > MAX_FRAME_BYTES - DIGEST_BYTES - 8 - header
    {
        return Err(TransportError::InvalidFrame(
            "migration frame size out of bounds",
        ));
    }
    let mut sizes = [0; 8];
    sizes[..4].copy_from_slice(&(header as u32).to_be_bytes());
    sizes[4..].copy_from_slice(&(payload as u32).to_be_bytes());
    Ok(sizes)
}

#[cfg(feature = "link")]
pub type QuicStream =
    FramedStream<tokio::io::Join<iroh::endpoint::RecvStream, iroh::endpoint::SendStream>>;

#[cfg(feature = "link")]
pub fn quic_stream(
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
) -> QuicStream {
    FramedStream::new(tokio::io::join(recv, send))
}

/// The connection must stay open for the lifetime of the migration.
#[cfg(feature = "link")]
pub async fn connect(
    link: &arca_link::Link,
    peer: &str,
) -> arca_link::Result<(iroh::endpoint::Connection, QuicStream)> {
    let connection = link.connect(peer, MIGRATE_ALPN).await?;
    let (send, recv) = connection
        .open_bi()
        .await
        .map_err(|_| arca_link::Error::Runtime("opening migration stream"))?;
    Ok((connection, quic_stream(send, recv)))
}

#[cfg(feature = "link")]
pub fn protocol(handler: arca_link::StreamHandler) -> (&'static [u8], arca_link::StreamHandler) {
    (MIGRATE_ALPN, handler)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn integrity_and_length_limits() {
        let frame = MigrateFrame::ExtentChunk {
            offset: 0,
            chunk: Chunk::new(&[42; 4096]).unwrap(),
        };
        let mut writer = FramedStream::new(tokio::io::join(tokio::io::empty(), Vec::new()));
        writer.send(frame.clone()).await.unwrap();
        let (_, wire) = writer.into_inner().into_inner();
        let mut reader = FramedStream::new(tokio::io::join(wire.as_slice(), tokio::io::sink()));
        assert_eq!(reader.recv().await.unwrap(), frame);

        for index in [8, wire.len() - 1, wire.len() - DIGEST_BYTES - 1] {
            let mut damaged = wire.clone();
            damaged[index] ^= 1;
            let mut reader =
                FramedStream::new(tokio::io::join(damaged.as_slice(), tokio::io::sink()));
            assert!(matches!(
                reader.recv().await,
                Err(TransportError::VerifyError)
            ));
        }
        let mut reader =
            FramedStream::new(tokio::io::join(&wire[..wire.len() - 1], tokio::io::sink()));
        assert!(matches!(reader.recv().await, Err(TransportError::Io(_))));
        let limits = [0, 0, 0, 1, 255, 255, 255, 255];
        let mut reader = FramedStream::new(tokio::io::join(&limits[..], tokio::io::sink()));
        assert!(matches!(
            reader.recv().await,
            Err(TransportError::InvalidFrame(_))
        ));
    }
}
