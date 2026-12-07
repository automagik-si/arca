#![forbid(unsafe_code)]

mod support;

use arca_fc_migrate::{
    cluster_move::{
        ClusterMovePlan, ClusterMoveSource, ClusterMoveTarget, ClusterTarget, SourceFenceError,
        execute_cluster_move, receive_cluster_move,
    },
    delta::{
        BlockDeltaSource, BlockDeltaTarget, BlockExtent, LvmThinDeltaSource, parse_rbd_diff,
        parse_thin_delta,
    },
    live::GuestQuiesce,
    transport::{
        FramedStream, MIGRATE_ALPN, MigrateFrame, MigrationStream, TransportError, connect,
        protocol, quic_stream,
    },
};
use arca_link::{Config, Link, Network, PairLink, State};
use arca_storage::{CommandOutput, CommandRunner, StorageError, VolumeId};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fmt::Write,
    io,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use support::{Ownership, Storage, TIMEOUT, Temp, Traffic, lease, tcp_pair};

const BLOCK: usize = 4096;
const SIZE: usize = BLOCK * 8;
type Image = Arc<Mutex<Vec<u8>>>;

#[derive(Clone, Copy)]
enum Backend {
    Ceph,
    Thin,
}

struct MockVolume {
    live: Image,
    snapshots: BTreeMap<String, Vec<u8>>,
    kind: Backend,
}

impl BlockDeltaSource for MockVolume {
    fn total_bytes(&self) -> u64 {
        SIZE as u64
    }

    fn snapshot_create(&mut self, name: &str) -> io::Result<()> {
        assert!(
            self.snapshots
                .insert(name.into(), self.live.lock().unwrap().clone())
                .is_none()
        );
        Ok(())
    }

    fn extents(&mut self, previous: Option<&str>, snapshot: &str) -> io::Result<Vec<BlockExtent>> {
        let now = &self.snapshots[snapshot];
        let before = previous.map(|x| &self.snapshots[x]);
        let mut ceph = Vec::new();
        let mut thin =
            String::from("<superblock data_block_size=\"8\"><diff left=\"1\" right=\"2\">");
        for (block, data) in now.chunks_exact(BLOCK).enumerate() {
            let offset = block * BLOCK;
            let empty = data.iter().all(|&b| b == 0);
            if let Some(old) = before {
                if old[offset..offset + BLOCK] == *data {
                    continue;
                }
            } else if empty {
                continue;
            }
            let kind = if empty {
                "left_only"
            } else if before.is_none() {
                "same"
            } else {
                "different"
            };
            write!(thin, "<{kind} begin=\"{block}\" length=\"1\"/>").unwrap();
            ceph.push(json!({"offset":offset, "length":BLOCK, "exists":if empty { "false" } else { "true" }}));
        }
        thin.push_str("</diff></superblock>");
        match self.kind {
            Backend::Ceph => parse_rbd_diff(&serde_json::to_string(&ceph).unwrap(), SIZE as u64),
            Backend::Thin => parse_thin_delta(&thin, SIZE as u64, before.is_none()),
        }
    }

    fn read_exact_at(&mut self, name: &str, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        let offset = offset as usize;
        bytes.copy_from_slice(&self.snapshots[name][offset..offset + bytes.len()]);
        Ok(())
    }

    fn snapshot_remove(&mut self, name: &str) -> io::Result<()> {
        assert!(self.snapshots.remove(name).is_some());
        Ok(())
    }
}

struct Staging(Image);
impl BlockDeltaTarget for Staging {
    fn total_bytes(&mut self) -> io::Result<u64> {
        Ok(self.0.lock().unwrap().len() as u64)
    }
    fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        let start = offset as usize;
        bytes.copy_from_slice(&self.0.lock().unwrap()[start..start + bytes.len()]);
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let start = offset as usize;
        self.0.lock().unwrap()[start..start + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }
    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ChangeDuringTransfer<S> {
    inner: S,
    image: Image,
    round: Option<u32>,
    corrupt_checksum: bool,
}
impl<S: MigrationStream> MigrationStream for ChangeDuringTransfer<S> {
    async fn send(&mut self, mut frame: MigrateFrame) -> Result<(), TransportError> {
        match &mut frame {
            MigrateFrame::ExtentHeader { round, .. } => self.round = Some(*round),
            MigrateFrame::ExtentChunk { .. } => match self.round.take() {
                Some(0) => self.image.lock().unwrap()[BLOCK..2 * BLOCK].fill(63),
                Some(1) => self.image.lock().unwrap()[2 * BLOCK..3 * BLOCK].fill(91),
                _ => {}
            },
            MigrateFrame::VolumeChecksum { sha256, .. } if self.corrupt_checksum => sha256[0] ^= 1,
            _ => {}
        }
        self.inner.send(frame).await
    }
    async fn recv(&mut self) -> Result<MigrateFrame, TransportError> {
        self.inner.recv().await
    }
}

struct SourceCutover {
    live: Image,
    route: Arc<AtomicUsize>,
    ownership: Arc<Mutex<Ownership>>,
}
impl GuestQuiesce for SourceCutover {
    fn fsfreeze(&self) -> Result<(), String> {
        self.route.store(0, Ordering::Release);
        self.live.lock().unwrap()[0..BLOCK].fill(0);
        Ok(())
    }
    fn fsthaw(&self) -> Result<(), String> {
        self.route.store(1, Ordering::Release);
        Ok(())
    }
}
impl ClusterMoveSource for SourceCutover {
    fn fence_source(&self) -> Result<(), SourceFenceError> {
        self.ownership.lock().unwrap().primary = None;
        Ok(())
    }
}
struct TargetCutover {
    route: Arc<AtomicUsize>,
    retries: Arc<AtomicUsize>,
    device: &'static str,
}
impl ClusterMoveTarget for TargetCutover {
    fn launch(&self, device: &Path) -> Result<(), String> {
        assert_eq!(device, Path::new(self.device));
        Ok(())
    }
    fn drain_retry_proxy(&self) -> Result<(), String> {
        let start = Instant::now();
        while self.retries.load(Ordering::Acquire) == 0 && start.elapsed() < Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(self.retries.load(Ordering::Acquire) > 0);
        self.route.store(2, Ordering::Release);
        Ok(())
    }
    fn stop(&self) -> Result<(), String> {
        Ok(())
    }
}

async fn move_image(
    kind: Backend,
    corrupt_checksum: bool,
    a: impl MigrationStream,
    mut b: impl MigrationStream,
) {
    let mut initial = vec![0; SIZE];
    initial[..BLOCK].fill(42);
    let live = Arc::new(Mutex::new(initial));
    let mut source = MockVolume {
        live: live.clone(),
        snapshots: BTreeMap::new(),
        kind,
    };
    let result = Arc::new(Mutex::new(vec![0xff; SIZE]));
    let target = Staging(result.clone());
    let ownership = Arc::new(Mutex::new(Ownership {
        primary: Some("source"),
        ..Ownership::default()
    }));
    let device = match kind {
        Backend::Ceph => "/dev/drbd9",
        Backend::Thin => "/dev/rbd9",
    };
    let storage = Storage {
        owner: ownership.clone(),
        side: "target",
        dev: device,
    };
    let traffic = Traffic::start().await;
    let source_cutover = SourceCutover {
        live: live.clone(),
        route: traffic.route.clone(),
        ownership: ownership.clone(),
    };
    let target_cutover = TargetCutover {
        route: traffic.route.clone(),
        retries: traffic.retries.clone(),
        device,
    };
    let id = VolumeId::new("workspace").unwrap();
    let witness = || Ok(lease("target"));
    let mut a = ChangeDuringTransfer {
        inner: a,
        image: live.clone(),
        round: None,
        corrupt_checksum,
    };
    let sending = async {
        let result = execute_cluster_move(
            &mut a,
            &mut source,
            &source_cutover,
            ClusterMovePlan {
                snapshot_prefix: "test",
                max_catchup_rounds: 5,
                convergence_threshold_bytes: 0,
                io_timeout: TIMEOUT,
            },
        )
        .await;
        drop(a);
        result
    };
    let receiving = async {
        let result = receive_cluster_move(
            &mut b,
            target,
            ClusterTarget {
                storage: &storage,
                volume: &id,
                lease: &witness,
                cutover: &target_cutover,
                io_timeout: TIMEOUT,
            },
        )
        .await;
        drop(b);
        result
    };
    let (sent, received) = if corrupt_checksum {
        tokio::join!(sending, receiving)
    } else {
        traffic.request().await;
        let (s, r, ()) = tokio::join!(sending, receiving, traffic.across_cutover());
        (s, r)
    };
    assert!(source.snapshots.is_empty());
    let ownership = ownership.lock().unwrap();
    if corrupt_checksum {
        assert!(received.unwrap_err().cause.contains("checksum mismatch"));
        assert!(!sent.unwrap_err().source_may_be_fenced);
        assert_eq!(ownership.primary, Some("source"));
        assert_eq!(ownership.target_attaches, 0);
        assert_eq!(traffic.route.load(Ordering::Acquire), 1);
        return;
    }
    let stats = sent.unwrap();
    received.unwrap();
    assert_eq!(stats.catchup_rounds, 3);
    assert_eq!(stats.data_bytes, (3 * BLOCK) as u64);
    assert_eq!(stats.zero_bytes, SIZE as u64);
    assert!(stats.cutover_duration < Duration::from_secs(1), "{stats:?}");
    assert_eq!(*result.lock().unwrap(), *live.lock().unwrap());
    assert_eq!(ownership.primary, Some("target"));
    assert_eq!(ownership.target_attaches, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ceph_to_thin_over_tcp() {
    let (a, b) = tcp_pair().await;
    move_image(
        Backend::Ceph,
        false,
        FramedStream::new(a),
        FramedStream::new(b),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thin_to_ceph_over_arca_link_quic() {
    let server_dir = Temp::new();
    let client_dir = Temp::new();
    let server_state = State::new(&server_dir.0).unwrap();
    let client_state = State::new(&client_dir.0).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let completed = Arc::new(tokio::sync::Notify::new());
    let done = completed.clone();
    let server = Link::start_with_handler(
        server_state.clone(),
        Config {
            name: Some("target".into()),
            ..Config::default()
        },
        Network::local(),
        Some(protocol(Arc::new(move |_, send, recv| {
            let (tx, done) = (tx.clone(), done.clone());
            Box::pin(async move {
                tx.send(quic_stream(send, recv))
                    .await
                    .map_err(|_| arca_link::Error::Runtime("missing test receiver"))?;
                done.notified().await;
                Ok(())
            })
        }))),
    )
    .await
    .unwrap();
    let client = Link::start(client_state, Config::default(), Network::local())
        .await
        .unwrap();
    let invite = server_state.pair(10).unwrap();
    client
        .join(&PairLink::parse(&invite.link).unwrap())
        .await
        .unwrap();
    let (connection, mut a) = connect(&client, "target").await.unwrap();
    assert_eq!(connection.alpn(), MIGRATE_ALPN);
    // QUIC only announces a bidi stream to the peer after its first write.
    a.send(MigrateFrame::Ready).await.unwrap();
    let mut b = tokio::time::timeout(TIMEOUT, rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b.recv().await.unwrap(), MigrateFrame::Ready);
    move_image(Backend::Thin, false, a, b).await;
    completed.notify_one();
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_checksum_keeps_source_primary() {
    let (a, b) = tcp_pair().await;
    move_image(
        Backend::Ceph,
        true,
        FramedStream::new(a),
        FramedStream::new(b),
    )
    .await;
}

#[derive(Default)]
struct ThinRunner(Mutex<Vec<Vec<String>>>);

impl CommandRunner for ThinRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, StorageError> {
        self.0.lock().unwrap().push(
            std::iter::once(program)
                .chain(args.iter().copied())
                .map(str::to_string)
                .collect(),
        );
        let stdout = match (program, args) {
            ("lvcreate" | "lvremove" | "dmsetup", _) => "",
            ("lvs", ["--noheadings", "-o", "thin_id", "vg-a/s0"]) => "21\n",
            ("lvs", ["--noheadings", "-o", "thin_id", "vg-a/s1"]) => "22\n",
            (
                "thin_delta",
                [
                    "--metadata-snap",
                    "--thin1",
                    "21",
                    "--thin2",
                    "22",
                    "/dev/mapper/vg--a-fast--pool_tmeta",
                ],
            ) => "<superblock data_block_size=\"8\"><diff><different begin=\"0\" length=\"1\"/>",
            _ => panic!("unexpected argv {program} {args:?}"),
        };
        Ok(CommandOutput {
            status_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        })
    }
}

#[test]
fn real_thin_adapter_releases_reserved_metadata_when_delta_stream_is_truncated() {
    let runner = Arc::new(ThinRunner::default());
    let mut source =
        LvmThinDeltaSource::new(runner.clone(), "vg-a", "fast-pool", "tenant", SIZE as u64)
            .unwrap();
    source.snapshot_create("s0").unwrap();
    source.snapshot_create("s1").unwrap();
    assert!(source.extents(Some("s0"), "s1").is_err());
    let calls = runner.0.lock().unwrap();
    assert_eq!(
        calls[0],
        ["lvcreate", "-s", "-kn", "vg-a/tenant", "-n", "s0"]
    );
    assert_eq!(
        calls[4],
        [
            "dmsetup",
            "message",
            "vg--a-fast--pool-tpool",
            "0",
            "reserve_metadata_snap"
        ]
    );
    assert_eq!(
        calls[6],
        [
            "dmsetup",
            "message",
            "vg--a-fast--pool-tpool",
            "0",
            "release_metadata_snap"
        ]
    );
}

#[test]
fn extent_parsers_reject_invalid_geometry_and_unknown_entries() {
    assert!(parse_rbd_diff(r#"[{"offset":0,"length":1,"exists":"unknown"}]"#, 512).is_err());
    assert!(
        parse_rbd_diff(
            r#"[{"offset":512,"length":18446744073709551615,"exists":"true"}]"#,
            512
        )
        .is_err()
    );
    assert!(parse_thin_delta(r#"<superblock data_block_size="8"><diff><typo begin="0" length="1"/></diff></superblock>"#, 4096, false).is_err());
    assert!(parse_thin_delta(r#"<superblock data_block_size="8"><diff><same begin="0" length="1"/><left_only begin="0" length="1"/></diff></superblock>"#, 4096, false).is_err());
}
