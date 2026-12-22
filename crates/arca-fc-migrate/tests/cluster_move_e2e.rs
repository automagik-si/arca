#![forbid(unsafe_code)]

mod support;

use arca_fc_migrate::{
    ServingStatus,
    cluster_move::{
        ClusterMoveConfig, ClusterMovePlan, ClusterMoveSource, ClusterMoveTarget, ClusterTarget,
        SourceFenceError, execute_cluster_move, receive_cluster_move,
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
use support::{FinalAckStream, Ownership, Storage, TIMEOUT, Temp, Traffic, lease, tcp_pair};

const BLOCK: usize = 4096;
const SIZE: usize = BLOCK * 8;
type Image = Arc<Mutex<Vec<u8>>>;

/// Makes one hook wait for the runtime's own timer, so the runtime must be served meanwhile. `block_on` panics on a
/// thread that still counts as a worker, so a hook that holds one is caught each time and not only by chance.
#[derive(Clone, Default)]
struct Slow {
    hook: &'static str,
    delay: Duration,
    waited: Arc<AtomicUsize>,
}
impl Slow {
    fn new(hook: &'static str) -> Self {
        Self {
            hook,
            delay: Duration::from_millis(1),
            ..Self::default()
        }
    }
    fn wait(&self, hook: &str) {
        if self.hook == hook {
            tokio::runtime::Handle::current().block_on(async {
                if !self.delay.is_zero() {
                    tokio::time::sleep(self.delay).await;
                }
            });
            self.waited.fetch_add(1, Ordering::Release);
        }
    }
}

#[derive(Clone, Copy)]
enum Backend {
    Ceph,
    Thin,
}

struct MockVolume {
    live: Image,
    snapshots: BTreeMap<String, Vec<u8>>,
    kind: Backend,
    slow: Slow,
}

impl BlockDeltaSource for MockVolume {
    fn total_bytes(&self) -> u64 {
        SIZE as u64
    }

    fn snapshot_create(&mut self, name: &str) -> io::Result<()> {
        self.slow.wait("snapshot_create");
        assert!(
            self.snapshots
                .insert(name.into(), self.live.lock().unwrap().clone())
                .is_none()
        );
        Ok(())
    }

    fn extents(&mut self, previous: Option<&str>, snapshot: &str) -> io::Result<Vec<BlockExtent>> {
        self.slow.wait("extents");
        let now = &self.snapshots[snapshot];
        let before = previous.map(|x| &self.snapshots[x]);
        let mut ceph = Vec::new();
        let mut thin =
            String::from("<superblock data_block_size=\"8\"><diff left=\"1\" right=\"2\">");
        for (block, data) in now.as_chunks::<BLOCK>().0.iter().enumerate() {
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
        self.slow.wait("source read");
        let offset = offset as usize;
        bytes.copy_from_slice(&self.snapshots[name][offset..offset + bytes.len()]);
        Ok(())
    }

    fn snapshot_remove(&mut self, name: &str) -> io::Result<()> {
        self.slow.wait("snapshot_remove");
        assert!(self.snapshots.remove(name).is_some());
        Ok(())
    }
}

struct Staging {
    image: Image,
    device: Option<&'static str>,
    checksum_delay: Duration,
    open: bool,
    closed: Arc<AtomicUsize>,
    slow: Slow,
}
/// As the Ceph target does it.
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
impl BlockDeltaTarget for Staging {
    fn staged_device(&self) -> Option<&Path> {
        self.device.map(Path::new)
    }
    fn total_bytes(&mut self) -> io::Result<u64> {
        self.slow.wait("total_bytes");
        Ok(self.image.lock().unwrap().len() as u64)
    }
    fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        self.slow.wait("staging read");
        if !self.checksum_delay.is_zero() {
            std::thread::sleep(self.checksum_delay);
        }
        let start = offset as usize;
        bytes.copy_from_slice(&self.image.lock().unwrap()[start..start + bytes.len()]);
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.slow.wait("write_all_at");
        let start = offset as usize;
        self.image.lock().unwrap()[start..start + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }
    fn zero(&mut self, offset: u64, len: u64) -> io::Result<()> {
        self.slow.wait("zero");
        let start = offset as usize;
        self.image.lock().unwrap()[start..start + len as usize].fill(0);
        Ok(())
    }
    fn sync(&mut self) -> io::Result<()> {
        self.slow.wait("sync");
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        if std::mem::take(&mut self.open) {
            self.slow.wait("finish");
            self.closed.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }
}

struct ChangeDuringTransfer<S> {
    inner: S,
    image: Image,
    round: Option<u32>,
    fault: Fault,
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
            MigrateFrame::VolumeChecksum { sha256, .. } if self.fault == Fault::Checksum => {
                sha256[0] ^= 1
            }
            _ => {}
        }
        self.inner.send(frame).await
    }
    async fn recv(&mut self) -> Result<MigrateFrame, TransportError> {
        let frame = self.inner.recv().await?;
        if self.fault == Fault::SlowCutover && frame == MigrateFrame::Ready {
            // Delay activation while the receiver is already waiting for it.
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        Ok(frame)
    }
}

struct SourceCutover {
    live: Image,
    route: Arc<AtomicUsize>,
    ownership: Arc<Mutex<Ownership>>,
    fail_freeze: bool,
    staging_closed: Arc<AtomicUsize>,
    slow: Slow,
}
impl GuestQuiesce for SourceCutover {
    fn fsfreeze(&self) -> Result<(), String> {
        self.slow.wait("fsfreeze");
        if self.fail_freeze {
            return Err("injected freeze failure".into());
        }
        self.route.store(0, Ordering::Release);
        self.live.lock().unwrap()[0..BLOCK].fill(0);
        Ok(())
    }
    fn fsthaw(&self) -> Result<(), String> {
        self.slow.wait("fsthaw");
        assert!(!self.fail_freeze, "thaw after failed freeze");
        self.route.store(1, Ordering::Release);
        Ok(())
    }
}
impl ClusterMoveSource for SourceCutover {
    fn fence_source(&self) -> Result<(), SourceFenceError> {
        self.slow.wait("fence_source");
        // The target is ready only once it has closed its staging.
        assert_eq!(self.staging_closed.load(Ordering::Acquire), 1);
        self.ownership.lock().unwrap().primary = None;
        Ok(())
    }
}
struct TargetCutover {
    route: Arc<AtomicUsize>,
    retries: Arc<AtomicUsize>,
    device: &'static str,
    boot_delay: Duration,
    fail_launch: bool,
    slow: Slow,
}
impl ClusterMoveTarget for TargetCutover {
    fn launch(&self, device: &Path) -> Result<(), String> {
        assert_eq!(device, Path::new(self.device));
        self.slow.wait("launch");
        if self.fail_launch {
            return Err("injected launch failure".into());
        }
        if !self.boot_delay.is_zero() {
            std::thread::sleep(self.boot_delay);
        }
        Ok(())
    }
    fn drain_retry_proxy(&self) -> Result<(), String> {
        self.slow.wait("drain_retry_proxy");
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
        self.slow.wait("stop");
        assert_ne!(
            self.route.load(Ordering::Acquire),
            2,
            "stopped a serving target"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    Checksum,
    Freeze,
    Launch,
    AckLost,
    SlowCutover,
    DrbdDirect,
    DrbdBackingLv,
}

async fn move_image(
    kind: Backend,
    fault: Fault,
    a: impl MigrationStream + 'static,
    b: impl MigrationStream + 'static,
) {
    move_with_slow_hook(kind, fault, &Slow::default(), a, b).await;
}

async fn move_with_slow_hook(
    kind: Backend,
    fault: Fault,
    slow: &Slow,
    a: impl MigrationStream + 'static,
    b: impl MigrationStream + 'static,
) {
    let mut b = FinalAckStream::new(
        b,
        (fault == Fault::AckLost).then_some(MigrateFrame::MigrationDone),
    );
    let mut initial = vec![0; SIZE];
    initial[..BLOCK].fill(42);
    let live = Arc::new(Mutex::new(initial));
    let closed = Arc::new(AtomicUsize::new(0));
    let mut source = MockVolume {
        live: live.clone(),
        snapshots: BTreeMap::new(),
        kind,
        slow: slow.clone(),
    };
    let result = Arc::new(Mutex::new(vec![0xff; SIZE]));
    let ownership = Arc::new(Mutex::new(Ownership {
        primary: Some("source"),
        ..Ownership::default()
    }));
    let (device, expected_device) = match (kind, fault) {
        (_, Fault::DrbdDirect | Fault::DrbdBackingLv) => ("/dev/drbd9", Some("/dev/drbd9")),
        (Backend::Ceph, _) => ("/dev/vg/workspace", Some("/dev/vg/workspace")),
        (Backend::Thin, _) => ("/dev/rbd9", None),
    };
    let staging_device = if fault == Fault::DrbdBackingLv {
        Some("/dev/vg/workspace")
    } else {
        expected_device
    };
    let slow_delay = if fault == Fault::SlowCutover {
        Duration::from_millis(300)
    } else {
        Duration::ZERO
    };
    let target = Staging {
        image: result.clone(),
        device: staging_device,
        checksum_delay: slow_delay,
        open: true,
        closed: closed.clone(),
        slow: slow.clone(),
    };
    let storage = Storage {
        owner: ownership.clone(),
        side: "target",
        dev: device,
    };
    let traffic = Traffic::start().await;
    if !slow.hook.is_empty() {
        // The other tests check that a client retries. Here the drain must not depend on how fast one does.
        traffic.retries.store(1, Ordering::Release);
    }
    let source_cutover = SourceCutover {
        live: live.clone(),
        route: traffic.route.clone(),
        ownership: ownership.clone(),
        fail_freeze: fault == Fault::Freeze,
        staging_closed: closed.clone(),
        slow: slow.clone(),
    };
    let target_cutover = TargetCutover {
        route: traffic.route.clone(),
        retries: traffic.retries.clone(),
        device,
        boot_delay: slow_delay,
        fail_launch: fault == Fault::Launch,
        slow: slow.clone(),
    };
    let id = VolumeId::new("workspace").unwrap();
    let witness = || Ok(lease("target"));
    let mut a = ChangeDuringTransfer {
        inner: a,
        image: live.clone(),
        round: None,
        fault,
    };
    let mut config = ClusterMoveConfig::default();
    if fault == Fault::SlowCutover {
        config.io_timeout = Duration::from_millis(150);
    }
    // Both halves run on the runtime's workers, as they do under a server.
    let sending = tokio::spawn(async move {
        let result = execute_cluster_move(
            &mut a,
            &mut source,
            &source_cutover,
            ClusterMovePlan {
                snapshot_prefix: "test",
                max_catchup_rounds: 5,
                convergence_threshold_bytes: 0,
                config,
            },
        )
        .await;
        drop(a);
        (result, source)
    });
    let receiving = tokio::spawn(async move {
        receive_cluster_move(
            &mut b,
            target,
            ClusterTarget {
                storage: &storage,
                volume: &id,
                lease: &witness,
                cutover: &target_cutover,
                config,
                expected_device: expected_device.map(Path::new),
            },
        )
        .await
    });
    // A half that panics ends the test at once. The client below would go on asking for ever.
    let sending = async { sending.await.unwrap() };
    let receiving = async { receiving.await.unwrap() };
    let ((sent, source), received) = if matches!(
        fault,
        Fault::Checksum | Fault::Freeze | Fault::Launch | Fault::DrbdBackingLv
    ) {
        tokio::join!(sending, receiving)
    } else {
        traffic.request().await;
        let (s, r, ()) = tokio::join!(sending, receiving, traffic.across_cutover());
        (s, r)
    };
    assert!(source.snapshots.is_empty());
    assert_eq!(closed.load(Ordering::Acquire), 1);
    let ownership = ownership.lock().unwrap();
    if fault == Fault::DrbdBackingLv {
        assert!(
            received
                .unwrap_err()
                .cause
                .contains("staging device differs")
        );
        assert!(!sent.unwrap_err().source_may_be_fenced);
        assert_eq!(*result.lock().unwrap(), vec![0xff; SIZE]);
        assert_eq!(ownership.primary, Some("source"));
        assert_eq!(ownership.target_attaches, 0);
        return;
    }
    if fault == Fault::Checksum {
        assert!(received.unwrap_err().cause.contains("checksum mismatch"));
        assert!(!sent.unwrap_err().source_may_be_fenced);
        assert_eq!(ownership.primary, Some("source"));
        assert_eq!(ownership.target_attaches, 0);
        assert_eq!(traffic.route.load(Ordering::Acquire), 1);
        return;
    }
    if fault == Fault::Freeze {
        let error = sent.unwrap_err();
        assert_eq!(error.cause, "injected freeze failure");
        assert!(!error.source_may_be_fenced);
        assert!(error.cleanup.is_empty());
        assert!(received.is_err());
        assert_eq!(ownership.primary, Some("source"));
        assert_eq!(ownership.target_attaches, 0);
        return;
    }
    if fault == Fault::Launch {
        let error = received.unwrap_err();
        assert_eq!(error.cause, "injected launch failure");
        assert!(error.source_may_be_fenced && error.cleanup.is_empty());
        assert!(sent.unwrap_err().source_may_be_fenced);
        assert_eq!(ownership.primary, None);
        assert_eq!(ownership.target_demotes, 1);
        return;
    }
    if fault == Fault::AckLost {
        assert!(sent.unwrap_err().source_may_be_fenced);
        assert!(matches!(
            received.unwrap(),
            ServingStatus::ServingUnacknowledged { .. }
        ));
    } else {
        let stats = sent.unwrap();
        assert_eq!(received.unwrap(), ServingStatus::Acknowledged);
        assert_eq!(stats.catchup_rounds, 3);
        assert_eq!(stats.data_bytes, (3 * BLOCK) as u64);
        assert_eq!(stats.zero_bytes, SIZE as u64);
        if fault == Fault::SlowCutover {
            assert!(
                stats.cutover_duration >= Duration::from_millis(900),
                "{stats:?}"
            );
        }
    }
    assert_eq!(*result.lock().unwrap(), *live.lock().unwrap());
    assert_eq!(ownership.primary, Some("target"));
    assert_eq!(ownership.target_attaches, 1);
    assert_eq!(ownership.target_demotes, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ceph_to_thin_over_tcp() {
    let (a, b) = tcp_pair().await;
    move_image(
        Backend::Ceph,
        Fault::None,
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
    move_image(Backend::Thin, Fault::None, a, b).await;
    completed.notify_one();
    client.shutdown().await;
    server.shutdown().await;
}

/// One slow hook at a time: an earlier one in the same poll would already have moved the runtime to another thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn no_hook_of_a_move_stops_the_runtime_while_it_blocks() {
    for (hook, fault) in [
        ("snapshot_create", Fault::None),
        ("extents", Fault::None),
        ("source read", Fault::None),
        ("snapshot_remove", Fault::None),
        ("fsfreeze", Fault::None),
        ("fsthaw", Fault::Checksum),
        ("fence_source", Fault::None),
        ("total_bytes", Fault::None),
        ("write_all_at", Fault::None),
        ("zero", Fault::None),
        ("sync", Fault::None),
        ("staging read", Fault::None),
        ("finish", Fault::None),
        // The same hook, but run by the drop of the staging target.
        ("finish", Fault::Checksum),
        ("finish", Fault::Freeze),
        ("finish", Fault::DrbdBackingLv),
        ("launch", Fault::None),
        ("drain_retry_proxy", Fault::None),
        ("stop", Fault::Launch),
    ] {
        let (a, b) = tcp_pair().await;
        let slow = Slow::new(hook);
        println!("{hook}, {fault:?}");
        move_with_slow_hook(
            Backend::Ceph,
            fault,
            &slow,
            FramedStream::new(a),
            FramedStream::new(b),
        )
        .await;
        assert!(slow.waited.load(Ordering::Acquire) > 0, "{hook} never ran");
    }
}

/// A source that connects and then says nothing.
struct SilentStream(std::sync::mpsc::Sender<()>);
impl MigrationStream for SilentStream {
    async fn send(&mut self, _: MigrateFrame) -> Result<(), TransportError> {
        unreachable!()
    }
    async fn recv(&mut self) -> Result<MigrateFrame, TransportError> {
        self.0.send(()).unwrap();
        std::future::pending().await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    BeforeFirstPoll,
    Abort,
    Shutdown,
}

#[test]
fn a_dropped_move_closes_its_staging_once_and_off_the_worker() {
    for end in [End::BeforeFirstPoll, End::Abort, End::Shutdown] {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let mut slow = Slow::new("finish");
        if end == End::Shutdown {
            // The timers are gone by then. `block_on` still tells a worker from another thread.
            slow.delay = Duration::ZERO;
        }
        let closed = Arc::new(AtomicUsize::new(0));
        let staging = Staging {
            image: Arc::new(Mutex::new(vec![0; SIZE])),
            device: None,
            checksum_delay: Duration::ZERO,
            open: true,
            closed: closed.clone(),
            slow,
        };
        let (listening, listens) = std::sync::mpsc::channel();
        let task = runtime.spawn(async move {
            let storage = Storage {
                owner: Arc::default(),
                side: "target",
                dev: "/dev/rbd9",
            };
            let cutover = TargetCutover {
                route: Arc::default(),
                retries: Arc::default(),
                device: "/dev/rbd9",
                boot_delay: Duration::ZERO,
                fail_launch: false,
                slow: Slow::default(),
            };
            let id = VolumeId::new("workspace").unwrap();
            let witness = || Ok(lease("target"));
            let mut stream = SilentStream(listening);
            let receiving = receive_cluster_move(
                &mut stream,
                staging,
                ClusterTarget {
                    storage: &storage,
                    volume: &id,
                    lease: &witness,
                    cutover: &cutover,
                    config: ClusterMoveConfig::default(),
                    expected_device: None,
                },
            );
            if end == End::BeforeFirstPoll {
                drop(receiving);
            } else {
                let _ = receiving.await;
            }
        });
        match end {
            End::BeforeFirstPoll => runtime.block_on(task).unwrap(),
            End::Abort => {
                listens.recv().unwrap();
                task.abort();
                assert!(runtime.block_on(task).unwrap_err().is_cancelled());
            }
            End::Shutdown => listens.recv().unwrap(),
        }
        drop(runtime);
        assert_eq!(closed.load(Ordering::Acquire), 1, "{end:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_checksum_keeps_source_primary() {
    let (a, b) = tcp_pair().await;
    move_image(
        Backend::Ceph,
        Fault::Checksum,
        FramedStream::new(a),
        FramedStream::new(b),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_the_final_ack_preserves_the_cluster_target() {
    let (a, b) = tcp_pair().await;
    move_image(
        Backend::Thin,
        Fault::AckLost,
        FramedStream::new(a),
        FramedStream::new(b),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checksum_activation_and_boot_each_outlast_the_frame_timeout() {
    let (a, b) = tcp_pair().await;
    move_image(
        Backend::Ceph,
        Fault::SlowCutover,
        FramedStream::new(a),
        FramedStream::new(b),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_freeze_leaves_source_primary_without_thawing() {
    let (a, b) = tcp_pair().await;
    move_image(
        Backend::Ceph,
        Fault::Freeze,
        FramedStream::new(a),
        FramedStream::new(b),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drbd_cutover_requires_staging_on_the_active_device() {
    for fault in [Fault::DrbdDirect, Fault::DrbdBackingLv] {
        let (a, b) = tcp_pair().await;
        move_image(
            Backend::Ceph,
            fault,
            FramedStream::new(a),
            FramedStream::new(b),
        )
        .await;
    }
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
