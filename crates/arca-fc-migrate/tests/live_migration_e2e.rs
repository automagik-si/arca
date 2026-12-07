#![forbid(unsafe_code)]

mod support;

use arca_fc_migrate::{
    ServingStatus,
    live::{
        GuestQuiesceHook, LiveFirecrackerClient, LiveJail, LiveSource, LiveTarget, MigrateError,
        PagerListener, SnapshotKind, UnixLiveFirecracker, execute_live_migration,
        receive_live_migration,
    },
    transport::{FramedStream, MigrateFrame},
    uffd::{FakeUffdBackend, GuestRegionUffdMapping, Page, PageFaultEvent, UffdBackend},
};
use arca_runners::firecracker::helper::API_SOCKET;
use arca_storage::VolumeId;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};
use support::{
    FinalAckStream, Ownership, Storage, TIMEOUT, Temp, Traffic, lease, read_header, tcp_pair,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    sync::Notify,
};

const PAGE: usize = 4096;
const PAGES: usize = 8;
const BASE: u64 = 0x100_000;
type Log = Arc<Mutex<Vec<String>>>;

struct Jail {
    log: Log,
    patch_started: Option<Arc<Notify>>,
    fail_cleanup: bool,
}
impl LiveJail for Jail {
    fn offline_drive_path(&self) -> Result<String, String> {
        Ok("offline".into())
    }
    fn expose_drive(&self, device: &Path) -> Result<String, String> {
        assert!(device == Path::new("/dev/drbd4") || device == Path::new("/dev/drbd5"));
        if let Some(started) = &self.patch_started {
            started.notify_one();
            std::thread::sleep(Duration::from_millis(100));
            self.log.lock().unwrap().push("exposed".into());
        }
        Ok("data".into())
    }
    fn stop_and_clean(&self) -> Result<(), String> {
        self.log.lock().unwrap().push("clean".into());
        if self.fail_cleanup {
            return Err("injected stop failure".into());
        }
        Ok(())
    }
}

struct RecordingBackend(Arc<Mutex<FakeUffdBackend>>, Duration);
impl UffdBackend for RecordingBackend {
    fn poll_fault(&mut self) -> io::Result<Option<PageFaultEvent>> {
        self.0.lock().unwrap().poll_fault()
    }
    fn copy(&mut self, page: Page, bytes: &[u8]) -> io::Result<()> {
        if !self.1.is_zero() {
            std::thread::sleep(self.1);
        }
        self.0.lock().unwrap().copy(page, bytes)
    }
    fn zero(&mut self, page: Page) -> io::Result<()> {
        if !self.1.is_zero() {
            std::thread::sleep(self.1);
        }
        self.0.lock().unwrap().zero(page)
    }
    fn wake(&mut self, page: Page) -> io::Result<()> {
        self.0.lock().unwrap().wake(page)
    }
}

struct FakeListener {
    ready: Arc<Notify>,
    backend: Arc<Mutex<FakeUffdBackend>>,
    slow_fill: bool,
    patch_started: Option<Arc<Notify>>,
}
impl PagerListener for FakeListener {
    type Backend = RecordingBackend;
    async fn accept(&mut self) -> io::Result<(Self::Backend, Vec<GuestRegionUffdMapping>)> {
        self.ready.notified().await;
        if let Some(started) = &self.patch_started {
            started.notified().await;
            return Err(io::Error::other(
                "injected pager failure during drive patch",
            ));
        }
        let fault = PageFaultEvent {
            addr: BASE + 6 * PAGE as u64 + 99,
            flags: 0,
        };
        if !self.slow_fill {
            self.backend.lock().unwrap().faults.extend([fault, fault]);
        }
        Ok((
            RecordingBackend(
                self.backend.clone(),
                if self.slow_fill {
                    Duration::from_millis(45)
                } else {
                    Duration::ZERO
                },
            ),
            vec![GuestRegionUffdMapping {
                base_host_virt_addr: BASE,
                size: (PAGES * PAGE) as u64,
                offset: 0,
                page_size_kib: (PAGE / 1024) as u64,
            }],
        ))
    }
}

#[derive(Clone, Copy)]
enum Fault {
    None,
    Diff,
    SnapshotSymlink,
    SnapshotFifo,
    SlowActivate,
    Load,
    Stop,
    RetryAfterDemote,
    Balloon,
    Freeze,
    AckLost,
    CompletionLost,
    SourceDisconnected,
    ResumedLost,
    RemoteAfterDisconnect,
    SlowFill,
    PatchRace,
    Thaw,
}

fn serve(
    root: PathBuf,
    log: Log,
    memory: Vec<u8>,
    fault: Fault,
    ready: Arc<Notify>,
) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(root.join(API_SOCKET)).unwrap();
    tokio::spawn(async move {
        let mut fail_diff = matches!(fault, Fault::Diff);
        while let Ok((mut socket, _)) = listener.accept().await {
            let header = String::from_utf8(read_header(&mut socket).await.unwrap()).unwrap();
            let request = header.lines().next().unwrap();
            let length: usize = header
                .lines()
                .find_map(|s| s.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0; length];
            socket.read_exact(&mut body).await.unwrap();
            let value: Value = if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&body).unwrap()
            };
            let (status, body) = if request.starts_with("GET /machine-config ") {
                (200, json!({"track_dirty_pages": true}).to_string())
            } else if request.starts_with("GET /balloon ") {
                if matches!(fault, Fault::Balloon) {
                    (200, json!({"amount_mib": 0}).to_string())
                } else {
                    (400, json!({"fault_message": "Internal VMM error: Failed perform action on device: Device not found"}).to_string())
                }
            } else if request.starts_with("PUT /snapshot/create ") {
                let kind = value["snapshot_type"].as_str().unwrap();
                log.lock().unwrap().push(kind.into());
                assert_eq!(value["sync_snapshot_files"], false);
                if kind == "Diff" && std::mem::take(&mut fail_diff) {
                    File::create(root.join(value["mem_file_path"].as_str().unwrap())).unwrap();
                    (500, "injected diff failure".into())
                } else {
                    let path = root.join(value["mem_file_path"].as_str().unwrap());
                    if matches!(fault, Fault::SnapshotSymlink) {
                        let fixture = root.join("snapshot-fixture");
                        fs::write(&fixture, &memory).unwrap();
                        std::os::unix::fs::symlink(fixture, path).unwrap();
                    } else if matches!(fault, Fault::SnapshotFifo) {
                        assert!(
                            std::process::Command::new("mkfifo")
                                .arg(path)
                                .status()
                                .unwrap()
                                .success()
                        );
                    } else if kind == "Full" {
                        fs::write(path, &memory).unwrap();
                    } else {
                        let file = File::create(path).unwrap();
                        file.set_len(memory.len() as u64).unwrap();
                        file.write_all_at(&[77; PAGE], PAGE as u64).unwrap();
                        file.write_all_at(&[0; PAGE], (3 * PAGE) as u64).unwrap();
                    }
                    fs::write(
                        root.join(value["snapshot_path"].as_str().unwrap()),
                        b"vm state",
                    )
                    .unwrap();
                    (204, String::new())
                }
            } else if request.starts_with("PUT /snapshot/load ") {
                log.lock().unwrap().push("load".into());
                assert_eq!(value["resume_vm"], false);
                assert_eq!(value["mem_backend"]["backend_type"], "Uffd");
                assert_eq!(value["network_overrides"][0]["host_dev_name"], "testtap");
                assert_eq!(
                    fs::read(root.join(value["snapshot_path"].as_str().unwrap())).unwrap(),
                    b"vm state"
                );
                if matches!(fault, Fault::Load | Fault::Stop | Fault::RetryAfterDemote) {
                    (500, "injected load failure".into())
                } else {
                    ready.notify_one();
                    (204, String::new())
                }
            } else if request.starts_with("PATCH /vm ") {
                log.lock()
                    .unwrap()
                    .push(value["state"].as_str().unwrap().into());
                (204, String::new())
            } else if request.starts_with("PATCH /drives/data ") {
                log.lock()
                    .unwrap()
                    .push(value["path_on_host"].as_str().unwrap().into());
                (204, String::new())
            } else {
                panic!("unexpected request {request}");
            };
            let response = format!(
                "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    })
}

fn client(
    root: &Temp,
    log: Log,
    patch_started: Option<Arc<Notify>>,
    fail_cleanup: bool,
) -> Arc<UnixLiveFirecracker> {
    Arc::new(UnixLiveFirecracker {
        root: root.0.clone(),
        network_overrides: vec![("eth0".into(), "testtap".into())],
        jail: Arc::new(Jail {
            log,
            patch_started,
            fail_cleanup,
        }),
    })
}

async fn scenario(fault: Fault) {
    let source_dir = Temp::new();
    let target_dir = Temp::new();
    let source_log = Log::default();
    let target_log = Log::default();
    let mut memory: Vec<_> = (0..PAGES).flat_map(|page| [page as u8 + 1; PAGE]).collect();
    let ready = Arc::new(Notify::new());
    let source_api = serve(
        source_dir.0.clone(),
        source_log.clone(),
        memory.clone(),
        fault,
        ready.clone(),
    );
    let target_api = serve(
        target_dir.0.clone(),
        target_log.clone(),
        memory.clone(),
        fault,
        ready.clone(),
    );
    let patch_started = matches!(fault, Fault::PatchRace).then(|| Arc::new(Notify::new()));
    let source_fc = client(&source_dir, source_log.clone(), None, false);
    let target_fc = client(
        &target_dir,
        target_log.clone(),
        patch_started.clone(),
        matches!(fault, Fault::Stop),
    );
    let traffic = Traffic::start().await;
    let route = traffic.route.clone();
    let retries = traffic.retries.clone();
    let source_hooks = source_log.clone();
    let source_quiesce = GuestQuiesceHook(move |cmd: &str, args: &[&str]| {
        assert_eq!(args, ["/data"]);
        source_hooks.lock().unwrap().push(cmd.into());
        if cmd == "fsfreeze" && matches!(fault, Fault::Freeze) {
            return Err("injected freeze failure".into());
        }
        route.store(usize::from(cmd == "fsthaw"), Ordering::Release);
        Ok(())
    });
    let route = traffic.route.clone();
    let target_hooks = target_log.clone();
    let target_quiesce = GuestQuiesceHook(move |cmd: &str, args: &[&str]| {
        assert_eq!(cmd, "fsthaw");
        assert_eq!(args, ["/data"]);
        target_hooks.lock().unwrap().push(cmd.into());
        if matches!(fault, Fault::Thaw) {
            return Err("injected thaw failure".into());
        }
        // Wait for a live request to hit the retry bridge during the handoff.
        let start = std::time::Instant::now();
        while retries.load(Ordering::Acquire) == 0 && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(retries.load(Ordering::Acquire) > 0);
        route.store(2, Ordering::Release);
        Ok(())
    });
    let owner = Arc::new(Mutex::new(Ownership {
        primary: Some("source"),
        ..Ownership::default()
    }));
    let source_storage = Storage {
        owner: owner.clone(),
        side: "source",
        dev: "/dev/drbd4",
    };
    let target_storage = Storage {
        owner: owner.clone(),
        side: "target",
        dev: "/dev/drbd5",
    };
    let backend = Arc::new(Mutex::new(FakeUffdBackend::default()));
    let id = VolumeId::new("workspace").unwrap();
    let source_lease = || Ok(lease("source"));
    let target_lease = || Ok(lease("target"));
    let source_disconnects = matches!(
        fault,
        Fault::SourceDisconnected | Fault::RemoteAfterDisconnect
    );
    let slow_fill = source_disconnects || matches!(fault, Fault::SlowFill | Fault::ResumedLost);
    let slow_activate = matches!(fault, Fault::SlowActivate);
    let timeout = if slow_activate {
        Duration::from_millis(450)
    } else if slow_fill {
        Duration::from_millis(150)
    } else {
        TIMEOUT
    };
    let release_source_lease = || {
        if slow_activate {
            std::thread::sleep(timeout * 2);
        }
        Ok(())
    };
    let target_quiesce = Arc::new(target_quiesce);
    let source_plan = || LiveSource {
        fc: &*source_fc,
        quiesce: &source_quiesce,
        storage: &source_storage,
        volume: &id,
        source_lease: &source_lease,
        release_source_lease: &release_source_lease,
        max_precopy_bytes: if matches!(fault, Fault::SourceDisconnected | Fault::ResumedLost) {
            (PAGES * PAGE) as u64
        } else {
            (4 * PAGE) as u64
        },
        io_timeout: timeout,
    };
    let attempt = async |retrying: bool| {
        let (a, b) = tcp_pair().await;
        if source_disconnects {
            // Reset the connection on drop so the peer's next write fails.
            a.set_zero_linger().unwrap();
        }
        let mut a = FinalAckStream::new(FramedStream::new(a), None);
        if source_disconnects {
            a = a.drop_after_recv(MigrateFrame::Resumed);
        }
        let receiver = async |mut b| {
            let result = receive_live_migration(
                &mut b,
                target_dir.file(if retrying { "retry-cache" } else { "cache" }),
                FakeListener {
                    ready: ready.clone(),
                    backend: backend.clone(),
                    slow_fill,
                    patch_started: patch_started.clone(),
                },
                LiveTarget::new(
                    target_fc.clone(),
                    target_quiesce.clone(),
                    &target_storage,
                    &id,
                    &target_lease,
                    timeout,
                ),
            )
            .await;
            drop(b);
            result
        };
        let sender = async {
            let result = execute_live_migration(&mut a, source_plan()).await;
            drop(a);
            result
        };
        let receiver = receiver(FinalAckStream::new(
            FramedStream::new(b),
            match fault {
                Fault::AckLost => Some(MigrateFrame::MigrationDone),
                Fault::CompletionLost => Some(MigrateFrame::PostCopyComplete),
                Fault::ResumedLost => Some(MigrateFrame::Resumed),
                _ => None,
            },
        ));
        if slow_activate {
            // The target's timeout must run while the synchronous source release is blocked.
            return tokio::task::block_in_place(|| {
                std::thread::scope(|scope| {
                    let runtime = tokio::runtime::Handle::current();
                    let source_runtime = runtime.clone();
                    let source = scope.spawn(move || source_runtime.block_on(sender));
                    let (target, ()) = runtime
                        .block_on(async { tokio::join!(receiver, traffic.across_cutover()) });
                    (source.join().unwrap(), target)
                })
            });
        }
        if retrying
            || matches!(
                fault,
                Fault::None
                    | Fault::SlowFill
                    | Fault::AckLost
                    | Fault::CompletionLost
                    | Fault::SourceDisconnected
                    | Fault::ResumedLost
                    | Fault::RemoteAfterDisconnect
            )
        {
            let (s, t, ()) = tokio::join!(sender, receiver, traffic.across_cutover());
            (s, t)
        } else {
            tokio::join!(sender, receiver)
        }
    };
    traffic.request().await;
    let started = std::time::Instant::now();
    let (source, target) = attempt(false).await;
    if !matches!(
        fault,
        Fault::Load
            | Fault::Stop
            | Fault::RetryAfterDemote
            | Fault::PatchRace
            | Fault::CompletionLost
            | Fault::SourceDisconnected
            | Fault::ResumedLost
            | Fault::RemoteAfterDisconnect
            | Fault::Thaw
    ) {
        assert_no_snapshots(&source_dir.0);
    }
    if matches!(fault, Fault::Diff) {
        assert!(
            source_log
                .lock()
                .unwrap()
                .ends_with(&["Resumed".into(), "fsthaw".into()])
        );
        assert_eq!(owner.lock().unwrap().primary, Some("source"));
        assert_eq!(owner.lock().unwrap().target_attaches, 0);
        let (retry_source, retry_target) = attempt(true).await;
        assert_eq!(retry_source.unwrap().status, ServingStatus::Acknowledged);
        assert_eq!(retry_target.unwrap().status, ServingStatus::Acknowledged);
        assert_no_snapshots(&source_dir.0);
    }
    if matches!(fault, Fault::RetryAfterDemote) {
        let original_log = source_log.lock().unwrap().clone();
        let (a, _peer) = tcp_pair().await;
        let retry = execute_live_migration(&mut FramedStream::new(a), source_plan()).await;
        assert!(
            matches!(retry, Err(MigrateError::Preparation(cause)) if cause.contains("snapshot paths already exist"))
        );
        assert_eq!(*source_log.lock().unwrap(), original_log);
        for file in SNAPSHOTS {
            assert!(source_dir.0.join(file).exists(), "missing preserved {file}");
        }
    }
    if matches!(fault, Fault::SourceDisconnected | Fault::ResumedLost) {
        traffic.request().await;
        assert_eq!(traffic.route.load(Ordering::Acquire), 2);
    }
    source_api.abort();
    target_api.abort();
    let (source_log, target_log, ownership) = (
        source_log.lock().unwrap(),
        target_log.lock().unwrap(),
        owner.lock().unwrap(),
    );
    match fault {
        Fault::None => {
            let stats = source.unwrap();
            assert!(
                stats.switchover_pause < Duration::from_millis(80),
                "{stats:?}"
            );
            assert_eq!(stats.status, ServingStatus::Acknowledged);
            let outcome = target.unwrap();
            assert_eq!(outcome.status, ServingStatus::Acknowledged);
            let pager = outcome.stats;
            assert_eq!(pager.demand_faults, 1);
            assert_eq!(pager.background_pages, (PAGES - 1) as u64);
            assert_eq!(pager.zero_pages, 1);
            assert_eq!(pager.remote_fetches, 4);
            let resolved = backend.lock().unwrap();
            assert_eq!(resolved.resolution_order[0], BASE + 6 * PAGE as u64);
            memory[PAGE..2 * PAGE].fill(77);
            memory[3 * PAGE..4 * PAGE].fill(0);
            assert_eq!(
                resolved
                    .pages
                    .values()
                    .flatten()
                    .copied()
                    .collect::<Vec<_>>(),
                memory
            );
            assert_eq!(ownership.primary, Some("target"));
            assert_eq!(
                *source_log,
                [
                    "Paused", "Full", "Resumed", "fsfreeze", "Paused", "Diff", "offline", "clean"
                ]
            );
            assert_eq!(*target_log, ["load", "data", "Resumed", "fsthaw"]);
        }
        Fault::SlowActivate => {
            let stats = source.unwrap();
            assert!(stats.switchover_pause > timeout, "{stats:?}");
            assert_eq!(stats.status, ServingStatus::Acknowledged);
            assert_eq!(target.unwrap().status, ServingStatus::Acknowledged);
            assert_eq!(ownership.primary, Some("target"));
        }
        Fault::SnapshotFifo => unreachable!("covered by the snapshot-specific test"),
        Fault::Diff => {
            assert!(
                matches!(source, Err(MigrateError::AbortedSourceResumed { .. })),
                "{source:?}"
            );
            assert!(target.is_err());
        }
        Fault::SnapshotSymlink => {
            let expected = io::Error::from_raw_os_error(libc::ELOOP).to_string();
            assert!(
                matches!(source, Err(MigrateError::AbortedSourceResumed { cause }) if cause == expected)
            );
            assert!(target.is_err());
            assert_eq!(ownership.primary, Some("source"));
            assert_eq!(*source_log, ["Paused", "Full", "Resumed"]);
            assert_eq!(
                fs::read(source_dir.0.join("snapshot-fixture")).unwrap(),
                memory
            );
        }
        Fault::Load | Fault::RetryAfterDemote => {
            assert!(
                matches!(source, Err(MigrateError::TargetFailedAfterDemote { .. })),
                "{source:?}"
            );
            assert!(
                matches!(target, Err(MigrateError::TargetFailedAfterDemote { .. })),
                "{target:?}"
            );
            assert_eq!(ownership.primary, None);
            assert_eq!(ownership.target_attaches, 1);
            assert_eq!(ownership.target_demotes, 1);
            assert_eq!(*target_log, ["load", "clean"]);
            assert!(!source_log.iter().any(|entry| entry == "fsthaw"));
        }
        Fault::Stop => {
            assert!(
                matches!(source, Err(MigrateError::TargetStatusUnknownAfterActivate { cause }) if cause.contains("injected stop failure"))
            );
            assert!(
                matches!(target, Err(MigrateError::TargetFailedAfterDemote { cleanup, .. }) if cleanup.iter().any(|error| error.contains("injected stop failure")))
            );
            assert_eq!(ownership.primary, Some("target"));
            assert_eq!(ownership.target_demotes, 0);
            assert_eq!(*target_log, ["load", "clean"]);
        }
        Fault::PatchRace => {
            assert!(matches!(
                source,
                Err(MigrateError::TargetFailedAfterDemote { .. })
            ));
            assert!(
                matches!(target, Err(MigrateError::TargetFailedAfterDemote { cause, .. })
                if cause.contains("injected pager failure"))
            );
            assert_eq!(*target_log, ["load", "exposed", "data", "clean"]);
            assert_eq!(ownership.target_demotes, 1);
        }
        Fault::Balloon => {
            assert!(
                matches!(source, Err(MigrateError::Preparation(cause)) if cause.contains("balloon"))
            );
            assert!(source_log.is_empty());
            assert_eq!(ownership.primary, Some("source"));
        }
        Fault::Freeze => {
            assert!(
                matches!(source, Err(MigrateError::AbortedSourceResumed { cause }) if cause.contains("freeze"))
            );
            assert_eq!(*source_log, ["Paused", "Full", "Resumed", "fsfreeze"]);
            assert_eq!(ownership.primary, Some("source"));
        }
        Fault::AckLost | Fault::SlowFill => {
            let source = source.unwrap();
            let target = target.unwrap();
            assert_eq!(ownership.primary, Some("target"));
            assert_eq!(ownership.target_demotes, 0);
            assert_eq!(*target_log, ["load", "data", "Resumed", "fsthaw"]);
            assert_eq!(target.stats.resolved_pages, PAGES as u64);
            if slow_fill {
                assert!(started.elapsed() > timeout * 2);
                assert_eq!(target.stats.remote_fetches, 4);
                assert_eq!(source.status, ServingStatus::Acknowledged);
                assert_eq!(target.status, ServingStatus::Acknowledged);
            } else {
                assert!(matches!(
                    source.status,
                    ServingStatus::ServingUnacknowledged { .. }
                ));
                assert!(matches!(
                    target.status,
                    ServingStatus::ServingUnacknowledged { .. }
                ));
            }
        }
        Fault::CompletionLost => {
            assert!(matches!(
                source,
                Err(MigrateError::TargetStatusUnknownAfterActivate { .. })
            ));
            assert!(matches!(
                target.unwrap().status,
                ServingStatus::ServingUnacknowledged { .. }
            ));
            assert_eq!(ownership.primary, Some("target"));
            assert_eq!(ownership.target_demotes, 0);
            assert_eq!(*target_log, ["load", "data", "Resumed", "fsthaw"]);
            assert!(source_dir.0.join("migrate-full.mem").exists());
        }
        Fault::SourceDisconnected | Fault::ResumedLost => {
            assert!(matches!(
                source,
                Err(MigrateError::TargetStatusUnknownAfterActivate { .. })
            ));
            let target = target.unwrap();
            let lost_frame = if source_disconnects {
                "KeepAlive"
            } else {
                "Resumed"
            };
            assert!(
                matches!(target.status, ServingStatus::ServingUnacknowledged { cause } if cause.contains(lost_frame))
            );
            assert_eq!(target.stats.resolved_pages, PAGES as u64);
            assert_eq!(target.stats.remote_fetches, 0);
            assert_eq!(ownership.primary, Some("target"));
            assert_eq!(ownership.target_demotes, 0);
            assert_eq!(*target_log, ["load", "data", "Resumed", "fsthaw"]);
        }
        Fault::RemoteAfterDisconnect => {
            assert!(matches!(
                source,
                Err(MigrateError::TargetStatusUnknownAfterActivate { .. })
            ));
            assert!(
                matches!(target, Err(MigrateError::TargetFailedAfterDemote { cause, .. }) if cause.contains("cannot fetch remote page after control channel loss"))
            );
            assert_eq!(ownership.primary, None);
            assert_eq!(ownership.target_demotes, 1);
            assert_eq!(*target_log, ["load", "data", "Resumed", "fsthaw", "clean"]);
        }
        Fault::Thaw => {
            assert!(
                matches!(source, Err(MigrateError::TargetStatusUnknownAfterActivate { cause }) if cause.contains("injected thaw failure"))
            );
            let target = target.unwrap();
            assert!(
                matches!(target.status, ServingStatus::ServingUnacknowledged { cause } if cause.contains("injected thaw failure"))
            );
            assert_eq!(target.stats.resolved_pages, PAGES as u64);
            assert_eq!(ownership.primary, Some("target"));
            assert_eq!(ownership.target_demotes, 0);
            assert_eq!(*target_log, ["load", "data", "Resumed", "fsthaw"]);
        }
    }
}

const SNAPSHOTS: [&str; 4] = [
    "migrate-full.mem",
    "migrate-full.state",
    "migrate-diff.mem",
    "migrate-diff.state",
];

fn assert_no_snapshots(root: &Path) {
    for path in SNAPSHOTS {
        assert!(!root.join(path).exists(), "{path} survived migration");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_unix_api_and_tcp_with_retry_traffic() {
    scenario(Fault::None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_lease_release_can_outlast_the_frame_io_timeout() {
    scenario(Fault::SlowActivate).await;
}

#[tokio::test]
async fn snapshot_rejects_a_fifo_without_waiting_for_a_writer() {
    let dir = Temp::new();
    let log = Log::default();
    let api = serve(
        dir.0.clone(),
        log.clone(),
        Vec::new(),
        Fault::SnapshotFifo,
        Arc::new(Notify::new()),
    );
    let fc = client(&dir, log, None, false);
    let (send, result) = tokio::sync::oneshot::channel();
    let worker = std::thread::spawn(move || {
        let _ = send.send(fc.snapshot(SnapshotKind::Full).err());
    });
    let error = tokio::time::timeout(Duration::from_secs(2), result)
        .await
        .expect("snapshot open blocked on a FIFO")
        .unwrap();
    assert_eq!(
        error.as_deref(),
        Some("migration snapshot is not a regular file")
    );
    worker.join().unwrap();
    api.abort();
    assert_no_snapshots(&dir.0);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn final_snapshot_failure_restores_source_and_allows_retry() {
    scenario(Fault::Diff).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destination_load_failure_demotes_and_cleans_target() {
    scenario(Fault::Load).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn balloon_is_rejected_before_the_source_guest_is_touched() {
    scenario(Fault::Balloon).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_freeze_failure_does_not_thaw() {
    scenario(Fault::Freeze).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_the_final_ack_preserves_the_live_target() {
    scenario(Fault::AckLost).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_post_copy_confirmation_leaves_source_uncertain_and_target_serving() {
    scenario(Fault::CompletionLost).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_local_fill_keeps_the_source_alive_for_later_remote_fetches() {
    scenario(Fault::SlowFill).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn target_cleanup_joins_the_in_flight_drive_patch() {
    scenario(Fault::PatchRace).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_disconnect_after_resume_preserves_a_fully_staged_target() {
    scenario(Fault::SourceDisconnected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_resumed_send_preserves_a_fully_staged_target() {
    scenario(Fault::ResumedLost).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_disconnect_rolls_back_when_the_target_needs_remote_pages() {
    scenario(Fault::RemoteAfterDisconnect).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thaw_failure_preserves_the_resumed_target() {
    scenario(Fault::Thaw).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unconfirmed_target_stop_leaves_source_uncertain() {
    scenario(Fault::Stop).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_after_source_demotion_leaves_source_paused() {
    scenario(Fault::RetryAfterDemote).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejects_symlink_created_as_a_snapshot_file() {
    scenario(Fault::SnapshotSymlink).await;
}
