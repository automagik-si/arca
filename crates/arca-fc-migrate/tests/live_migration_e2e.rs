#![forbid(unsafe_code)]

mod support;

use arca_fc_migrate::{
    live::{
        GuestQuiesceHook, LiveJail, LiveSource, LiveTarget, MigrateError, PagerListener,
        UnixLiveFirecracker, execute_live_migration, receive_live_migration,
    },
    transport::FramedStream,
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
use support::{Ownership, Storage, TIMEOUT, Temp, Traffic, lease, read_header, tcp_pair};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    sync::Notify,
};

const PAGE: usize = 4096;
const PAGES: usize = 8;
const BASE: u64 = 0x100_000;
type Log = Arc<Mutex<Vec<String>>>;

struct Jail(Log);
impl LiveJail for Jail {
    fn offline_drive_path(&self) -> Result<String, String> {
        Ok("offline".into())
    }
    fn expose_drive(&self, device: &Path) -> Result<String, String> {
        assert!(device == Path::new("/dev/drbd4") || device == Path::new("/dev/drbd5"));
        Ok("data".into())
    }
    fn stop_and_clean(&self) -> Result<(), String> {
        self.0.lock().unwrap().push("clean".into());
        Ok(())
    }
}

struct RecordingBackend(Arc<Mutex<FakeUffdBackend>>);
impl UffdBackend for RecordingBackend {
    fn poll_fault(&mut self) -> io::Result<Option<PageFaultEvent>> {
        self.0.lock().unwrap().poll_fault()
    }
    fn copy(&mut self, page: Page, bytes: &[u8]) -> io::Result<()> {
        self.0.lock().unwrap().copy(page, bytes)
    }
    fn zero(&mut self, page: Page) -> io::Result<()> {
        self.0.lock().unwrap().zero(page)
    }
    fn wake(&mut self, page: Page) -> io::Result<()> {
        self.0.lock().unwrap().wake(page)
    }
}

struct FakeListener {
    ready: Arc<Notify>,
    backend: Arc<Mutex<FakeUffdBackend>>,
}
impl PagerListener for FakeListener {
    type Backend = RecordingBackend;
    async fn accept(&mut self) -> io::Result<(Self::Backend, Vec<GuestRegionUffdMapping>)> {
        self.ready.notified().await;
        let fault = PageFaultEvent {
            addr: BASE + 6 * PAGE as u64 + 99,
            flags: 0,
        };
        self.backend.lock().unwrap().faults.extend([fault, fault]);
        Ok((
            RecordingBackend(self.backend.clone()),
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
    Load,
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
            } else if request.starts_with("PUT /snapshot/create ") {
                let kind = value["snapshot_type"].as_str().unwrap();
                log.lock().unwrap().push(kind.into());
                assert_eq!(value["sync_snapshot_files"], false);
                if kind == "Diff" && matches!(fault, Fault::Diff) {
                    (500, "injected diff failure".into())
                } else {
                    let path = root.join(value["mem_file_path"].as_str().unwrap());
                    if kind == "Full" {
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
                if matches!(fault, Fault::Load) {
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

fn client(root: &Temp, log: Log) -> Arc<UnixLiveFirecracker> {
    Arc::new(UnixLiveFirecracker {
        root: root.0.clone(),
        network_overrides: vec![("eth0".into(), "testtap".into())],
        jail: Arc::new(Jail(log)),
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
    let source_fc = client(&source_dir, source_log.clone());
    let target_fc = client(&target_dir, target_log.clone());
    let traffic = Traffic::start().await;
    let route = traffic.route.clone();
    let retries = traffic.retries.clone();
    let source_hooks = source_log.clone();
    let source_quiesce = GuestQuiesceHook(move |cmd: &str, args: &[&str]| {
        assert_eq!(args, ["/data"]);
        source_hooks.lock().unwrap().push(cmd.into());
        route.store(usize::from(cmd == "fsthaw"), Ordering::Release);
        Ok(())
    });
    let route = traffic.route.clone();
    let target_hooks = target_log.clone();
    let target_quiesce = GuestQuiesceHook(move |cmd: &str, args: &[&str]| {
        assert_eq!(cmd, "fsthaw");
        assert_eq!(args, ["/data"]);
        // Wait for a live request to hit the retry bridge during the handoff.
        let start = std::time::Instant::now();
        while retries.load(Ordering::Acquire) == 0 && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(retries.load(Ordering::Acquire) > 0);
        target_hooks.lock().unwrap().push(cmd.into());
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
    let (a, b) = tcp_pair().await;
    let (mut a, mut b) = (FramedStream::new(a), FramedStream::new(b));
    let id = VolumeId::new("workspace").unwrap();
    let source_lease = || Ok(lease("source"));
    let target_lease = || Ok(lease("target"));
    let sender = async {
        let result = execute_live_migration(
            &mut a,
            LiveSource {
                fc: &*source_fc,
                quiesce: &source_quiesce,
                storage: &source_storage,
                volume: &id,
                source_lease: &source_lease,
                release_source_lease: &|| Ok(()),
                max_precopy_bytes: (4 * PAGE) as u64,
                io_timeout: TIMEOUT,
            },
        )
        .await;
        drop(a);
        result
    };
    let receiver = receive_live_migration(
        &mut b,
        target_dir.file("cache"),
        FakeListener {
            ready,
            backend: backend.clone(),
        },
        LiveTarget {
            fc: target_fc,
            quiesce: Arc::new(target_quiesce),
            storage: &target_storage,
            volume: &id,
            target_lease: &target_lease,
            io_timeout: TIMEOUT,
        },
    );
    let (source, target) = if matches!(fault, Fault::None) {
        traffic.request().await;
        let (source, target, ()) = tokio::join!(sender, receiver, traffic.across_cutover());
        (source, target)
    } else {
        tokio::join!(sender, receiver)
    };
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
            let pager = target.unwrap();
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
        Fault::Diff => {
            assert!(
                matches!(source, Err(MigrateError::AbortedSourceResumed { .. })),
                "{source:?}"
            );
            assert!(source_log.ends_with(&["Resumed".into(), "fsthaw".into()]));
            assert_eq!(ownership.primary, Some("source"));
            assert_eq!(ownership.target_attaches, 0);
            assert!(target.is_err());
        }
        Fault::Load => {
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
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_unix_api_and_tcp_with_retry_traffic() {
    scenario(Fault::None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn final_snapshot_failure_restores_source() {
    scenario(Fault::Diff).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destination_load_failure_demotes_and_cleans_target() {
    scenario(Fault::Load).await;
}
