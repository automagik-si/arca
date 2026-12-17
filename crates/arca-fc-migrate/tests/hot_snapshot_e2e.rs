#![cfg(feature = "link")]
#![forbid(unsafe_code)]

mod support;

use arca_fc_api::API_SOCKET;
use arca_fc_migrate::{
    hot_snapshot::{self, Firecracker, STATE_FILE, SourceState},
    transport::{MigrateFrame, MigrationStream, connect, quic_stream},
};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    os::unix::fs::FileExt as _,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::UnixListener,
};

const MIB: u64 = 1 << 20;
const CHUNK: u64 = 4 * MIB;
const PAGE: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Move,
    RejectLoad,
    BadDiskHash,
    LostResumed,
    RetireFailure,
}

fn vm(root: PathBuf) -> Firecracker {
    Firecracker {
        root,
        network_overrides: Vec::new(),
    }
}

#[derive(Default)]
struct Fence {
    marked: AtomicBool,
    retired: AtomicBool,
    fail_retire: bool,
}

impl hot_snapshot::SourceFence for Fence {
    fn fence(&self) -> Result<(), String> {
        assert!(!self.marked.swap(true, Ordering::SeqCst));
        Ok(())
    }

    fn clear_fence(&self) -> Result<(), String> {
        assert!(self.marked.swap(false, Ordering::SeqCst));
        Ok(())
    }

    fn retire(&self) -> Result<(), String> {
        assert!(self.marked.load(Ordering::SeqCst));
        if self.fail_retire {
            return Err("injected retirement failure".into());
        }
        self.retired.store(true, Ordering::SeqCst);
        Ok(())
    }
}

struct Destination {
    vm: Firecracker,
    aborted: bool,
}

impl hot_snapshot::Target for Destination {
    fn prepare(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn vm(&self) -> &Firecracker {
        &self.vm
    }

    fn abort(&mut self) -> Result<(), String> {
        self.aborted = true;
        Ok(())
    }
}

fn create(path: &Path) -> File {
    File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)
        .unwrap()
}

fn socket(root: PathBuf, disk: Option<File>, reject_load: bool) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(root.join(API_SOCKET)).unwrap();
    tokio::spawn(async move {
        let mut state = if disk.is_some() {
            "Running"
        } else {
            "Not started"
        };
        let mut pauses = 0;
        while let Ok((mut socket, _)) = listener.accept().await {
            let header =
                String::from_utf8(support::read_header(&mut socket).await.unwrap()).unwrap();
            let request = header.lines().next().unwrap();
            let len: usize = header
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0; len];
            socket.read_exact(&mut body).await.unwrap();
            let value: Value = if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&body).unwrap()
            };
            let (status, reply) = match request {
                "GET / HTTP/1.1" => (200, json!({"state": state}).to_string()),
                "GET /machine-config HTTP/1.1" => (
                    200,
                    json!({"mem_size_mib": 1, "track_dirty_pages": true}).to_string(),
                ),
                "PATCH /vm HTTP/1.1" => {
                    if value["state"] == "Paused" {
                        assert_eq!(state, "Running");
                        pauses += 1;
                        if pauses == 2 {
                            let disk = disk.as_ref().unwrap();
                            disk.write_all_at(&[0; PAGE], 0).unwrap();
                            disk.write_all_at(b"written after warm copy", CHUNK)
                                .unwrap();
                        }
                        state = "Paused";
                    } else {
                        assert_eq!(value["state"], "Resumed");
                        assert_eq!(state, "Paused");
                        state = "Running";
                    }
                    (204, String::new())
                }
                "PUT /snapshot/create HTTP/1.1" => {
                    assert_eq!(state, "Paused");
                    let memory = create(&root.join(value["mem_file_path"].as_str().unwrap()));
                    memory.set_len(MIB).unwrap();
                    if value["snapshot_type"] == "Full" {
                        memory.write_all_at(&[42; PAGE], 0).unwrap();
                        memory.write_all_at(&[67; PAGE], 2 * PAGE as u64).unwrap();
                    } else {
                        assert_eq!(value["snapshot_type"], "Diff");
                        memory.write_all_at(&[0; PAGE], 0).unwrap();
                        memory.write_all_at(&[91; PAGE], PAGE as u64).unwrap();
                    }
                    fs::write(
                        root.join(value["snapshot_path"].as_str().unwrap()),
                        value["snapshot_type"].as_str().unwrap(),
                    )
                    .unwrap();
                    (204, String::new())
                }
                "PUT /snapshot/load HTTP/1.1" => {
                    assert_eq!(state, "Not started");
                    assert_eq!(value["mem_backend"]["backend_type"], "File");
                    assert_eq!(value["resume_vm"], true);
                    if reject_load {
                        (400, "injected refusal before target startup".into())
                    } else {
                        let memory = fs::read(
                            root.join(value["mem_backend"]["backend_path"].as_str().unwrap()),
                        )
                        .unwrap();
                        assert_eq!(memory[..PAGE], [0; PAGE]);
                        assert_eq!(memory[PAGE..2 * PAGE], [91; PAGE]);
                        assert_eq!(memory[2 * PAGE..3 * PAGE], [67; PAGE]);
                        assert_eq!(fs::read_to_string(root.join(STATE_FILE)).unwrap(), "Diff");
                        state = "Running";
                        (204, String::new())
                    }
                }
                _ => panic!("unexpected Firecracker request {request}"),
            };
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 {status} reply\r\nContent-Length: {}\r\n\r\n{reply}",
                        reply.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    })
}

struct Fault<S> {
    inner: S,
    case: Case,
}

impl<S: MigrationStream> MigrationStream for Fault<S> {
    async fn send(
        &mut self,
        mut frame: MigrateFrame,
    ) -> Result<(), arca_fc_migrate::transport::TransportError> {
        if self.case == Case::BadDiskHash
            && let MigrateFrame::VolumeChecksum { sha256, .. } = &mut frame
        {
            sha256[0] ^= 1;
        }
        self.inner.send(frame).await
    }

    async fn recv(&mut self) -> Result<MigrateFrame, arca_fc_migrate::transport::TransportError> {
        let frame = self.inner.recv().await?;
        if self.case == Case::LostResumed && frame == MigrateFrame::Resumed {
            return Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into());
        }
        Ok(frame)
    }
}

async fn transfer(case: Case) {
    let temp = support::Temp::new();
    let source = temp.0.join("a");
    let destination = temp.0.join("b");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    let disk = create(&source.join("disk"));
    disk.set_len(2 * CHUNK).unwrap();
    disk.write_all_at(&[58; PAGE], 0).unwrap();

    let source_api = socket(source.clone(), Some(disk.try_clone().unwrap()), false);
    let target_api = socket(destination.clone(), None, case == Case::RejectLoad);
    let (complete, result) = tokio::sync::oneshot::channel();
    let complete = Arc::new(Mutex::new(Some(complete)));
    let target_root = destination.clone();
    let handler: arca_link::ConnectionHandler = Arc::new(move |connection| {
        let complete = complete.lock().unwrap().take().unwrap();
        let root = target_root.clone();
        Box::pin(async move {
            let (send, recv) = connection.accept_bi().await.unwrap();
            let mut stream = quic_stream(send, recv);
            let MigrateFrame::HotStart { request } = stream.recv().await.unwrap() else {
                panic!("missing hot transfer request");
            };
            let disk = create(&root.join("disk"));
            let memory = create(&root.join(hot_snapshot::MEMORY_FILE));
            let state = create(&root.join(STATE_FILE));
            let mut target = Destination {
                vm: vm(root),
                aborted: false,
            };
            let res = hot_snapshot::receive_snapshot(
                &mut stream,
                &request,
                hot_snapshot::Staging {
                    disk: &disk,
                    memory: &memory,
                    state: &state,
                },
                &mut target,
            )
            .await;
            let (_, mut send) = stream.into_inner().into_inner();
            send.finish().unwrap();
            let _ = complete.send((res, target.aborted));
            Ok(())
        })
    });
    let (sender, receiver) = support::migration_pair(&temp, handler).await;
    let (conn, stream) = connect(&sender, "target").await.unwrap();
    let mut stream = Fault {
        inner: stream,
        case,
    };
    let source_vm = vm(source);
    let fence = Fence {
        fail_retire: case == Case::RetireFailure,
        ..Fence::default()
    };
    let outcome = hot_snapshot::send_snapshot(
        &mut stream,
        hot_snapshot::Source {
            vm: &source_vm,
            disk: &disk,
            workspace: "fixture",
            guest_address: None,
            rootfs_sha256: None,
            precopy: true,
            fence: &fence,
        },
    )
    .await;
    let (target_result, aborted) = result.await.unwrap();
    let target_vm = vm(destination.clone());
    match case {
        Case::Move => {
            let receipt = outcome.unwrap();
            target_result.unwrap();
            assert!(!aborted);
            assert_eq!(receipt.mode, "snapshot-pause");
            assert_eq!(receipt.memory_bytes, 4 * PAGE as u64);
            assert_eq!(receipt.disk_bytes, 2 * CHUNK);
            assert!(receipt.disk_verified && receipt.target_resumed && !receipt.uffd_used);
            assert_eq!(receipt.source_state, SourceState::Stopped);
            assert!(fence.retired.load(Ordering::SeqCst));
            let copied = File::open(destination.join("disk")).unwrap();
            assert_eq!(
                hot_snapshot::sha256(&disk).await.unwrap(),
                hot_snapshot::sha256(&copied).await.unwrap()
            );
            let mut zero_extent = [1; PAGE];
            copied.read_exact_at(&mut zero_extent, 0).unwrap();
            assert_eq!(zero_extent, [0; PAGE]);
            assert_eq!(target_vm.state().unwrap(), "Running");
        }
        Case::RejectLoad | Case::BadDiskHash => {
            let error = outcome.unwrap_err();
            let expected = if case == Case::BadDiskHash {
                "final disk SHA-256"
            } else {
                "injected refusal"
            };
            assert!(error.cause.contains(expected), "{error:?}");
            assert!(target_result.is_err() && aborted && !fence.marked.load(Ordering::SeqCst));
            assert_eq!(error.source_state, SourceState::Running);
            assert_eq!(source_vm.state().unwrap(), "Running");
            assert_eq!(target_vm.state().unwrap(), "Not started");
        }
        Case::RetireFailure => {
            target_result.unwrap();
            let receipt = outcome.unwrap();
            assert!(receipt.target_resumed && !aborted && fence.marked.load(Ordering::SeqCst));
            assert_eq!(
                receipt.source_cleanup_error.as_deref(),
                Some("injected retirement failure")
            );
            assert_eq!(receipt.source_state, SourceState::PausedFenced);
            assert_eq!(target_vm.state().unwrap(), "Running");
        }
        Case::LostResumed => {
            target_result.unwrap();
            assert!(
                !aborted
                    && fence.marked.load(Ordering::SeqCst)
                    && !fence.retired.load(Ordering::SeqCst)
            );
            assert_eq!(outcome.unwrap_err().source_state, SourceState::PausedFenced);
            assert_eq!(source_vm.state().unwrap(), "Paused");
            assert_eq!(target_vm.state().unwrap(), "Running");
        }
    }
    conn.close(0u32.into(), b"done");
    sender.shutdown().await;
    receiver.shutdown().await;
    source_api.abort();
    target_api.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn precopy_and_verified_deltas_over_paired_link() {
    tokio::time::timeout(support::TIMEOUT, transfer(Case::Move))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupted_disk_rolls_back_before_load() {
    tokio::time::timeout(support::TIMEOUT, transfer(Case::BadDiskHash))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn definitive_load_refusal_clears_the_fence_and_resumes_source() {
    tokio::time::timeout(support::TIMEOUT, transfer(Case::RejectLoad))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_resumed_keeps_source_fenced() {
    tokio::time::timeout(support::TIMEOUT, transfer(Case::LostResumed))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirmed_resume_survives_source_cleanup_failure() {
    tokio::time::timeout(support::TIMEOUT, transfer(Case::RetireFailure))
        .await
        .unwrap();
}
