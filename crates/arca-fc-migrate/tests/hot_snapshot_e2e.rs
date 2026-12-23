#![cfg(feature = "link")]
#![forbid(unsafe_code)]

mod support;

use arca_fc_api::API_SOCKET;
use arca_fc_migrate::{
    handover::{self, Arrival, Guest, Signer},
    hot_snapshot::{self, Firecracker, STATE_FILE, SourceState},
    transport::{
        FramedStream, MigrateFrame, MigrationStream, NoProof, TransportError, connect, quic_stream,
    },
    v2_core::{
        CertKind, Certificate, LedgerEntry, MigrationId, SourceMark, TargetLedger as _, VmControl,
        VmError, VmState,
    },
};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    os::unix::fs::FileExt as _,
    path::{Path, PathBuf},
    sync::Arc,
};
use support::proofs::{Keys, Ledger, Mark, Now, host, workspace};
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
    BadDigest,
    ForgedOutcome,
    LostActivate,
    LostOutcome,
    StopFailure,
}

fn vm(root: PathBuf) -> Firecracker {
    Firecracker {
        root,
        network_overrides: Vec::new(),
        clock_realtime: host().tsc_clock,
    }
}

struct Machine {
    api: Firecracker,
    stopped: bool,
    fail_stop: bool,
}

impl Machine {
    fn new(api: Firecracker) -> Self {
        Self {
            api,
            stopped: false,
            fail_stop: false,
        }
    }
}

impl VmControl for Machine {
    fn state(&self) -> Result<VmState, VmError> {
        if self.stopped {
            return Ok(VmState::Stopped);
        }
        self.api.vm_state()
    }

    fn pause(&mut self) -> Result<(), VmError> {
        if self.state()? == VmState::Paused {
            return Ok(());
        }
        self.api.pause().map_err(|_| VmError::Unavailable)
    }

    fn load_paused(&mut self) -> Result<(), VmError> {
        self.api.load_paused().map_err(|_| VmError::Unavailable)
    }

    fn resume(&mut self) -> Result<(), VmError> {
        self.api.resume().map_err(|_| VmError::Unavailable)
    }

    fn stop(&mut self) -> Result<(), VmError> {
        if self.fail_stop {
            return Err(VmError::Unavailable);
        }
        self.stopped = true;
        Ok(())
    }
}

impl Guest for Machine {
    fn api(&self) -> &Firecracker {
        &self.api
    }
}

impl Arrival for Machine {
    fn prepare(&mut self) -> Result<(), String> {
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
                    assert_eq!(value["resume_vm"], false);
                    assert_eq!(value["clock_realtime"], host().tsc_clock);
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
                        state = "Paused";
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

fn broken() -> TransportError {
    std::io::Error::from(std::io::ErrorKind::ConnectionReset).into()
}

impl<S: MigrationStream> MigrationStream for Fault<S> {
    async fn send(&mut self, mut frame: MigrateFrame) -> Result<(), TransportError> {
        match (&mut frame, self.case) {
            (MigrateFrame::VolumeChecksum { sha256, .. }, Case::BadDiskHash) => sha256[0] ^= 1,
            (MigrateFrame::Attempt { tuple }, Case::BadDigest) => tuple.snapshot_digest.0[0] ^= 1,
            (MigrateFrame::Proof { cert, .. }, Case::LostActivate)
                if cert.kind == CertKind::Activate =>
            {
                return Err(broken());
            }
            _ => (),
        }
        self.inner.send(frame).await
    }

    async fn recv(&mut self) -> Result<MigrateFrame, TransportError> {
        let mut frame = self.inner.recv().await?;
        if let MigrateFrame::Proof { cert, .. } = &mut frame
            && cert.kind == CertKind::Resumed
        {
            match self.case {
                Case::LostOutcome => return Err(broken()),
                // Whoever relays the stream claims that the target gave up.
                Case::ForgedOutcome => cert.kind = CertKind::Aborted,
                _ => (),
            }
        }
        Ok(frame)
    }
}

struct Peer {
    keys: Keys,
    ledger: Ledger,
    root: PathBuf,
}

impl Peer {
    async fn receive(&self, stream: &mut impl MigrationStream) -> Result<(), String> {
        let request = match stream.recv().await.unwrap() {
            MigrateFrame::HotStart { request } => request,
            MigrateFrame::Proof { cert, .. } => {
                let mut guest = Machine::new(vm(self.root.clone()));
                let mut ledger = self.ledger.clone();
                return handover::answer(stream, &mut guest, &mut ledger, &self.keys, &cert).await;
            }
            frame => panic!("unexpected {frame:?}"),
        };
        let disk = create(&self.root.join("disk"));
        let memory = create(&self.root.join(hot_snapshot::MEMORY_FILE));
        let state = create(&self.root.join(STATE_FILE));
        let mut target = Machine::new(vm(self.root.clone()));
        let result = hot_snapshot::receive_snapshot(
            stream,
            &request,
            hot_snapshot::Staging {
                disk: &disk,
                memory: &memory,
                state: &state,
            },
            &mut target,
            &mut self.ledger.clone(),
            &Signer {
                key: self.keys.id(),
                auth: &self.keys,
                clock: &Now,
            },
        )
        .await;
        // An aborted admission stops the copy before its fence is cleared.
        assert_eq!(
            target.stopped,
            matches!(self.ledger.entry(), Some(LedgerEntry::Aborted(_)))
                || matches!(
                    self.ledger.entry(),
                    Some(LedgerEntry::RollbackAcknowledged(_))
                )
        );
        result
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
    let ledger = Ledger::default();
    let peer = Arc::new(Peer {
        keys: Keys::new(2),
        ledger: ledger.clone(),
        root: destination.clone(),
    });
    let (complete, mut results) = tokio::sync::mpsc::unbounded_channel();
    let handler: arca_link::ConnectionHandler = Arc::new(move |connection| {
        let peer = peer.clone();
        let complete = complete.clone();
        Box::pin(async move {
            let (send, recv) = connection.accept_bi().await.unwrap();
            let mut stream = quic_stream(send, recv);
            let result = peer.receive(&mut stream).await;
            let (_, mut send) = stream.into_inner().into_inner();
            send.finish().unwrap();
            complete.send(result).unwrap();
            let _ = send.stopped().await;
            Ok(())
        })
    });
    let (sender, receiver) = support::migration_pair(&temp, handler).await;
    let (conn, stream) = connect(&sender, "target").await.unwrap();
    let mut stream = Fault {
        inner: stream,
        case,
    };
    let keys = Keys::new(1);
    let mut mark = Mark::default();
    let mut guest = Machine::new(vm(source));
    guest.fail_stop = case == Case::StopFailure;
    let outcome = hot_snapshot::send_snapshot(
        &mut stream,
        hot_snapshot::Source {
            disk: &disk,
            workspace: workspace(),
            migration_id: MigrationId([7; 16]),
            host: host(),
            guest_address: None,
            gateway_mac: None,
            rootfs_sha256: None,
            precopy: true,
            trust: &|key| {
                (*key == Keys::new(2).id())
                    .then_some(())
                    .ok_or("key".into())
            },
        },
        &mut guest,
        &mut mark,
        &Signer {
            key: keys.id(),
            auth: &keys,
            clock: &Now,
        },
    )
    .await;
    conn.close(0u32.into(), b"done");
    drop(stream);
    let target_result = results.recv().await.unwrap();
    let target_vm = vm(destination.clone());
    match case {
        Case::Move => {
            let receipt = outcome.unwrap();
            target_result.unwrap();
            assert_eq!(receipt.mode, "snapshot-pause");
            assert_eq!(receipt.memory_bytes, 4 * PAGE as u64);
            assert_eq!(receipt.disk_bytes, 2 * CHUNK);
            assert!(receipt.disk_verified && receipt.target_resumed && !receipt.uffd_used);
            assert_eq!(receipt.source_state, SourceState::Stopped);
            assert!(guest.stopped && matches!(mark.get(), Some(SourceMark::Retired(_))));
            let copied = File::open(destination.join("disk")).unwrap();
            assert_eq!(
                hot_snapshot::sha256(&disk).await.unwrap(),
                hot_snapshot::sha256(&copied).await.unwrap()
            );
            let mut zero_extent = [1; PAGE];
            copied.read_exact_at(&mut zero_extent, 0).unwrap();
            assert_eq!(zero_extent, [0; PAGE]);
            assert_eq!(target_vm.state().unwrap(), "Running");
            assert!(!ledger.fenced());
        }
        Case::RejectLoad | Case::BadDiskHash | Case::BadDigest => {
            let error = outcome.unwrap_err();
            let expected = match case {
                Case::BadDiskHash => "final disk SHA-256",
                Case::BadDigest => "differs from the copy",
                _ => "did not load the snapshot",
            };
            assert!(error.cause.contains(expected), "{error:?}");
            assert!(target_result.is_err() && mark.get().is_none() && !ledger.fenced());
            assert_eq!(error.source_state, SourceState::Running);
            assert_eq!(guest.state(), Ok(VmState::Running));
            assert_eq!(target_vm.state().unwrap(), "Not started");
        }
        Case::StopFailure => {
            target_result.unwrap();
            let receipt = outcome.unwrap();
            assert!(receipt.target_resumed && receipt.source_cleanup_error.is_some());
            assert_eq!(receipt.source_state, SourceState::PausedFenced);
            assert!(matches!(mark.get(), Some(SourceMark::Retired(_))));
            assert_eq!(target_vm.state().unwrap(), "Running");
            guest.fail_stop = false;
        }
        Case::LostActivate | Case::LostOutcome | Case::ForgedOutcome => {
            assert_eq!(outcome.unwrap_err().source_state, SourceState::PausedFenced);
            assert!(matches!(mark.get(), Some(SourceMark::Activated(_))));
            assert_eq!(guest.state(), Ok(VmState::Paused));
            assert_eq!(target_result.is_ok(), case != Case::LostActivate);
        }
    }

    // A second stream always finds the one true end.
    if mark.get().is_some() {
        let (conn, mut stream) = connect(&sender, "target").await.unwrap();
        let settled = handover::settle(&mut stream, &mut guest, &mut mark, &keys)
            .await
            .unwrap();
        let _ = results.recv().await.unwrap();
        conn.close(0u32.into(), b"done");
        assert_eq!(settled.moved, case != Case::LostActivate);
        if settled.moved {
            assert_eq!(settled.source_state, SourceState::Stopped);
            assert_eq!(target_vm.state().unwrap(), "Running");
            assert!(matches!(ledger.entry(), Some(LedgerEntry::Resumed(_))));
        } else {
            assert_eq!(settled.source_state, SourceState::Running);
            assert_eq!(target_vm.state().unwrap(), "Not started");
            assert!(mark.get().is_none() && !ledger.fenced());
        }
        assert_eq!(guest.stopped, settled.moved);
    }
    sender.shutdown().await;
    receiver.shutdown().await;
    source_api.abort();
    target_api.abort();
}

async fn run(cases: &[Case]) {
    for case in cases {
        tokio::time::timeout(support::TIMEOUT, transfer(*case))
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn precopy_and_verified_deltas_over_paired_link() {
    run(&[Case::Move]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_copy_or_load_resumes_the_source() {
    run(&[Case::BadDiskHash, Case::BadDigest, Case::RejectLoad]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_or_forged_answer_keeps_the_source_paused_until_settled() {
    run(&[Case::LostActivate, Case::LostOutcome, Case::ForgedOutcome]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proven_move_survives_a_source_cleanup_failure() {
    run(&[Case::StopFailure]).await;
}

/// The target took the guest and then lost power before it saw it running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncertain_target_decides_nothing_until_its_guest_runs() {
    let temp = support::Temp::new();
    let (source, target) = (Keys::new(1), Keys::new(2));
    let tuple = arca_fc_migrate::v2_core::AttemptTuple {
        workspace_id: workspace(),
        migration_id: MigrationId([9; 16]),
        source_key: source.id(),
        target_key: target.id(),
        snapshot_digest: arca_fc_migrate::v2_core::Digest32([3; 32]),
        not_after_unix_s: arca_fc_migrate::host::unix_now() + 60,
    };
    let mut ledger = Ledger::default();
    ledger
        .set_dest_fence(&tuple.workspace_id, (&tuple).into())
        .unwrap();
    ledger
        .cas(&tuple.migration_id, None, LedgerEntry::Committed(tuple))
        .unwrap();
    let query = Certificate::sign(&source, &source.id(), CertKind::QueryOutcome, tuple).unwrap();
    let forged = Certificate {
        signature: arca_fc_migrate::v2_core::Signature([1; 64]),
        ..query
    };
    let mut guest = Machine::new(vm(temp.0.clone()));
    guest.stopped = true;
    let ask = async |guest: &mut Machine, ledger: &mut Ledger, cert: &Certificate| {
        let (here, there) = tokio::io::duplex(64 << 10);
        let mut stream = FramedStream::new(here);
        let mut reader = FramedStream::new(there);
        let answered = async {
            let result = handover::answer(&mut stream, guest, ledger, &target, cert).await;
            drop(stream);
            result
        };
        let read = async {
            let frame = reader.recv().await;
            drop(reader);
            frame
        };
        let (result, frame) = tokio::join!(answered, read);
        result.map(|()| frame.unwrap())
    };
    assert!(ask(&mut guest, &mut ledger, &forged).await.is_err());
    assert_eq!(ledger.entry(), Some(LedgerEntry::Committed(tuple)));
    assert_eq!(
        ask(&mut guest, &mut ledger, &query).await.unwrap(),
        MigrateFrame::NoProof {
            reason: NoProof::Uncertain
        }
    );
    assert!(ledger.fenced());
    // The owner booted the guest there.
    let api = socket(temp.0.clone(), Some(create(&temp.0.join("disk"))), false);
    guest.stopped = false;
    let MigrateFrame::Proof { cert, .. } = ask(&mut guest, &mut ledger, &query).await.unwrap()
    else {
        panic!("expected a proof");
    };
    assert_eq!(cert.kind, CertKind::Resumed);
    assert!(!ledger.fenced());
    api.abort();
}
