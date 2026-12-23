//! The rounds and the handover of a cold move, with real signatures and files.
use arca_fc_migrate::{
    cold::{self, Duplex, Request, Round, Source, Staging},
    handover::{self, Signer},
    host::unix_now,
    transport::{FramedStream, MigrateFrame, MigrationStream, NoProof, TransportError},
    v2_core::*,
};
use sha2::{Digest as _, Sha256};
use std::{fs::File, os::unix::fs::FileExt as _, os::unix::fs::MetadataExt as _};
use support::proofs::{Keys, Ledger, Mark, Now, workspace};
use tokio::io::{DuplexStream, ReadHalf, WriteHalf, join};

#[allow(dead_code)]
mod support;

const MIB: u64 = 1 << 20;
/// More than one part of 256 MiB, and a last block that is not whole.
const SIZE: u64 = 300 * MIB + 4096;

struct Vm(VmState);

impl VmControl for Vm {
    fn state(&self) -> Result<VmState, VmError> {
        Ok(self.0)
    }
    fn pause(&mut self) -> Result<(), VmError> {
        unreachable!()
    }
    fn load_paused(&mut self) -> Result<(), VmError> {
        unreachable!()
    }
    fn resume(&mut self) -> Result<(), VmError> {
        Ok(())
    }
    fn stop(&mut self) -> Result<(), VmError> {
        self.0 = VmState::Stopped;
        Ok(())
    }
}

type Half = Duplex<
    FramedStream<tokio::io::Join<ReadHalf<DuplexStream>, tokio::io::Sink>>,
    FramedStream<tokio::io::Join<tokio::io::Empty, WriteHalf<DuplexStream>>>,
>;

fn half(stream: DuplexStream) -> Half {
    let (reader, writer) = tokio::io::split(stream);
    Duplex {
        reader: FramedStream::new(join(reader, tokio::io::sink())),
        writer: FramedStream::new(join(tokio::io::empty(), writer)),
    }
}

/// Loses the connection when the frame that `at` names would be sent.
struct Cut<'a, S>(S, &'a (dyn Fn(&MigrateFrame) -> bool + Sync));

impl<S: MigrationStream> MigrationStream for Cut<'_, S> {
    async fn send(&mut self, frame: MigrateFrame) -> Result<(), TransportError> {
        if (self.1)(&frame) {
            return Err(std::io::Error::other("cut").into());
        }
        self.0.send(frame).await
    }
    async fn recv(&mut self) -> Result<MigrateFrame, TransportError> {
        self.0.recv().await
    }
}

struct Pair {
    disk: File,
    stage: File,
    base: Option<File>,
    mark: Mark,
    ledger: Ledger,
    vm: VmState,
}

impl Pair {
    fn new() -> Self {
        let disk = tempfile();
        disk.set_len(SIZE).unwrap();
        for (offset, byte) in [(0, 1), (9 * MIB, 2), (270 * MIB, 3), (300 * MIB, 4)] {
            disk.write_all_at(&[byte; 4096], offset).unwrap();
        }
        Self {
            disk,
            stage: tempfile(),
            base: None,
            mark: Mark::default(),
            ledger: Ledger::default(),
            vm: VmState::Running,
        }
    }

    async fn round(&mut self, last: bool) -> (Result<Round, String>, Result<(), String>) {
        self.cut(last, &|_| false, &|_| false).await
    }

    async fn cut(
        &mut self,
        last: bool,
        source_at: &(dyn Fn(&MigrateFrame) -> bool + Sync),
        target_at: &(dyn Fn(&MigrateFrame) -> bool + Sync),
    ) -> (Result<Round, String>, Result<(), String>) {
        let (ours, theirs) = (Keys::new(1), Keys::new(2));
        let request = Request {
            workspace: workspace(),
            migration_id: MigrationId([7; 16]),
            source_key: ours.id(),
            plan: Digest32([5; 32]),
            clock_unix_s: unix_now(),
            disk_bytes: SIZE,
            last,
        };
        let (near, far) = tokio::io::duplex(1 << 16);
        let (guest, mark, ledger) = (&mut Vm(self.vm), &mut self.mark, &mut self.ledger);
        let staging = Staging {
            disk: self.stage.try_clone().unwrap(),
            base: self.base.as_ref().map(|base| base.try_clone().unwrap()),
        };
        let source = Source {
            disk: &self.disk,
            request: request.clone(),
            trust: &|key| {
                (*key == Keys::new(2).id())
                    .then_some(())
                    .ok_or("stranger".into())
            },
        };
        let sending = async {
            let signer = Signer {
                key: ours.id(),
                auth: &ours,
                clock: &Now,
            };
            cold::send_round(
                &mut Cut(half(near), source_at),
                source,
                guest,
                mark,
                &signer,
            )
            .await
        };
        let receiving = async {
            let far = half(far);
            let mut far = Duplex {
                reader: far.reader,
                writer: Cut(far.writer, target_at),
            };
            assert_eq!(
                far.recv().await.map_err(|error| error.to_string())?,
                MigrateFrame::ColdStart {
                    request: request.clone()
                }
            );
            let signer = Signer {
                key: theirs.id(),
                auth: &theirs,
                clock: &Now,
            };
            let mut arrival = Vm(VmState::Stopped);
            cold::receive_round(&mut far, &request, staging, &mut arrival, ledger, &signer).await
        };
        tokio::join!(sending, receiving)
    }

    async fn settle(&mut self) -> Result<handover::Settled, String> {
        let (ours, theirs) = (Keys::new(1), Keys::new(2));
        let (near, far) = tokio::io::duplex(1 << 16);
        let (mut near, mut far) = (half(near), half(far));
        let (guest, mark, ledger) = (&mut Vm(self.vm), &mut self.mark, &mut self.ledger);
        let answer = async {
            let Ok(MigrateFrame::Proof { cert, .. }) = far.recv().await else {
                return;
            };
            handover::answer(&mut far, &mut Vm(VmState::Stopped), ledger, &theirs, &cert)
                .await
                .unwrap();
        };
        tokio::join!(handover::settle(&mut near, guest, mark, &ours), answer).0
    }

    fn end(&mut self, state: VmState, verdict: Verdict) -> Option<Certificate> {
        let id = MigrationId([7; 16]);
        end_trial(
            &mut self.ledger,
            &mut Vm(state),
            &Keys::new(2),
            &id,
            verdict,
        )
        .unwrap()
    }

    fn same(&self) -> bool {
        sum(&self.disk) == sum(&self.stage)
    }
}

fn tempfile() -> File {
    tempfile_in(&std::env::temp_dir())
}

fn tempfile_in(dir: &std::path::Path) -> File {
    use std::os::unix::fs::OpenOptionsExt as _;
    File::options()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::TMPFILE.bits() as i32)
        .open(dir)
        .unwrap()
}

fn sum(file: &File) -> [u8; 32] {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; MIB as usize];
    let bytes = file.metadata().unwrap().len();
    for offset in (0..bytes).step_by(MIB as usize) {
        let n = (bytes - offset).min(MIB) as usize;
        file.read_exact_at(&mut buffer[..n], offset).unwrap();
        hash.update(&buffer[..n]);
    }
    hash.finalize().into()
}

#[tokio::test(flavor = "multi_thread")]
async fn only_changed_blocks_go_over_and_the_source_is_fenced_at_the_end() {
    let mut pair = Pair::new();
    let (sent, taken) = pair.round(false).await;
    assert_eq!(
        (sent.unwrap().sent_bytes, taken),
        (12 * MIB + 4 * MIB + 4096 - 4 * MIB, Ok(()))
    );
    assert!(pair.same() && pair.mark.get().is_none() && pair.ledger.entry().is_none());
    assert!(
        pair.stage.metadata().unwrap().blocks() * 512 < 40 * MIB,
        "holes stay holes"
    );

    pair.disk.write_all_at(&[9; 100], 20 * MIB).unwrap();
    pair.disk.write_all_at(&[0; 4096], 270 * MIB).unwrap();
    // The guest still runs, so it cannot be given away.
    let (sent, _) = pair.round(true).await;
    assert!(sent.unwrap_err().contains("must be stopped"));
    pair.vm = VmState::Stopped;
    let (sent, taken) = pair.round(true).await;
    assert_eq!(
        sent,
        Ok(Round {
            sent_bytes: 4 * MIB,
            handed_over: true
        })
    );
    assert_eq!((taken, pair.same()), (Ok(()), true));
    assert!(matches!(pair.mark.get(), Some(SourceMark::Activated(_))));
    assert!(matches!(pair.ledger.entry(), Some(LedgerEntry::Trying(_))));

    assert_eq!(
        pair.settle().await.unwrap_err(),
        NoProof::Trying.to_string()
    );
    pair.end(VmState::Running, Verdict::Runs);
    assert!(pair.settle().await.unwrap().moved);
    assert!(matches!(pair.mark.get(), Some(SourceMark::Retired(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cut_round_goes_on_where_it_was() {
    let mut pair = Pair::new();
    let third = |frame: &MigrateFrame| matches!(frame, MigrateFrame::ExtentChunk { offset, .. } if *offset >= 200 * MIB);
    let (sent, taken) = pair.cut(false, &third, &|_| false).await;
    assert!(sent.is_err() && taken.is_err());
    let (sent, _) = pair.round(false).await;
    assert_eq!(sent.unwrap().sent_bytes, 4 * MIB + 4096);
    assert!(pair.same());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_copy_saves_the_first_round_and_stays_as_it_was() {
    let mut pair = Pair::new();
    let old = Pair::new().disk;
    old.write_all_at(&[8; 512], 9 * MIB).unwrap();
    let before = sum(&old);
    pair.base = Some(old.try_clone().unwrap());
    let (sent, taken) = pair.round(false).await;
    assert_eq!((sent.unwrap().sent_bytes, taken), (4 * MIB, Ok(())));
    assert!(pair.same() && sum(&old) == before);
}

/// Every frame of the last round, lost on either side: the guest may start on one host at most.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_last_round_leaves_one_owner_at_most() {
    type At = fn(&MigrateFrame) -> bool;
    let source: [At; 6] = [
        |f| matches!(f, MigrateFrame::ColdStart { .. }),
        |f| matches!(f, MigrateFrame::KeepAlive),
        |f| matches!(f, MigrateFrame::RoundDone),
        |f| matches!(f, MigrateFrame::VolumeChecksum { .. }),
        |f| matches!(f, MigrateFrame::Attempt { .. }),
        |f| matches!(f, MigrateFrame::Proof { .. }),
    ];
    let target: [At; 5] = [
        |f| matches!(f, MigrateFrame::Accepted { .. }),
        |f| matches!(f, MigrateFrame::BlockHashes { .. }),
        |f| matches!(f, MigrateFrame::Ready),
        |f| matches!(f, MigrateFrame::Proof { .. }),
        |f| matches!(f, MigrateFrame::NoProof { .. }),
    ];
    let never: At = |_| false;
    let cuts = source
        .map(|at| (at, never))
        .into_iter()
        .chain(target.map(|at| (never, at)));
    for (index, (near, far)) in cuts.enumerate() {
        let mut pair = Pair::new();
        pair.vm = VmState::Stopped;
        let (sent, _) = pair.cut(true, &near, &far).await;
        let trying = matches!(pair.ledger.entry(), Some(LedgerEntry::Trying(_)));
        match (sent, pair.mark.get()) {
            // The source may start its guest again, so the target must not.
            (Err(_), None) => assert!(!trying, "cut {index}"),
            (Ok(round), Some(SourceMark::Activated(_))) => {
                assert!(round.handed_over, "cut {index}");
                if trying {
                    pair.end(VmState::Stopped, Verdict::Undecided);
                    assert_eq!(pair.settle().await.unwrap_err(), NoProof::Held.to_string());
                } else {
                    let settled = pair.settle().await.unwrap();
                    assert!(!settled.moved && pair.mark.get().is_none(), "cut {index}");
                }
            }
            other => panic!("cut {index}: {other:?}"),
        }
    }
}
