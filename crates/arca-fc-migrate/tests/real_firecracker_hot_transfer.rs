//! Disposable KVM proof for the File backend. UFFD demand paging has separate
//! unit/integration coverage. These tests do not use unprivileged userfaultfd.
#![cfg(feature = "link")]
#![forbid(unsafe_code)]

mod support;

use arca_fc_api::{API_SOCKET, call, wait_socket};
use arca_fc_migrate::{
    handover::{self, Arrival, Signer},
    host::HostFacts,
    hot_snapshot::{self, Firecracker, MEMORY_FILE, Receipt, STATE_FILE, SourceState},
    transport::{MIGRATE_ALPN, MigrateFrame, MigrationStream, connect, quic_stream},
    v2_core::{MigrationId, SourceMark, VmControl, VmError, VmState},
};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::Read as _,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use support::proofs::{Keys, Ledger, Mark, Now, TSC, workspace};

const DISK: &str = "rootfs.ext4";
const MARKER: &str = "HOT:before-cutover:3127";

struct Assets {
    firecracker: PathBuf,
    kernel: PathBuf,
    rootfs: PathBuf,
}

impl Assets {
    fn open() -> Self {
        // Check KVM through exactly the permissions under which the test is running.
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .unwrap_or_else(|error| panic!("cannot open /dev/kvm read/write: {error}"));
        let path = |var| {
            PathBuf::from(std::env::var_os(var).unwrap_or_else(|| panic!("{var} is required")))
                .canonicalize()
                .unwrap_or_else(|error| panic!("cannot access {var}: {error}"))
        };
        Self {
            firecracker: path("ARCA_TEST_FIRECRACKER"),
            kernel: path("ARCA_TEST_KERNEL"),
            rootfs: path("ARCA_TEST_ROOTFS"),
        }
    }
}

struct Guest {
    process: Child,
    input: ChildStdin,
    vm: Firecracker,
}

impl Guest {
    fn start(binary: &Path, root: PathBuf) -> Self {
        let console = File::create(root.join("serial.log")).unwrap();
        let stderr = console.try_clone().unwrap();
        let mut process = Command::new(binary)
            .current_dir(&root)
            .args(["--api-sock", API_SOCKET])
            .stdin(Stdio::piped())
            .stdout(Stdio::from(console))
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("start the disposable Firecracker");
        let input = process.stdin.take().unwrap();
        let guest = Self {
            process,
            input,
            vm: Firecracker {
                root,
                network_overrides: Vec::new(),
                clock_realtime: false,
            },
        };
        wait_socket(&guest.vm.root.join(API_SOCKET), Duration::from_secs(10))
            .unwrap_or_else(|error| panic!("Firecracker API startup: {error}\n{}", guest.serial()));
        guest
    }

    fn put(&self, path: &str, body: Value) {
        call(&self.vm.root.join(API_SOCKET), "PUT", path, Some(&body))
            .unwrap_or_else(|error| panic!("Firecracker API setup: {error}\n{}", self.serial()));
    }

    fn boot(&self, kernel: &Path) {
        self.put(
            "/machine-config",
            json!({"vcpu_count": 1, "mem_size_mib": 128, "track_dirty_pages": true}),
        );
        self.put(
            "/boot-source",
            json!({
                "kernel_image_path": kernel,
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/bin/sh",
            }),
        );
        self.put("/drives/rootfs", json!({
            "drive_id": "rootfs", "path_on_host": DISK, "is_root_device": true, "is_read_only": false,
        }));
        self.put("/actions", json!({"action_type": "InstanceStart"}));
    }

    fn serial(&self) -> String {
        let file = File::open(self.vm.root.join("serial.log")).unwrap();
        let mut bytes = Vec::new();
        file.take(2 << 20).read_to_end(&mut bytes).unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    async fn wait_serial(&self, marker: &str, start: usize) {
        let started = Instant::now();
        loop {
            let serial = self.serial();
            if serial
                .as_bytes()
                .get(start..)
                .is_some_and(|tail| String::from_utf8_lossy(tail).contains(marker))
            {
                return;
            }
            assert!(
                started.elapsed() < Duration::from_secs(45),
                "no guest serial marker {marker:?} (rootfs needs a serial /bin/sh)\n{serial}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn write_console(&mut self, input: &str) {
        use std::io::Write as _;
        self.input.write_all(input.as_bytes()).unwrap();
        self.input.flush().unwrap();
    }

    fn stop(&mut self) {
        if self.process.try_wait().unwrap().is_none() {
            let _ = self.process.kill();
            self.process.wait().unwrap();
        }
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        self.stop();
    }
}

impl VmControl for Guest {
    fn state(&self) -> Result<VmState, VmError> {
        self.vm.vm_state()
    }

    fn pause(&mut self) -> Result<(), VmError> {
        if self.vm.vm_state()? == VmState::Paused {
            return Ok(());
        }
        self.vm.pause().map_err(|_| VmError::Unavailable)
    }

    fn load_paused(&mut self) -> Result<(), VmError> {
        panic!("a source loads nothing")
    }

    fn resume(&mut self) -> Result<(), VmError> {
        self.vm.resume().map_err(|_| VmError::Unavailable)
    }

    fn stop(&mut self) -> Result<(), VmError> {
        Guest::stop(self);
        Ok(())
    }
}

impl handover::Guest for Guest {
    fn api(&self) -> &Firecracker {
        &self.vm
    }
}

struct Destination {
    binary: PathBuf,
    vm: Firecracker,
    guest: Option<Guest>,
    inject_failure: bool,
}

impl VmControl for Destination {
    fn state(&self) -> Result<VmState, VmError> {
        self.vm.vm_state()
    }

    fn pause(&mut self) -> Result<(), VmError> {
        panic!("a target pauses nothing")
    }

    fn load_paused(&mut self) -> Result<(), VmError> {
        if self.inject_failure {
            fs::write(self.vm.root.join(STATE_FILE), "damaged").unwrap();
        }
        self.vm.load_paused().map_err(|error| {
            println!("load: {error}");
            VmError::Unavailable
        })
    }

    fn resume(&mut self) -> Result<(), VmError> {
        assert_eq!(self.vm.vm_state(), Ok(VmState::Paused));
        self.vm.resume().map_err(|_| VmError::Unavailable)
    }

    fn stop(&mut self) -> Result<(), VmError> {
        self.guest.take();
        Ok(())
    }
}

impl Arrival for Destination {
    fn prepare(&mut self) -> Result<(), String> {
        self.guest = Some(Guest::start(&self.binary, self.vm.root.clone()));
        Ok(())
    }
}

fn create(path: &Path) -> File {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap()
}

async fn migrate(inject_failure: bool) -> Option<Receipt> {
    let assets = Assets::open();
    let temp = support::Temp::new();
    let source_root = temp.0.join("a");
    let target_root = temp.0.join("b");
    fs::create_dir(&source_root).unwrap();
    fs::create_dir(&target_root).unwrap();
    fs::copy(&assets.rootfs, source_root.join(DISK)).unwrap();
    let mut guest = Guest::start(&assets.firecracker, source_root.clone());
    guest.boot(&assets.kernel);
    guest.wait_serial("Run /bin/sh as init process", 0).await;
    guest.write_console(
        "sync && proof=before-cutover && count=3127 && printf '%s:%s:%s\\n' HOT \"$proof\" \"$count\"\n",
    );
    guest.wait_serial(MARKER, 0).await;
    assert_eq!(guest.vm.state().unwrap(), "Running");
    println!("source booted and returned guest serial marker {MARKER}");

    let (complete, observed) = tokio::sync::oneshot::channel();
    let complete = Arc::new(Mutex::new(Some(complete)));
    let target_dir = target_root.clone();
    let binary = assets.firecracker.clone();
    let handler: arca_link::ConnectionHandler = Arc::new(move |connection| {
        let complete = complete.lock().unwrap().take().unwrap();
        let root = target_dir.clone();
        let binary = binary.clone();
        Box::pin(async move {
            assert_eq!(connection.alpn(), MIGRATE_ALPN);
            let (send, recv) = connection.accept_bi().await.unwrap();
            let mut stream = quic_stream(send, recv);
            let MigrateFrame::HotStart { request } = stream.recv().await.unwrap() else {
                panic!("missing hot transfer request");
            };
            let disk = create(&root.join(DISK));
            let memory = create(&root.join(MEMORY_FILE));
            let state = create(&root.join(STATE_FILE));
            let vm = Firecracker {
                root,
                network_overrides: Vec::new(),
                clock_realtime: request.host.tsc_clock,
            };
            HostFacts::read("1.18.0", TSC)
                .unwrap()
                .accept(&request.host)
                .unwrap();
            let mut target = Destination {
                binary,
                vm,
                guest: None,
                inject_failure,
            };
            let result = hot_snapshot::receive_snapshot(
                &mut stream,
                &request,
                hot_snapshot::Staging {
                    disk: &disk,
                    memory: &memory,
                    state: &state,
                },
                &mut target,
                &mut Ledger::default(),
                &Signer {
                    key: Keys::new(2).id(),
                    auth: &Keys::new(2),
                    clock: &Now,
                },
            )
            .await;
            let (_, mut send) = stream.into_inner().into_inner();
            send.finish().unwrap();
            let _ = complete.send((result, target.guest));
            Ok(())
        })
    });
    let (source_link, target_link) = support::migration_pair(&temp, handler).await;
    let (_connection, mut stream) = connect(&source_link, "target").await.unwrap();
    let disk = File::open(source_root.join(DISK)).unwrap();
    let mut mark = Mark::default();
    let version = guest.vm.version().unwrap();
    let outcome = hot_snapshot::send_snapshot(
        &mut stream,
        hot_snapshot::Source {
            disk: &disk,
            workspace: workspace(),
            migration_id: MigrationId([4; 16]),
            host: HostFacts::read(&version, TSC).unwrap(),
            guest_address: None,
            gateway_mac: None,
            rootfs_sha256: None,
            precopy: true,
            trust: &|_| Ok(()),
        },
        &mut guest,
        &mut mark,
        &Signer {
            key: Keys::new(1).id(),
            auth: &Keys::new(1),
            clock: &Now,
        },
    )
    .await;
    let (_, send) = stream.into_inner().into_inner();
    drop(send);
    let (target_result, target) = observed.await.unwrap();
    let source_digest = hot_snapshot::sha256(&disk).await.unwrap();

    let receipt = if inject_failure {
        let error = outcome.unwrap_err();
        assert!(error.cause.contains("did not load"), "{error:?}");
        assert_eq!(error.source_state, SourceState::Running);
        assert!(target_result.is_err() && target.is_none() && mark.get().is_none());
        assert_eq!(guest.vm.state().unwrap(), "Running");
        let from = guest.serial().len();
        guest.write_console(
            "count=$((count + 1)); printf '%s:%s:%s\\n' HOT \"$proof\" \"$count\"\n",
        );
        guest.wait_serial("HOT:before-cutover:3128", from).await;
        println!("rollback source_state=running serial=HOT:before-cutover:3128");
        None
    } else {
        let receipt = outcome.unwrap();
        target_result.unwrap();
        assert!(matches!(mark.get(), Some(SourceMark::Retired(_))));
        assert!(guest.process.try_wait().unwrap().is_some());
        assert_eq!(receipt.source_state, SourceState::Stopped);
        assert!(receipt.target_resumed && receipt.disk_verified && !receipt.uffd_used);
        let mut target = target.expect("resumed target Firecracker");
        assert_eq!(target.vm.state().unwrap(), "Running");

        let target_digest = hot_snapshot::sha256(&File::open(target_root.join(DISK)).unwrap())
            .await
            .unwrap();
        assert_eq!(target_digest, source_digest);
        let exact: String = source_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(receipt.disk_sha256, exact);
        target.write_console(
            "count=$((count + 1)); printf '%s:%s:%s\\n' HOT \"$proof\" \"$count\"\n",
        );
        target.wait_serial("HOT:before-cutover:3128", 0).await;
        assert!(!target.serial().contains("Run /bin/sh as init process"));
        println!(
            "target continued the same guest shell with serial=HOT:before-cutover:3128 after source exit"
        );
        println!("{}", serde_json::to_string(&receipt).unwrap());
        Some(receipt)
    };
    source_link.shutdown().await;
    target_link.shutdown().await;
    receipt
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires disposable Firecracker and /dev/kvm"]
async fn hot_transfer_continuity_and_integrity() {
    assert!(migrate(false).await.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires disposable Firecracker and /dev/kvm"]
async fn hot_transfer_rollback_safety() {
    assert!(migrate(true).await.is_none());
}
