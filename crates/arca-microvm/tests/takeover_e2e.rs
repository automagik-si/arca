#![forbid(unsafe_code)]

use std::{
    fs, io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use arca_fc_agent::{Identity, Request, WorkspaceStart};
use arca_microvm::{
    snapshot::{GoldenSnapshotSpec, UnixFirecracker, prepare_golden_snapshot},
    takeover::{TakeoverError, TakeoverPlan, execute_takeover, execute_takeover_with},
};
use arca_mvm_engine::{
    LaunchError,
    helper::{
        API_SOCKET, Command, FIRECRACKER_LOG, Helper, VSOCK_SOCKET, WorkspaceCommand,
        WorkspaceNetwork, workspace_tap,
    },
};
use arca_storage::{
    EpochStore, FakeClock, LeaseAuthority, MemoryEpochStore, NodeId, ReplicationHealth,
    StorageBackend, StorageError, VolumeHandle, VolumeId, VolumeSpec,
};
use arca_witness::{
    LeaseStore, Request as WitnessRequest, Response as WitnessResponse, SignedLease,
};
use iroh_base::{EndpointId, SecretKey};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpSocket, TcpStream, UnixListener},
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep, timeout, timeout_at},
};

const ID: &str = "svc_0123456789abcdef0123456789abcdef";
const SNAPSHOT: &str = "0011223344556677";
const CLUSTER: &str = "takeover-test";
const DEVICE: &str = "/dev/rbd7";
const RETRY_WINDOW: Duration = Duration::from_secs(3);
const RETRY_INTERVAL: Duration = Duration::from_millis(50);
const OK_PRIMARY: &str = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nA";
const OK_SURVIVOR: &str = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nB";
const BAD_GATEWAY: &str =
    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<String>>>);

impl Events {
    fn add(&self, event: impl Into<String>) {
        self.0.lock().unwrap().push(event.into());
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        // Unix socket paths have a small platform limit.
        let path = std::env::temp_dir().join(format!(
            "a485-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Storage {
    authority: LeaseAuthority,
    epochs: Arc<MemoryEpochStore>,
    events: Events,
    fence_available: Arc<AtomicBool>,
    fail_demote: bool,
}

impl StorageBackend for Storage {
    fn create_volume(&self, _: &VolumeId, _: &VolumeSpec) -> Result<VolumeHandle, StorageError> {
        unreachable!("takeover uses a preexisting volume")
    }

    fn attach_primary(&self, id: &VolumeId, lease: &SignedLease) -> Result<PathBuf, StorageError> {
        self.events.add("attach");
        self.authority.authorize_promote(id, lease)?;
        Ok(DEVICE.into())
    }

    fn demote_secondary(&self, _: &VolumeId) -> Result<(), StorageError> {
        self.events.add("demote");
        if self.fail_demote {
            return Err(StorageError::Persistence("test demote failed"));
        }
        Ok(())
    }

    fn fence_peer(
        &self,
        id: &VolumeId,
        node: &NodeId,
        lease: &SignedLease,
    ) -> Result<(), StorageError> {
        self.events.add("fence");
        let epoch = self.authority.verify_fence_lease(id, node, lease)?;
        if !self.fence_available.load(Ordering::SeqCst) {
            return Err(StorageError::FenceUnconfirmed);
        }
        // The crash harness has confirmed that the old listener and its active connections are gone.
        self.epochs.update(id, &mut |state| {
            state
                .fenced_peers
                .entry(epoch)
                .or_default()
                .insert(node.to_string());
            Ok(())
        })
    }

    fn snapshot_create(&self, _: &VolumeId, _: &str) -> Result<(), StorageError> {
        unreachable!("the template does not snapshot a tenant volume")
    }

    fn sync_status(&self, _: &VolumeId) -> Result<ReplicationHealth, StorageError> {
        unreachable!("fencing and attach perform their own storage checks")
    }
}

struct Witness {
    store: LeaseStore,
    id: NodeId,
}

impl Witness {
    fn new(dir: &Path) -> Self {
        let state = arca_link::State::new(dir.join("witness")).unwrap();
        let id = NodeId::new(state.secret().unwrap().public().to_string()).unwrap();
        Self {
            store: LeaseStore::open(state).unwrap(),
            id,
        }
    }

    fn claim(
        &self,
        node: EndpointId,
        epoch: u64,
        fence: Option<&NodeId>,
        ttl_ms: u64,
    ) -> SignedLease {
        match self.store.handle(
            node,
            WitnessRequest::Claim {
                cluster_id: CLUSTER.into(),
                resource_id: format!("workspace:{ID}"),
                expected_epoch: epoch,
                holder_node_id: None,
                fence_target_node_id: fence.map(ToString::to_string),
                ttl_ms,
                request_id: None,
            },
        ) {
            WitnessResponse::Granted { lease, .. } => lease,
            answer => panic!("expected a witness lease, got {answer:?}"),
        }
    }

    fn storage(&self, node: EndpointId, clock: Arc<FakeClock>, events: Events) -> Storage {
        let epochs = Arc::new(MemoryEpochStore::default());
        Storage {
            authority: LeaseAuthority::new(
                self.id.clone(),
                CLUSTER,
                NodeId::new(node.to_string()).unwrap(),
                "workspace",
                clock,
                epochs.clone(),
            )
            .unwrap(),
            epochs,
            events,
            fence_available: Arc::new(AtomicBool::new(false)),
            fail_demote: false,
        }
    }
}

struct JailHelper {
    root: PathBuf,
    events: Events,
    ready: bool,
    fail: Option<&'static str>,
}

impl Helper for JailHelper {
    fn run(&self, command: &Command) -> Result<String, LaunchError> {
        assert_eq!(&Command::parse(&command.args()).unwrap(), command);
        let Command::Workspace(command) = command else {
            panic!("expected a workspace command");
        };
        let answer = match command {
            WorkspaceCommand::SnapshotKey {
                kernel,
                rootfs,
                rootfs_digest,
                cpus,
                mib,
                boot_args,
            } => {
                self.events.add("snapshot key");
                assert_eq!(
                    (kernel.as_str(), rootfs.as_str(), rootfs_digest.as_str()),
                    ("kernel", "workspace.ext4", "fixture-rootfs")
                );
                assert_eq!((*cpus, *mib), (2, 4096));
                assert_eq!(
                    json!(boot_args),
                    boot_calls("fcwgtemplate", false)[1].2["boot_args"]
                );
                json!({ "key": SNAPSHOT })
            }
            WorkspaceCommand::SnapshotReady { .. } => {
                self.events.add("snapshot ready?");
                if self.fail == Some("ready") {
                    return Err(LaunchError("snapshot readiness failed".into()));
                }
                json!({ "ready": self.ready })
            }
            WorkspaceCommand::SnapshotBoot { .. } => {
                self.events.add("snapshot boot");
                json!({ "root": self.root, "tap": "fcwgtemplate" })
            }
            WorkspaceCommand::SnapshotKeep { .. } => {
                self.events.add("snapshot keep");
                return Ok(String::new());
            }
            WorkspaceCommand::SnapshotAbort { .. } => {
                self.events.add("snapshot abort");
                return Ok(String::new());
            }
            WorkspaceCommand::Restore {
                id, key, device, ..
            } => {
                assert_eq!(id, ID);
                assert_eq!(key, SNAPSHOT);
                assert_eq!(device, Path::new(DEVICE));
                self.events.add("restore");
                if self.fail == Some("restore") {
                    return Err(LaunchError("restore helper failed".into()));
                }
                json!({ "root": self.root })
            }
            WorkspaceCommand::BootDevice { id, device, .. } => {
                assert_eq!(id, ID);
                assert_eq!(device, Path::new(DEVICE));
                self.events.add("boot device");
                json!({ "root": self.root })
            }
            WorkspaceCommand::Kill(id) => {
                assert_eq!(id, ID);
                self.events.add("kill");
                if self.fail == Some("kill") {
                    return Err(LaunchError("kill failed".into()));
                }
                return Ok(String::new());
            }
            WorkspaceCommand::Clean(id, _) => {
                assert_eq!(id, ID);
                self.events.add("clean");
                if self.fail == Some("clean") {
                    return Err(LaunchError("clean failed".into()));
                }
                return Ok(String::new());
            }
            other => panic!("unexpected workspace command: {other:?}"),
        };
        Ok(answer.to_string())
    }
}

fn test_identity() -> Identity {
    Identity {
        hostname: "restored-workspace".into(),
        machine_id: "1".repeat(32),
        seed: "2".repeat(128),
        unix_ms: 1,
        address: "192.0.2.10/32".into(),
        gateway: "192.0.2.1".into(),
        dns: vec!["192.0.2.53".into()],
    }
}

fn test_settings() -> WorkspaceStart {
    WorkspaceStart {
        settings: json!({ "fixture": true }),
        secrets: [("TEST_SECRET".into(), "fixture-value".into())].into(),
    }
}

fn plan(lease: SignedLease, dead_node: Option<NodeId>) -> TakeoverPlan {
    TakeoverPlan {
        workspace_id: ID.into(),
        volume_id: VolumeId::new(ID).unwrap(),
        dead_node,
        lease,
        kernel: "kernel".into(),
        rootfs: "workspace.ext4".into(),
        snapshot_key: Some(SNAPSHOT.into()),
        network: WorkspaceNetwork {
            address: Ipv4Addr::new(192, 0, 2, 10),
            dns: Ipv4Addr::new(192, 0, 2, 53),
            standalone: false,
            routed_tcp_ports: vec![],
            ingress: vec![],
            egress: vec![],
        },
        identity: test_identity(),
        settings: test_settings(),
    }
}

type Call = (&'static str, &'static str, Value);

fn boot_calls(tap: &str, tenant: bool) -> Vec<Call> {
    let mut args = "8250.nr_uarts=0 reboot=k panic=1 pci=off nomodule i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda ro quiet bdev_allow_write_mounted=0 arca.role=workspace".to_owned();
    if tenant {
        args.push_str(&format!(
            " systemd.machine_id={}",
            test_identity().machine_id
        ));
    } else {
        args.push_str(" arca.snapshot=template");
    }
    vec![
        ("PUT", "/machine-config", Value::Null),
        (
            "PUT",
            "/boot-source",
            json!({ "kernel_image_path": "vmlinux", "boot_args": args }),
        ),
        (
            "PUT",
            "/drives/rootfs",
            json!({ "drive_id": "rootfs", "path_on_host": "rootfs.ext4", "is_root_device": true, "is_read_only": true }),
        ),
        (
            "PUT",
            "/drives/data",
            json!({ "drive_id": "data", "path_on_host": "data", "is_root_device": false, "is_read_only": false, "cache_type": "Writeback" }),
        ),
        (
            "PUT",
            "/network-interfaces/eth0",
            json!({ "iface_id": "eth0", "host_dev_name": tap, "guest_mac": "06:00:0a:d9:00:02" }),
        ),
        (
            "PUT",
            "/vsock",
            json!({ "guest_cid": 3, "uds_path": "v.sock" }),
        ),
        ("PUT", "/entropy", json!({})),
        ("PUT", "/actions", json!({ "action_type": "InstanceStart" })),
    ]
}

fn restore_calls() -> Vec<Call> {
    vec![
        (
            "PUT",
            "/snapshot/load",
            json!({
                "snapshot_path": "snap.state",
                "mem_backend": { "backend_type": "File", "backend_path": "snap.mem" },
                "network_overrides": [{ "iface_id": "eth0", "host_dev_name": workspace_tap(ID) }],
                "clock_realtime": true, "resume_vm": false,
            }),
        ),
        (
            "PATCH",
            "/drives/data",
            json!({ "drive_id": "data", "path_on_host": "data" }),
        ),
        ("PATCH", "/vm", json!({ "state": "Resumed" })),
    ]
}

async fn read_headers<R: AsyncRead + Unpin>(
    stream: &mut BufReader<R>,
) -> io::Result<(String, usize)> {
    let mut start = String::new();
    if stream.read_line(&mut start).await? == 0 {
        return Ok((start, 0));
    }
    let mut length = 0;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == "\r\n" {
            return Ok((start, length));
        }
        if let Some(value) = line.strip_prefix("Content-Length: ") {
            length = value.trim().parse().unwrap();
        }
    }
}

fn firecracker_socket(root: &Path, calls: Vec<Call>, events: Events) -> JoinHandle<()> {
    firecracker_socket_with_error(root, calls, events, None)
}

fn firecracker_socket_with_error(
    root: &Path,
    calls: Vec<Call>,
    events: Events,
    failed_call: Option<(&'static str, &'static str)>,
) -> JoinHandle<()> {
    let listener = UnixListener::bind(root.join(API_SOCKET)).unwrap();
    tokio::spawn(async move {
        for (method, path, expected) in calls {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let (start, len) = read_headers(&mut stream).await.unwrap();
                if start.is_empty() {
                    continue; // The API socket readiness probe connects without sending HTTP.
                }
                assert_eq!(start, format!("{method} {path} HTTP/1.1\r\n"));
                let mut body = vec![0; len];
                stream.read_exact(&mut body).await.unwrap();
                let body: Value = serde_json::from_slice(&body).unwrap();
                if expected.is_null() {
                    assert_eq!(body["vcpu_count"], 2);
                    assert_eq!(body["mem_size_mib"], 4096);
                } else {
                    assert_eq!(body, expected, "{path}");
                }
                events.add(format!("{method} {path}"));
                let response = if failed_call == Some((method, path)) {
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".as_slice()
                } else {
                    b"HTTP/1.1 204 No Content\r\n\r\n".as_slice()
                };
                stream.get_mut().write_all(response).await.unwrap();
                break;
            }
        }
    })
}

fn agent_requests() -> Vec<Request> {
    vec![
        Request::Hello,
        Request::Identity(test_identity()),
        Request::WorkspaceStart(test_settings()),
        Request::WorkspaceReady,
    ]
}

fn guest_socket(
    root: &Path,
    requests: Vec<Request>,
    events: Events,
    on_last: impl FnOnce() + Send + 'static,
) -> JoinHandle<()> {
    let answer_count = requests.len();
    let mut on_last = Some(on_last);
    guest_socket_with(root, requests, events, move |idx| {
        if idx + 1 == answer_count {
            on_last.take().unwrap()();
        }
        b"{\"ok\":true,\"ready\":true}\n"
    })
}

fn guest_socket_with(
    root: &Path,
    requests: Vec<Request>,
    events: Events,
    mut reply: impl FnMut(usize) -> &'static [u8] + Send + 'static,
) -> JoinHandle<()> {
    let listener = UnixListener::bind(root.join(VSOCK_SOCKET)).unwrap();
    tokio::spawn(async move {
        for (idx, expected) in requests.into_iter().enumerate() {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("CONNECT {}\n", arca_fc_agent::PORT));
            stream.get_mut().write_all(b"OK 2048\n").await.unwrap();
            line.clear();
            stream.read_line(&mut line).await.unwrap();
            let actual: Request = serde_json::from_str(&line).unwrap();
            assert_eq!(actual, expected);
            events.add(match actual {
                Request::Hello => "hello",
                Request::Identity(_) => "identity",
                Request::WorkspaceStart(_) => "workspace start",
                Request::WorkspaceReady => "workspace ready",
                _ => panic!("unexpected request"),
            });
            stream.get_mut().write_all(reply(idx)).await.unwrap();
        }
    })
}

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

async fn serve_http(listener: TcpListener, hold: Option<mpsc::Sender<()>>, response: &'static str) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (socket, _) = accepted.unwrap();
                let hold = hold.clone();
                connections.spawn(async move {
                    let mut socket = BufReader::new(socket);
                    let (line, _) = read_headers(&mut socket).await.unwrap();
                    assert!(matches!(line.as_str(), "GET / HTTP/1.1\r\n" | "GET /inflight HTTP/1.1\r\n"));
                    if let Some(hold) = hold.filter(|_| line.starts_with("GET /inflight ")) {
                        hold.send(()).await.unwrap();
                        // Dropping the listener task also aborts all its in-flight requests.
                        std::future::pending::<()>().await;
                    }
                    socket.get_mut().write_all(response.as_bytes()).await.unwrap();
                });
            }
            Some(result) = connections.join_next() => result.unwrap(),
        }
    }
}

async fn forward(address: SocketAddr, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut backend = TcpStream::connect(address).await?;
    backend.write_all(request).await?;
    let mut response = Vec::new();
    backend.read_to_end(&mut response).await?;
    if response.is_empty() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(response)
}

async fn retry_proxy(listener: TcpListener, upstreams: [SocketAddr; 2]) {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (socket, _) = accepted.unwrap();
                clients.spawn(async move {
                    let mut client = BufReader::new(socket);
                    let mut request = Vec::new();
                    loop {
                        let mut line = Vec::new();
                        assert!(client.read_until(b'\n', &mut line).await.unwrap() > 0);
                        request.extend_from_slice(&line);
                        if line == b"\r\n" { break; }
                    }
                    let deadline = Instant::now() + RETRY_WINDOW;
                    while Instant::now() < deadline {
                        for upstream in upstreams {
                            if let Ok(Ok(response)) = timeout_at(deadline, forward(upstream, &request)).await {
                                client.get_mut().write_all(&response).await.unwrap();
                                return;
                            }
                        }
                        sleep(RETRY_INTERVAL).await;
                    }
                    client.get_mut().write_all(BAD_GATEWAY.as_bytes()).await.unwrap();
                });
            }
            Some(result) = clients.join_next() => result.unwrap(),
        }
    }
}

fn request(proxy: SocketAddr, path: &'static str) -> JoinHandle<String> {
    tokio::spawn(async move {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let response = timeout(
            RETRY_WINDOW + Duration::from_secs(1),
            forward(proxy, request.as_bytes()),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8(response).unwrap()
    })
}

#[tokio::test]
async fn crash_takeover_fences_the_old_writer_and_retries_without_a_502() {
    let dir = TestDir::new();
    let events = Events::default();
    let witness = Witness::new(&dir.0);
    let primary_key = SecretKey::from_bytes(&[1; 32]).public();
    let survivor_key = SecretKey::from_bytes(&[2; 32]).public();
    let dead_node = NodeId::new(primary_key.to_string()).unwrap();
    let clock = Arc::new(FakeClock::default());
    let primary = witness.storage(primary_key, clock.clone(), Events::default());
    let survivor = Arc::new(witness.storage(survivor_key, clock.clone(), events.clone()));
    let first = witness.claim(primary_key, 0, None, arca_witness::MIN_TTL_MS);
    let lease_expiry = Instant::now() + Duration::from_millis(first.ttl_ms);
    assert_eq!(first.epoch, 1);
    clock.set(first.issued_at_ms);
    let volume = VolumeId::new(ID).unwrap();
    primary.attach_primary(&volume, &first).unwrap();

    let primary_listener = TcpListener::bind(loopback()).await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let survivor_socket = TcpSocket::new_v4().unwrap();
    survivor_socket.bind(loopback()).unwrap();
    let survivor_addr = survivor_socket.local_addr().unwrap();
    let proxy_listener = TcpListener::bind(loopback()).await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy = tokio::spawn(retry_proxy(proxy_listener, [primary_addr, survivor_addr]));
    let (entered_tx, mut entered) = mpsc::channel(8);
    let primary_task = tokio::spawn(serve_http(primary_listener, Some(entered_tx), OK_PRIMARY));
    assert_eq!(request(proxy_addr, "/").await.unwrap(), OK_PRIMARY);
    let inflight: Vec<_> = (0..8).map(|_| request(proxy_addr, "/inflight")).collect();
    for _ in &inflight {
        timeout(Duration::from_secs(2), entered.recv())
            .await
            .unwrap()
            .unwrap();
    }
    primary_task.abort();
    assert!(primary_task.await.unwrap_err().is_cancelled());
    let during_outage = request(proxy_addr, "/");

    // A crash cannot reliably release its witness lease. Let the real witness's exclusion expire.
    tokio::time::sleep_until(lease_expiry).await;
    let second = witness.claim(survivor_key, 1, Some(&dead_node), 10_000);
    assert_eq!(second.epoch, 2);
    clock.set(second.issued_at_ms);
    let helper = JailHelper {
        root: dir.0.clone(),
        events: events.clone(),
        ready: true,
        fail: None,
    };
    assert!(matches!(
        execute_takeover(survivor.as_ref(), &helper, plan(second.clone(), None)),
        Err(TakeoverError::FenceTargetMismatch)
    ));
    assert!(events.take().is_empty());
    assert!(matches!(
        survivor.attach_primary(&volume, &second),
        Err(StorageError::FenceRequired { epoch: 2, .. })
    ));
    assert_eq!(events.take(), ["attach"]);
    assert!(matches!(
        execute_takeover(
            survivor.as_ref(),
            &helper,
            plan(second.clone(), Some(dead_node.clone()))
        ),
        Err(TakeoverError::Storage(StorageError::FenceUnconfirmed))
    ));
    assert_eq!(events.take(), ["fence"]);

    let fc = firecracker_socket(&dir.0, restore_calls(), events.clone());
    let (ready, app) = tokio::sync::oneshot::channel();
    let guest = guest_socket(&dir.0, agent_requests(), events.clone(), move || {
        ready.send(survivor_socket.listen(128).unwrap()).unwrap();
    });
    let survivor_http =
        tokio::spawn(async move { serve_http(app.await.unwrap(), None, OK_SURVIVOR).await });
    survivor.fence_available.store(true, Ordering::SeqCst);
    let outcome = tokio::task::spawn_blocking({
        let survivor = survivor.clone();
        let second = second.clone();
        let dead_node = dead_node.clone();
        move || execute_takeover(survivor.as_ref(), &helper, plan(second, Some(dead_node))).unwrap()
    })
    .await
    .unwrap();
    assert!(outcome.timing.used_snapshot);
    assert_eq!(outcome.timing.snapshot_fallback, None);
    assert!(outcome.timing.total_ms < 500, "{:?}", outcome.timing);
    eprintln!("crash takeover: {:?}", outcome.timing);
    assert_eq!(outcome.device, Path::new(DEVICE));
    fc.await.unwrap();
    guest.await.unwrap();
    let after_ready = request(proxy_addr, "/");
    for response in inflight.into_iter().chain([during_outage, after_ready]) {
        assert_eq!(response.await.unwrap(), OK_SURVIVOR);
    }
    assert_eq!(
        events.take(),
        [
            "fence",
            "attach",
            "snapshot ready?",
            "restore",
            "PUT /snapshot/load",
            "PATCH /drives/data",
            "PATCH /vm",
            "hello",
            "identity",
            "workspace start",
            "workspace ready",
        ]
    );
    let helper = JailHelper {
        root: dir.0.clone(),
        events: events.clone(),
        ready: true,
        fail: None,
    };
    assert!(matches!(
        execute_takeover(survivor.as_ref(), &helper, plan(second, Some(dead_node))),
        Err(TakeoverError::Storage(StorageError::StaleEpoch {
            epoch: 2,
            ..
        }))
    ));
    assert_eq!(events.take(), ["fence"]);
    survivor_http.abort();
    proxy.abort();
}

#[tokio::test]
async fn golden_boot_only_sends_hello_and_a_missing_snapshot_cold_boots_with_rollback() {
    let dir = TestDir::new();
    let events = Events::default();
    let template = dir.0.join("golden");
    fs::create_dir(&template).unwrap();
    let mut golden_calls = boot_calls("fcwgtemplate", false);
    golden_calls.extend([
        ("PATCH", "/vm", json!({ "state": "Paused" })),
        (
            "PUT",
            "/snapshot/create",
            json!({
                "snapshot_type": "Full", "snapshot_path": "snap.state", "mem_file_path": "snap.mem",
            }),
        ),
    ]);
    let fc = firecracker_socket(&template, golden_calls, events.clone());
    let guest = guest_socket(&template, vec![Request::Hello], events.clone(), || {});
    let helper = JailHelper {
        root: template,
        events: events.clone(),
        ready: false,
        fail: None,
    };
    let key = tokio::task::spawn_blocking(move || {
        prepare_golden_snapshot(
            &helper,
            &GoldenSnapshotSpec {
                kernel: "kernel",
                rootfs: "workspace.ext4",
                rootfs_digest: "fixture-rootfs",
                vcpu: 2,
                mem_mib: 4096,
            },
        )
        .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(key.as_str().len(), 16);
    fc.await.unwrap();
    guest.await.unwrap();
    assert_eq!(
        events.take(),
        [
            "snapshot key",
            "snapshot ready?",
            "snapshot boot",
            "PUT /machine-config",
            "PUT /boot-source",
            "PUT /drives/rootfs",
            "PUT /drives/data",
            "PUT /network-interfaces/eth0",
            "PUT /vsock",
            "PUT /entropy",
            "PUT /actions",
            "hello",
            "PATCH /vm",
            "PUT /snapshot/create",
            "snapshot keep",
        ]
    );

    let witness = Witness::new(&dir.0);
    let node = SecretKey::from_bytes(&[3; 32]).public();
    let clock = Arc::new(FakeClock::default());
    let mut storage = Arc::new(witness.storage(node, clock.clone(), events.clone()));
    for expected_epoch in 0..4 {
        let lease = witness.claim(node, expected_epoch, None, 10_000);
        clock.set(lease.issued_at_ms);
        let root = dir.0.join(format!("fallback-{expected_epoch}"));
        fs::create_dir(&root).unwrap();
        let fc = firecracker_socket(&root, boot_calls(&workspace_tap(ID), true), events.clone());
        let helper = JailHelper {
            root: root.clone(),
            events: events.clone(),
            ready: false,
            fail: (expected_epoch == 3).then_some("kill"),
        };
        if expected_epoch == 2 {
            Arc::get_mut(&mut storage).unwrap().fail_demote = true;
        }
        let storage = storage.clone();
        let result = if expected_epoch == 0 {
            let guest = guest_socket(&root, agent_requests(), events.clone(), || {});
            let result = tokio::task::spawn_blocking(move || {
                execute_takeover(storage.as_ref(), &helper, plan(lease, None))
            })
            .await
            .unwrap();
            guest.await.unwrap();
            result
        } else {
            tokio::task::spawn_blocking(move || {
                let mut expected = agent_requests().into_iter();
                execute_takeover_with(
                    storage.as_ref(),
                    &helper,
                    plan(lease, None),
                    &UnixFirecracker,
                    |_, request| {
                        assert_eq!(Some(request), expected.next().as_ref());
                        if request == &Request::WorkspaceReady {
                            Err(LaunchError("readiness refused".into()).into())
                        } else {
                            Ok(())
                        }
                    },
                )
            })
            .await
            .unwrap()
        };
        fc.await.unwrap();
        let mut expected = vec![
            "attach",
            "snapshot ready?",
            "boot device",
            "PUT /machine-config",
            "PUT /boot-source",
            "PUT /drives/rootfs",
            "PUT /drives/data",
            "PUT /network-interfaces/eth0",
            "PUT /vsock",
            "PUT /entropy",
            "PUT /actions",
        ];
        match expected_epoch {
            0 => {
                let timing = result.unwrap().timing;
                assert!(!timing.used_snapshot);
                assert_eq!(
                    timing.snapshot_fallback.as_deref(),
                    Some("the requested snapshot is unavailable")
                );
                expected.extend(["hello", "identity", "workspace start", "workspace ready"]);
            }
            1 => {
                assert!(
                    matches!(result, Err(TakeoverError::Launch(error)) if error.0 == "readiness refused")
                );
                expected.extend(["kill", "clean", "demote"]);
            }
            2 => {
                let Err(TakeoverError::RollbackFailed { cause, rollback }) = result else {
                    panic!("expected a rollback failure");
                };
                assert!(
                    matches!(*cause, TakeoverError::Launch(error) if error.0 == "readiness refused")
                );
                assert!(matches!(
                    rollback.demote,
                    Some(StorageError::Persistence("test demote failed"))
                ));
                expected.extend(["kill", "clean", "demote"]);
            }
            _ => {
                let error = result.unwrap_err();
                assert!(
                    matches!(&error, TakeoverError::RollbackFailed { rollback, .. }
                    if rollback.kill.is_some() && rollback.demote.is_none())
                );
                assert!(error.to_string().contains("jail may still hold the device"));
                expected.extend(["kill", "clean"]);
            }
        }
        assert_eq!(events.take(), expected);
    }
}

#[test]
fn external_launch_exit_status_controls_jail_rollback_before_demotion() {
    use arca_mvm_engine::helper::{ExecHelper, workspace::EXTERNAL_LAUNCH_REFUSED};
    for (ready, exit) in [
        (true, EXTERNAL_LAUNCH_REFUSED),
        (false, EXTERNAL_LAUNCH_REFUSED),
        (false, 1),
    ] {
        let dir = TestDir::new();
        let events = Events::default();
        let witness = Witness::new(&dir.0);
        let node = SecretKey::from_bytes(&[4; 32]).public();
        let lease = witness.claim(node, 0, None, 10_000);
        let clock = Arc::new(FakeClock::default());
        clock.set(lease.issued_at_ms);
        let storage = witness.storage(node, clock, events.clone());
        let calls = dir.0.join("commands");
        let script = format!(
            r#"echo "$3" >> "$1"
case "$3" in
  snapshot-ready) echo '{{"ready":{ready}}}' ;;
  boot-device|restore) exit {exit} ;;
  kill) echo false ;;
  clean) rmdir "$1.jail" ;;
  *) exit 1 ;;
esac"#
        );
        let helper = ExecHelper::new(vec![
            "sh".into(),
            "-c".into(),
            script,
            "helper".into(),
            calls.display().to_string(),
        ])
        .unwrap();
        let jail = calls.with_extension("jail");
        fs::create_dir(&jail).unwrap();
        let result = execute_takeover(&storage, &helper, plan(lease, None));
        assert!(
            matches!(result, Err(TakeoverError::Launch(_))),
            "{result:?}"
        );
        let expected = if exit != EXTERNAL_LAUNCH_REFUSED {
            "snapshot-ready\nboot-device\nkill\nclean\n"
        } else if ready {
            "snapshot-ready\nrestore\n"
        } else {
            "snapshot-ready\nboot-device\n"
        };
        assert_eq!(fs::read_to_string(calls).unwrap(), expected);
        assert_eq!(jail.exists(), exit == EXTERNAL_LAUNCH_REFUSED);
        assert_eq!(events.take(), ["attach", "demote"]);
    }
}

#[tokio::test]
async fn snapshot_errors_fall_back_to_the_already_attached_device() {
    for (helper_failure, api_failure) in [
        (Some("ready"), None),
        (Some("restore"), None),
        (None, Some(("PUT", "/snapshot/load"))),
        (None, Some(("PATCH", "/drives/data"))),
        (None, Some(("PATCH", "/vm"))),
    ] {
        let dir = TestDir::new();
        let events = Events::default();
        let witness = Witness::new(&dir.0);
        let node = SecretKey::from_bytes(&[4; 32]).public();
        let lease = witness.claim(node, 0, None, 10_000);
        let clock = Arc::new(FakeClock::default());
        clock.set(lease.issued_at_ms);
        let storage = witness.storage(node, clock, events.clone());
        let helper = JailHelper {
            root: dir.0.clone(),
            events: events.clone(),
            ready: true,
            fail: helper_failure,
        };
        let mut calls = Vec::new();
        let mut expected = vec!["attach".to_owned(), "snapshot ready?".into()];
        if helper_failure != Some("ready") {
            expected.push("restore".into());
            if let Some(failure) = api_failure {
                for (method, path, body) in restore_calls() {
                    calls.push((method, path, body));
                    expected.push(format!("{method} {path}"));
                    if (method, path) == failure {
                        break;
                    }
                }
            }
            expected.extend(["kill".into(), "clean".into()]);
        }
        expected.push("boot device".into());
        let cold = boot_calls(&workspace_tap(ID), true);
        expected.extend(
            cold.iter()
                .map(|(method, path, _)| format!("{method} {path}")),
        );
        calls.extend(cold);
        let fc = firecracker_socket_with_error(&dir.0, calls, events.clone(), api_failure);
        let guest = guest_socket(&dir.0, agent_requests(), events.clone(), || {});
        expected
            .extend(["hello", "identity", "workspace start", "workspace ready"].map(String::from));

        let outcome = tokio::task::spawn_blocking(move || {
            execute_takeover(&storage, &helper, plan(lease, None)).unwrap()
        })
        .await
        .unwrap();
        assert!(!outcome.timing.used_snapshot);
        let reason = outcome.timing.snapshot_fallback.unwrap();
        if helper_failure == Some("ready") {
            assert!(
                reason.starts_with("snapshot readiness check failed:"),
                "{reason}"
            );
        } else {
            assert!(reason.starts_with("snapshot restore failed:"), "{reason}");
        }
        assert_eq!(outcome.device, Path::new(DEVICE));
        fc.await.unwrap();
        guest.await.unwrap();
        assert_eq!(events.take(), expected);
    }
}

#[tokio::test]
async fn snapshot_agent_fallback_requires_a_definite_pre_mount_failure() {
    for (requests_before_failure, pre_mount, refused) in [
        (2, true, b"{\"ok\":false,\"error\":\"identity refused\"}\n".as_slice()),
        (3, true, b"{\"ok\":false,\"error\":\"data preparation failed\",\"workspaceStartFailure\":\"beforeMount\"}\n"),
        (3, false, b"{\"ok\":false,\"error\":\"data preparation failed\"}\n"),
    ] {
        let dir = TestDir::new();
        let events = Events::default();
        let witness = Witness::new(&dir.0);
        let node = SecretKey::generate().public();
        let lease = witness.claim(node, 0, None, 10_000);
        let clock = Arc::new(FakeClock::new(lease.issued_at_ms));
        let storage = witness.storage(node, clock, events.clone());
        let helper = JailHelper {
            root: dir.0.clone(),
            events: events.clone(),
            ready: true,
            fail: None,
        };
        let mut api_calls = restore_calls();
        let mut requests = agent_requests();
        requests.truncate(requests_before_failure);
        if pre_mount {
            requests.extend(agent_requests());
            api_calls.extend(boot_calls(&workspace_tap(ID), true));
        }
        let fc = firecracker_socket(&dir.0, api_calls, events.clone());
        let guest = guest_socket_with(&dir.0, requests, events.clone(), move |index| {
            if index + 1 == requests_before_failure {
                refused
            } else {
                b"{\"ok\":true,\"ready\":true}\n"
            }
        });

        let outcome = tokio::task::spawn_blocking(move || {
            execute_takeover(&storage, &helper, plan(lease, None))
        }).await.unwrap();
        if pre_mount {
            let timing = outcome.unwrap().timing;
            assert!(!timing.used_snapshot);
            let reason = timing.snapshot_fallback.unwrap();
            assert!(reason.starts_with("snapshot agent failed before mounting data: "), "{reason}");
        } else {
            assert!(matches!(outcome, Err(TakeoverError::Launch(error)) if error.0 == "the guest agent refused: data preparation failed"));
        }
        tokio::time::timeout(Duration::from_secs(2), fc).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(2), guest).await.unwrap().unwrap();
        let events = events.take();
        assert_eq!(events.iter().filter(|event| *event == "attach").count(), 1);
        assert!(events.windows(3).any(|window| window == if pre_mount {
            ["kill", "clean", "boot device"]
        } else {
            ["kill", "clean", "demote"]
        }));
        assert_eq!(events.iter().any(|event| event == "demote"), !pre_mount);
        assert_eq!(events.iter().any(|event| event == "boot device"), pre_mount);
    }
}

#[tokio::test]
async fn failed_restore_cleanup_prevents_cold_boot_and_storage_demotion() {
    for failed_cleanup in ["kill", "clean"] {
        let dir = TestDir::new();
        let events = Events::default();
        let witness = Witness::new(&dir.0);
        let node = SecretKey::from_bytes(&[5; 32]).public();
        let lease = witness.claim(node, 0, None, 10_000);
        let clock = Arc::new(FakeClock::default());
        clock.set(lease.issued_at_ms);
        let storage = witness.storage(node, clock, events.clone());
        let helper = JailHelper {
            root: dir.0.clone(),
            events: events.clone(),
            ready: true,
            fail: Some(failed_cleanup),
        };
        let mut log = b"old diagnostic\n".to_vec();
        log.extend(vec![b' '; 64 * 1024]);
        log.extend(b"snapshot incompatibility\n");
        fs::write(dir.0.join(FIRECRACKER_LOG), log).unwrap();
        let fc = firecracker_socket_with_error(
            &dir.0,
            vec![restore_calls().remove(0)],
            events.clone(),
            Some(("PUT", "/snapshot/load")),
        );

        let error = tokio::task::spawn_blocking(move || {
            execute_takeover_with(
                &storage,
                &helper,
                plan(lease, None),
                &UnixFirecracker,
                |_, _| panic!("the failed restore must never reach the guest"),
            )
            .unwrap_err()
        })
        .await
        .unwrap();
        fc.await.unwrap();
        assert!(
            matches!(&error, TakeoverError::RollbackFailed { rollback, .. }
            if rollback.kill.is_some() == (failed_cleanup == "kill")
            && rollback.clean.is_some() == (failed_cleanup == "clean")
            && rollback.demote.is_none())
        );
        let message = error.to_string();
        assert!(
            message.contains("Firecracker logged: snapshot incompatibility"),
            "{message}"
        );
        assert!(!message.contains("old diagnostic"), "{message}");
        assert!(
            message.contains("jail may still hold the device"),
            "{message}"
        );
        assert_eq!(
            events.take(),
            [
                "attach",
                "snapshot ready?",
                "restore",
                "PUT /snapshot/load",
                "kill",
                "clean"
            ]
        );
    }
}

/// The command runner and the helper read the same simulated RBD image. Only
/// Ceph, block-device stat and the Firecracker/guest processes are fixtures.
struct RbdImage {
    image: String,
    features: Vec<&'static str>,
    metadata: serde_json::Map<String, Value>,
    primary: bool,
    mapped: bool,
    mutations: Vec<&'static str>,
}

impl RbdImage {
    fn info(&self) -> String {
        json!({"name":self.image, "size":2097152, "features":self.features,
            "mirroring":{"mode":"snapshot","state":"enabled","primary":self.primary}})
        .to_string()
    }

    fn metadata(&self) -> String {
        if self.metadata.is_empty() {
            String::new()
        } else {
            json!(self.metadata).to_string()
        }
    }

    fn mappings(&self, device: &str) -> String {
        if !self.mapped {
            return "[]".into();
        }
        json!([{"pool":"incus","namespace":"arca-workspaces","name":self.image,
            "snap":"-", "device":device}])
        .to_string()
    }
}

#[derive(Clone)]
struct RbdHost(Arc<Mutex<RbdImage>>);

impl arca_storage::CommandRunner for RbdHost {
    fn run(
        &self,
        program: &str,
        args: &[&str],
    ) -> Result<arca_storage::CommandOutput, StorageError> {
        assert_eq!(program, "rbd");
        let args = args
            .strip_prefix(&["--cluster", "ceph", "--id", "arca-workspaces"])
            .unwrap();
        let mut disk = self.0.lock().unwrap();
        let image = disk.image.clone();
        let stdout = match args
            .strip_prefix(&["--pool", "incus", "--namespace", "arca-workspaces"])
            .unwrap_or(args)
        {
            ["info", id, "--format", "json"] if *id == image => disk.info(),
            ["image-meta", "list", id, "--format", "json"] if *id == image => disk.metadata(),
            ["image-meta", "set", id, "arca.owner", "arca-storage"]
                if *id == image && disk.primary =>
            {
                disk.metadata
                    .insert("arca.owner".into(), json!("arca-storage"));
                disk.mutations.push("stamp");
                String::new()
            }
            ["device", "list", "--format", "json"] => disk.mappings(DEVICE),
            ["mirror", "image", "promote", id] if *id == image => {
                disk.primary = true;
                disk.mutations.push("promote");
                String::new()
            }
            ["map", id] if *id == image && disk.primary => {
                disk.mapped = true;
                disk.mutations.push("map");
                DEVICE.into()
            }
            ["unmap", DEVICE] if disk.mapped => {
                disk.mapped = false;
                disk.mutations.push("unmap");
                String::new()
            }
            ["mirror", "image", "demote", id] if *id == image && !disk.mapped => {
                disk.primary = false;
                disk.mutations.push("demote");
                String::new()
            }
            _ => panic!("unexpected storage command {args:?}"),
        };
        Ok(arca_storage::CommandOutput {
            status_code: 0,
            stdout,
            stderr: String::new(),
        })
    }
}

struct DeviceHelper {
    host: RbdHost,
    settings: arca_fc_helper::Settings,
    mapped_path: &'static str,
    servers: Mutex<Vec<JoinHandle<()>>>,
}

impl Helper for DeviceHelper {
    fn run(&self, cmd: &Command) -> Result<String, LaunchError> {
        panic!("unexpected helper command {cmd:?}");
    }

    fn launch_external(
        &self,
        cmd: WorkspaceCommand,
    ) -> Result<String, arca_fc_helper::workspace::ExternalLaunchError<LaunchError>> {
        use arca_fc_helper::workspace::{ExternalLaunchError, boot_device_fixture};
        let disk = self.host.0.lock().unwrap();
        let answer = boot_device_fixture(
            &self.settings,
            cmd,
            &disk.mappings(self.mapped_path),
            |args| {
                assert!(args.contains(&disk.image.as_str()));
                match args {
                    ["image-meta", "list", ..] => Ok(disk.metadata()),
                    ["info", ..] => Ok(disk.info()),
                    _ => panic!("unexpected helper command {args:?}"),
                }
            },
            |path| match path.to_str() {
                Some(DEVICE) => Ok(7),
                Some("/dev/rbd8") => Ok(8),
                _ => panic!("unexpected block device {path:?}"),
            },
        )
        .map_err(|error| match error {
            ExternalLaunchError::Refused(reason) => {
                ExternalLaunchError::Refused(LaunchError(reason))
            }
            ExternalLaunchError::Failed(reason) => ExternalLaunchError::Failed(LaunchError(reason)),
        })?;
        let value: Value = serde_json::from_str(&answer).unwrap();
        let root = Path::new(value["root"].as_str().unwrap());
        self.servers.lock().unwrap().extend([
            firecracker_socket(
                root,
                boot_calls(&workspace_tap(ID), true),
                Events::default(),
            ),
            guest_socket(root, agent_requests(), Events::default(), || {}),
        ]);
        Ok(answer)
    }
}

#[tokio::test]
async fn ceph_takeover_checks_provenance_before_claiming_the_mapped_disk() {
    use arca_storage::{CephRbdBackend, CephRbdConfig};
    for (owner, exclusive_lock, imported, mapped_path) in [
        (None, true, false, DEVICE),
        (Some("arca-storage"), true, false, DEVICE),
        (None, false, false, DEVICE),
        (None, true, true, DEVICE),
        (Some("other"), true, false, DEVICE),
        (Some("arca-storage"), true, false, "/dev/rbd8"),
    ] {
        let dir = TestDir::new();
        let witness = Witness::new(&dir.0);
        let node = SecretKey::from_bytes(&[4; 32]).public();
        let lease = witness.claim(node, 0, None, 10_000);
        let clock = Arc::new(FakeClock::default());
        clock.set(lease.issued_at_ms);
        let mut disk = RbdImage {
            image: format!("ws-{ID}"),
            features: vec!["layering"],
            metadata: Default::default(),
            primary: false,
            mapped: false,
            mutations: Vec::new(),
        };
        if exclusive_lock {
            disk.features.push("exclusive-lock");
        }
        if let Some(owner) = owner {
            disk.metadata.insert("arca.owner".into(), json!(owner));
        }
        if imported {
            disk.metadata
                .insert("arca.workspace-import".into(), json!("snapshot"));
        }
        let host = RbdHost(Arc::new(Mutex::new(disk)));
        let storage = CephRbdBackend::new(
            CephRbdConfig {
                mirror_interval: Some("1m".into()),
                ..Default::default()
            },
            witness.storage(node, clock, Events::default()).authority,
            Arc::new(host.clone()),
        )
        .unwrap();
        let helper = Arc::new(DeviceHelper {
            host: host.clone(),
            settings: arca_fc_helper::Settings {
                firecracker: "fc".into(),
                jailer: "jailer".into(),
                jails: dir.0.join("j"),
                store: dir.0.join("store"),
                images: dir.0.join("images"),
                uid_base: 1000,
                gid: 1000,
                workspace_storage: Default::default(),
                vm_import_max_bytes: None,
                gpu_services: false,
            },
            mapped_path,
            servers: Default::default(),
        });
        let mut plan = plan(lease, None);
        plan.snapshot_key = None;
        let net = plan.network.clone();
        let result = tokio::task::spawn_blocking({
            let helper = helper.clone();
            move || execute_takeover(&storage, helper.as_ref(), plan)
        })
        .await
        .unwrap();
        let marker = helper.settings.jails.join("arca-workspace-disks").join(ID);
        let jail = helper
            .settings
            .jail(&format!("ws-{}", ID.trim_start_matches("svc_")));
        let servers = std::mem::take(&mut *helper.servers.lock().unwrap());
        for server in servers {
            server.await.unwrap();
        }
        let mut disk = host.0.lock().unwrap();
        if !exclusive_lock || imported || owner == Some("other") {
            assert!(
                matches!(result, Err(TakeoverError::Storage(_))),
                "{result:?}"
            );
            assert!(disk.mutations.is_empty());
            assert!(!disk.primary && !disk.mapped);
            // A direct BootDevice on an already mapped legacy disk must refuse independently.
            disk.mapped = true;
            drop(disk);
            let error = helper
                .launch_external(WorkspaceCommand::BootDevice {
                    id: ID.into(),
                    kernel: "kernel".into(),
                    rootfs: "workspace.ext4".into(),
                    device: DEVICE.into(),
                    network: net,
                })
                .unwrap_err();
            assert!(
                matches!(error, arca_fc_helper::workspace::ExternalLaunchError::Refused(why)
                if why.0.contains("lacks backend provenance"))
            );
        } else if mapped_path != DEVICE {
            assert!(
                matches!(result, Err(TakeoverError::Launch(ref why)) if why.0.contains("different RBD disk"))
            );
            assert_eq!(disk.mutations, ["promote", "map", "unmap", "demote"]);
            assert!(!disk.primary && !disk.mapped);
        } else {
            assert_eq!(result.unwrap().root, jail.join("root"));
            assert!(disk.mapped && disk.primary);
            assert_eq!(disk.metadata["arca.owner"], "arca-storage");
            assert_eq!(disk.mutations.contains(&"stamp"), owner.is_none());
            assert_eq!(fs::read(marker).unwrap(), b"backend");
            continue;
        }
        assert!(!marker.exists() && !jail.exists());
    }
}
