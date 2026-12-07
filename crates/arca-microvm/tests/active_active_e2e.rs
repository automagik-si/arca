//! Exercise the upstream plan with real HTTP sockets and already-running replica stand-ins.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::future::pending;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arca_microvm::active_active::{
    ActiveActiveBacking, ActiveActiveError, ActiveActiveNode, ActiveActivePoolSpec,
    CaddyUpstreamPlan, ReadOnlyRootfs, StatelessReplicaPlan, StatelessScratchSpec,
    WorkspaceStorageMode,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout, timeout_at};

const IDS: [&str; 3] = ["node-a", "node-b", "node-c"];
const DEADLINE: Duration = Duration::from_secs(8);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("arca-491-replicas-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn allocate(&self, plan: &StatelessReplicaPlan) -> PathBuf {
        let path = self.0.join(&plan.replica_id);
        std::fs::create_dir(&path).unwrap();
        let file = path.join("scratch");
        std::fs::write(&file, &plan.node_id).unwrap();
        file
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pool(addrs: [SocketAddr; 3]) -> ActiveActivePoolSpec {
    let backing = ActiveActiveBacking {
        database_url: "postgres://primary.example.test/app".into(),
        database_read_urls: IDS
            .iter()
            .map(|id| {
                (
                    id.to_string(),
                    format!("postgres://read-{id}.example.test/app"),
                )
            })
            .collect(),
        nats_url:
            "nats://node-a.example.test:4222,node-b.example.test:4222,node-c.example.test:4222"
                .into(),
        s3_endpoints: IDS
            .iter()
            .map(|id| (id.to_string(), format!("http://s3-{id}.example.test:3900")))
            .collect(),
    };
    ActiveActivePoolSpec {
        tenant_id: "tenant".into(),
        service_id: "app".into(),
        rootfs: ReadOnlyRootfs::new("workspace.ext4").unwrap(),
        kernel: "vmlinux".into(),
        vcpu: 2,
        mem_mib: 4096,
        scratch: StatelessScratchSpec {
            scratch_size_mib: 256,
            ephemeral_only: true,
        },
        desired_replicas: 3,
        min_healthy_replicas: 2,
        backing,
        nodes: IDS
            .into_iter()
            .zip(addrs)
            .rev()
            .map(|(node, replica_addr)| ActiveActiveNode {
                node_id: node.into(),
                replica_addr,
                healthy: true,
            })
            .collect(),
    }
}

fn live(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|id| id.to_string()).collect()
}

async fn get(socket: SocketAddr, path: &str) -> io::Result<String> {
    request(TcpStream::connect(socket).await?, path).await
}

async fn request(mut stream: TcpStream, path: &str) -> io::Result<String> {
    stream
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: replica.example.test\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    let mut data = String::new();
    stream.read_to_string(&mut data).await?;
    if !data.contains("\r\n\r\n") {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "upstream closed before its response",
        ));
    }
    Ok(data)
}

async fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    let mut line = String::new();
    reader.read_line(&mut first).await?;
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 || line == "\r\n" {
            break;
        }
    }
    first
        .strip_prefix("GET ")
        .and_then(|first| first.split_once(' '))
        .map(|(path, _)| path.to_owned())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "expected an HTTP GET"))
}

fn replica(
    listener: TcpListener,
    plan: &StatelessReplicaPlan,
    scratch: PathBuf,
    ready: Arc<Semaphore>,
    visited: mpsc::UnboundedSender<(String, String)>,
) -> JoinHandle<()> {
    let plan = Arc::new(plan.clone());
    tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                socket = listener.accept() => {
                    let mut socket = socket.unwrap().0;
                    let (plan, scratch, ready, visited) =
                        (Arc::clone(&plan), scratch.clone(), Arc::clone(&ready), visited.clone());
                    connections.spawn(async move {
                        let path = read_request(&mut socket).await.unwrap();
                        let node = &plan.node_id;
                        assert_eq!(plan.environment["DATABASE_READ_URL"], format!("postgres://read-{node}.example.test/app"));
                        assert_eq!(plan.environment["S3_ENDPOINT"], format!("http://s3-{node}.example.test:3900"));
                        assert_eq!(plan.environment["ARCA_ACTIVE_ACTIVE_NODE"], *node);
                        assert_eq!(plan.environment["ARCA_ACTIVE_ACTIVE_POOL"], "tenant/app");
                        assert_eq!(std::fs::read_to_string(scratch).unwrap(), *node);
                        visited.send((path.clone(), node.clone())).unwrap();
                        if path == "/concurrent" {
                            ready.acquire().await.unwrap().forget();
                        }
                        if path == "/crash" && node == "node-a" {
                            // This request has reached the local replica before its connection is lost.
                            pending::<()>().await;
                        }
                        socket.write_all(format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{node}",
                            node.len()
                        ).as_bytes()).await.unwrap();
                    });
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
            }
        }
    })
}

/// Test proxy for retryable GETs. Try the local address first, then rotate the peer
/// start point across requests. Use the plan's interval only after a failed sweep.
async fn route(plan: &CaddyUpstreamPlan, path: &str, has_local: bool, offset: usize) -> String {
    let deadline = Instant::now() + Duration::from_millis(plan.lb_try_duration_ms);
    let (local, peers) = plan.upstreams.split_at(usize::from(has_local));
    let peers = (0..peers.len()).map(|i| peers[(i + offset) % peers.len()]);
    let order: Vec<_> = local.iter().copied().chain(peers).collect();
    loop {
        for &addr in &order {
            let dial = deadline.min(Instant::now() + Duration::from_millis(plan.dial_timeout_ms));
            let Ok(Ok(stream)) = timeout_at(dial, TcpStream::connect(addr)).await else {
                continue;
            };
            let response = deadline
                .min(Instant::now() + Duration::from_millis(plan.response_header_timeout_ms));
            if let Ok(Ok(response)) = timeout_at(response, request(stream, path)).await {
                return response;
            }
        }
        if timeout_at(
            deadline,
            sleep(Duration::from_millis(plan.lb_try_interval_ms)),
        )
        .await
        .is_err()
        {
            return "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".into();
        }
    }
}

async fn proxy(plan: CaddyUpstreamPlan, has_local: bool) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let plan = Arc::new(plan);
    let task = tokio::spawn(async move {
        let next = AtomicUsize::new(0);
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                socket = listener.accept() => {
                    let mut socket = socket.unwrap().0;
                    let plan = Arc::clone(&plan);
                    let offset = next.fetch_add(1, Ordering::Relaxed);
                    connections.spawn(async move {
                        let path = read_request(&mut socket).await.unwrap();
                        let response = route(&plan, &path, has_local, offset).await;
                        socket.write_all(response.as_bytes()).await.unwrap();
                    });
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
            }
        }
    });
    (addr, task)
}

fn send(requests: &mut JoinSet<String>, proxy: SocketAddr, path: &'static str) {
    requests.spawn(async move { timeout(DEADLINE, get(proxy, path)).await.unwrap().unwrap() });
}

async fn all_ok(mut requests: JoinSet<String>) -> BTreeSet<String> {
    let mut responders = BTreeSet::new();
    while let Some(result) = requests.join_next().await {
        let response = result.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        responders.insert(response.split_once("\r\n\r\n").unwrap().1.to_owned());
    }
    responders
}

#[tokio::test]
async fn hot_peers_take_over_in_flight_requests_without_waiting_for_a_vm_boot() {
    let mut listeners = Vec::new();
    for _ in IDS {
        listeners.push(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    }
    let addrs = std::array::from_fn(|i| listeners[i].local_addr().unwrap());
    let rack = pool(addrs).pool_state().unwrap();
    let ready = Arc::new(Semaphore::new(0));
    let scratch = Scratch::new();
    let (out, mut visited) = mpsc::unbounded_channel();
    let mut replicas: Vec<_> = rack
        .replicas()
        .iter()
        .zip(listeners)
        .map(|(plan, listener)| {
            assert_eq!(plan.rootfs.path(), "workspace.ext4");
            replica(
                listener,
                plan,
                scratch.allocate(plan),
                Arc::clone(&ready),
                out.clone(),
            )
        })
        .collect();

    let mut proxies = Vec::new();
    for (node, address) in IDS.into_iter().zip(addrs) {
        let plan = rack.caddy_upstreams_for_node(node, &live(&IDS)).unwrap();
        assert_eq!(plan.upstreams[0], address);
        assert!(!plan.degraded);
        assert_eq!(
            (plan.lb_try_duration_ms, plan.lb_try_interval_ms),
            (3000, 100)
        );
        assert_eq!(
            (plan.dial_timeout_ms, plan.response_header_timeout_ms),
            (1_000, 3_000)
        );
        proxies.push(proxy(plan, true).await);
    }

    // Keep one request outstanding on each replica until all three are serving.
    let mut concurrent = JoinSet::new();
    for (addr, _) in &proxies {
        send(&mut concurrent, *addr, "/concurrent");
    }
    let mut first = BTreeSet::new();
    for _ in IDS {
        let (path, node) = timeout(DEADLINE, visited.recv()).await.unwrap().unwrap();
        assert_eq!(path, "/concurrent");
        first.insert(node);
    }
    assert_eq!(first, live(&IDS));
    ready.add_permits(3);
    assert_eq!(all_ok(concurrent).await, first);

    let mut burst = JoinSet::new();
    for _ in 0..24 {
        send(&mut burst, proxies[0].0, "/crash");
    }
    let (path, node) = timeout(DEADLINE, visited.recv()).await.unwrap().unwrap();
    assert_eq!((path.as_str(), node.as_str()), ("/crash", "node-a"));
    let failed = replicas.remove(0);
    failed.abort();
    assert!(failed.await.unwrap_err().is_cancelled());
    // Keep the proxy's original upstream list during the burst. The listener and in-flight
    // connections are gone, but no replacement replica is started and every retry finds a hot peer.
    assert_eq!(all_ok(burst).await, live(&IDS[1..]));

    let survivors = rack
        .caddy_upstreams_for_node("node-a", &live(&IDS[1..]))
        .unwrap();
    assert!(survivors.degraded);
    assert_eq!(survivors.upstreams, addrs[1..]);

    for (_, task) in proxies {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    for task in replicas {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
}

#[test]
fn rejects_shared_disks_and_routes_only_to_placed_replicas_above_the_floor() {
    use ActiveActiveError::*;

    let addrs = [7001, 7002, 7003].map(|port| SocketAddr::from(([192, 0, 2, 5], port)));
    let mut spec = pool(addrs);
    let storage = WorkspaceStorageMode::StatelessActiveActive(spec.scratch);
    for disk in ["/dev/rbd0", "/dev/drbd0", "/dev/disk/by-id/primary"] {
        assert_eq!(
            storage.validate_primary_disk(Some(Path::new(disk))),
            Err(SharedWritableDiskForbidden)
        );
    }
    assert!(storage.validate_primary_disk(None).is_ok());
    for scratch in [
        StatelessScratchSpec {
            scratch_size_mib: 0,
            ephemeral_only: true,
        },
        StatelessScratchSpec {
            scratch_size_mib: 65_537,
            ephemeral_only: true,
        },
        StatelessScratchSpec {
            scratch_size_mib: 256,
            ephemeral_only: false,
        },
    ] {
        assert_eq!(scratch.validate(), Err(InvalidScratch));
    }

    spec.desired_replicas = 2;
    spec.backing.database_read_urls.remove("node-b");
    let rack = spec.pool_state().unwrap();
    assert_eq!(
        rack.replicas()
            .iter()
            .map(|plan| plan.replica_id.as_str())
            .collect::<Vec<_>>(),
        ["aa-app-node-a", "aa-app-node-b"]
    );
    assert_eq!(
        rack.replicas()[1].environment["DATABASE_READ_URL"],
        spec.backing.database_url
    );
    assert_eq!(
        rack.caddy_upstreams_for_node("node-c", &live(&IDS[1..])),
        Err(InsufficientHealthyReplicas {
            required: 2,
            available: 1
        })
    );
    assert_eq!(
        rack.caddy_upstreams_for_node("node-b", &live(&IDS))
            .unwrap()
            .upstreams,
        [addrs[1], addrs[0]]
    );

    spec.nodes[0].replica_addr = "[::ffff:192.0.2.5]:7001".parse().unwrap();
    assert_eq!(spec.validate(), Err(DuplicateReplicaAddress));
    spec.nodes[0].replica_addr = addrs[2];
    spec.backing.nats_url = "nats://node-a.example.test:4222,\nnode-b.example.test:4222".into();
    assert_eq!(
        spec.validate(),
        Err(InvalidBackingUrl { field: "NATS_URL" })
    );
}
