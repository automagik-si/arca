#![forbid(unsafe_code)]
#![allow(dead_code)]

use arca_fc_migrate::transport::{MigrateFrame, MigrationStream, TransportError};
use arca_storage::{
    NodeId, ReplicationHealth, SignedLease, StorageBackend, StorageError, VolumeHandle, VolumeId,
    VolumeSpec,
};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

pub mod proofs;

pub const TIMEOUT: Duration = Duration::from_secs(15);

pub struct FinalAckStream<S> {
    inner: Option<S>,
    drop_on: Option<MigrateFrame>,
    drop_after_recv: Option<MigrateFrame>,
}

impl<S> FinalAckStream<S> {
    pub fn new(inner: S, drop_on: Option<MigrateFrame>) -> Self {
        Self {
            inner: Some(inner),
            drop_on,
            drop_after_recv: None,
        }
    }

    pub fn drop_after_recv(mut self, frame: MigrateFrame) -> Self {
        self.drop_after_recv = Some(frame);
        self
    }
}

impl<S: MigrationStream> MigrationStream for FinalAckStream<S> {
    async fn send(&mut self, frame: MigrateFrame) -> Result<(), TransportError> {
        if self.drop_on.as_ref() == Some(&frame) {
            self.inner.take();
        }
        let inner = self
            .inner
            .as_mut()
            .ok_or(std::io::ErrorKind::BrokenPipe)
            .map_err(std::io::Error::from)?;
        inner.send(frame).await
    }

    async fn recv(&mut self) -> Result<MigrateFrame, TransportError> {
        let inner = self
            .inner
            .as_mut()
            .ok_or(std::io::ErrorKind::BrokenPipe)
            .map_err(std::io::Error::from)?;
        let frame = inner.recv().await?;
        if self.drop_after_recv.as_ref() == Some(&frame) {
            self.inner.take();
        }
        Ok(frame)
    }
}
pub struct Temp(pub PathBuf);

impl Temp {
    pub fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "m488-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("{e}"),
            }
        }
    }

    pub fn file(&self, name: &str) -> fs::File {
        fs::OpenOptions::new()
            .mode(0o600)
            .create_new(true)
            .write(true)
            .read(true)
            .open(self.0.join(name))
            .unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn lease(holder: &str) -> SignedLease {
    SignedLease {
        cluster_id: "cluster".into(),
        resource_id: "workspace".into(),
        epoch: 1,
        holder_node_id: holder.into(),
        fence_target_node_id: None,
        issued_at_ms: 0,
        ttl_ms: 10_000,
        witness_node_id: "witness".into(),
        witness_sig: String::new(),
    }
}

#[derive(Default)]
pub struct Ownership {
    pub primary: Option<&'static str>,
    pub target_attaches: usize,
    pub target_demotes: usize,
}

pub struct Storage {
    pub owner: Arc<Mutex<Ownership>>,
    pub side: &'static str,
    pub dev: &'static str,
}

impl StorageBackend for Storage {
    fn attach_primary(&self, _: &VolumeId, lease: &SignedLease) -> Result<PathBuf, StorageError> {
        assert_eq!(lease.holder_node_id, self.side);
        let mut state = self.owner.lock().unwrap();
        assert!(
            state.primary.is_none_or(|current| current == self.side),
            "dual-primary"
        );
        state.primary = Some(self.side);
        if self.side == "target" {
            state.target_attaches += 1;
        }
        Ok(self.dev.into())
    }

    fn demote_secondary(&self, _: &VolumeId) -> Result<(), StorageError> {
        let mut state = self.owner.lock().unwrap();
        assert!(state.primary.is_none_or(|current| current == self.side));
        state.primary = None;
        if self.side == "target" {
            state.target_demotes += 1;
        }
        Ok(())
    }

    fn create_volume(&self, _: &VolumeId, _: &VolumeSpec) -> Result<VolumeHandle, StorageError> {
        unreachable!()
    }
    fn fence_peer(&self, _: &VolumeId, _: &NodeId, _: &SignedLease) -> Result<(), StorageError> {
        unreachable!()
    }
    fn snapshot_create(&self, _: &VolumeId, _: &str) -> Result<(), StorageError> {
        unreachable!()
    }
    fn sync_status(&self, _: &VolumeId) -> Result<ReplicationHealth, StorageError> {
        unreachable!()
    }
}

pub async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (dial, accept) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let a = dial.unwrap();
    let b = accept.unwrap().0;
    a.set_nodelay(true).unwrap();
    b.set_nodelay(true).unwrap();
    (a, b)
}

pub struct Traffic {
    pub route: Arc<AtomicUsize>,
    pub retries: Arc<AtomicUsize>,
    address: std::net::SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn http(socket: &mut TcpStream) -> std::io::Result<()> {
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
}

pub async fn read_header<R: AsyncReadExt + Unpin>(socket: &mut R) -> std::io::Result<Vec<u8>> {
    let mut header = Vec::new();
    while header.len() < 8192 {
        header.push(socket.read_u8().await?);
        if header.ends_with(b"\r\n\r\n") {
            return Ok(header);
        }
    }
    Err(std::io::ErrorKind::InvalidData.into())
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

impl Traffic {
    /// Route 1 serves on source, 2 on target, 0 makes the proxy retry.
    pub async fn start() -> Self {
        let route = Arc::new(AtomicUsize::new(1));
        let retries = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        let mut upstreams = Vec::new();
        for id in 1..=2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            upstreams.push(listener.local_addr().unwrap());
            let route = route.clone();
            tasks.push(tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    if read_header(&mut socket).await.is_ok() && route.load(Ordering::Acquire) == id
                    {
                        let _ = socket.write_all(OK).await;
                    }
                }
            }));
        }

        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = proxy.local_addr().unwrap();
        let selected = route.clone();
        let retry_count = retries.clone();
        tasks.push(tokio::spawn(async move {
            while let Ok((mut downstream, _)) = proxy.accept().await {
                let selected = selected.clone();
                let retry_count = retry_count.clone();
                let upstreams = upstreams.clone();
                tokio::spawn(async move {
                    if read_header(&mut downstream).await.is_err() {
                        return;
                    }
                    let result = tokio::time::timeout(TIMEOUT, async {
                        loop {
                            for address in &upstreams {
                                if let Ok(mut upstream) = TcpStream::connect(address).await
                                    && http(&mut upstream).await.is_ok()
                                {
                                    let mut body = Vec::new();
                                    if upstream.read_to_end(&mut body).await.is_ok() && body == OK {
                                        return body;
                                    }
                                }
                            }
                            retry_count.fetch_add(1, Ordering::Release);
                            // Observe the application route on each retry iteration.
                            let _ = selected.load(Ordering::Acquire);
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    })
                    .await;
                    let response = result
                        .as_deref()
                        .unwrap_or(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                    let _ = downstream.write_all(response).await;
                });
            }
        }));
        Self {
            route,
            retries,
            address,
            tasks,
        }
    }

    pub async fn request(&self) {
        let mut client = TcpStream::connect(self.address).await.unwrap();
        http(&mut client).await.unwrap();
        let mut body = Vec::new();
        tokio::time::timeout(TIMEOUT, client.read_to_end(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, OK);
    }

    pub async fn across_cutover(&self) {
        self.request().await;
        while self.retries.load(Ordering::Acquire) == 0 && self.route.load(Ordering::Acquire) == 1 {
            self.request().await;
            tokio::task::yield_now().await;
        }
        for _ in 0..16 {
            self.request().await;
        }
    }
}

impl Drop for Traffic {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[cfg(feature = "link")]
pub async fn migration_pair(
    temp: &Temp,
    handler: arca_link::ConnectionHandler,
) -> (arca_link::Link, arca_link::Link) {
    use arca_fc_migrate::transport::MIGRATE_ALPN;
    use arca_link::{Config, Handler, Link, Network, PairLink, State};
    use iroh::EndpointAddr;
    use iroh_tickets::endpoint::EndpointTicket;

    let destination = State::new(temp.0.join("dst-link")).unwrap();
    let target = Link::start_with_protocols(
        destination.clone(),
        Config {
            name: Some("target".into()),
            ..Config::default()
        },
        Network::local(),
        [(MIGRATE_ALPN, Handler::Connection(handler))],
    )
    .await
    .unwrap();
    let source = Link::start(
        State::new(temp.0.join("src-link")).unwrap(),
        Config {
            name: Some("source".into()),
            ..Config::default()
        },
        Network::local(),
    )
    .await
    .unwrap();
    let addr = EndpointAddr::new(target.endpoint().id())
        .with_ip_addr(target.endpoint().bound_sockets()[0]);
    let mut invite = destination.pair(10).unwrap().link;
    invite.truncate(invite.find("&t=").unwrap() + 3);
    invite.push_str(&EndpointTicket::new(addr).to_string());
    source
        .join(&PairLink::parse(&invite).unwrap())
        .await
        .unwrap();
    (source, target)
}
