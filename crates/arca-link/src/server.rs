use crate::{
    Config, Error, FORWARDED_STREAM_LIMIT, PAIR_ALPN, PEERS_ALPN, PairLink, Peer, Result, State,
    Status,
    guard::{Guard, Slot},
    mesh,
    pairing::{self, Request, Response, read_line, write_line},
    path::{self, Hints, Prefer},
    runtime,
    state::{Removed, RunningEndpoint},
};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode,
    endpoint::{
        AfterHandshakeOutcome, BeforeConnectOutcome, BindOpts, Connection, EndpointHooks, Incoming,
        RecvStream, SendStream, WeakConnectionHandle, presets,
    },
};
use iroh_tickets::endpoint::EndpointTicket;
use std::{
    collections::BTreeMap,
    fs::File,
    future::Future,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{UnixListener, UnixStream},
    sync::{Notify, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, MissedTickBehavior, timeout, timeout_at},
};

/// Production uses N0 discovery and relays; tests can bind only a local direct socket.
#[derive(Default)]
pub enum Network {
    #[default]
    N0,
    Direct(SocketAddr),
    /// A caller-provided transport configuration. Link still owns identity, ALPNs and admission.
    Configured(Box<iroh::endpoint::Builder>),
}
impl Network {
    pub fn local() -> Self {
        Self::Direct((Ipv4Addr::LOCALHOST, 0).into())
    }

    pub fn configured(builder: iroh::endpoint::Builder) -> Self {
        Self::Configured(Box::new(builder))
    }
}

type Connections = Arc<ConnectionState>;
type PairedPeers = BTreeMap<EndpointId, Peer>;

#[derive(Default)]
struct ConnectionState {
    live: Mutex<BTreeMap<usize, WeakConnectionHandle>>,
    peers: watch::Sender<Arc<PairedPeers>>,
    membership_readable: AtomicBool,
    seen: Mutex<BTreeMap<String, u64>>,
    refresh: Mutex<()>,
}

/// Handles one stream after Link admission, with the authenticated peer identity.
pub type StreamHandler = Arc<
    dyn Fn(EndpointId, SendStream, RecvStream) -> Pin<Box<dyn Future<Output = Result<()>> + Send>>
        + Send
        + Sync,
>;
pub type ConnectionHandler =
    Arc<dyn Fn(Connection) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync>;

#[derive(Clone)]
pub enum Handler {
    Stream(StreamHandler),
    Connection(ConnectionHandler),
}

type Protocols = Arc<BTreeMap<&'static [u8], Handler>>;

struct Admission {
    connections: Connections,
    named: Hints,
}

impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admission").finish_non_exhaustive()
    }
}

impl Admission {
    fn paired(&self, id: EndpointId) -> bool {
        self.connections.membership_readable.load(Ordering::Acquire)
            && self.connections.peers.borrow().contains_key(&id)
    }
}

impl EndpointHooks for Admission {
    async fn before_connect(&self, addr: &EndpointAddr, alpn: &[u8]) -> BeforeConnectOutcome {
        if alpn == PAIR_ALPN || self.paired(addr.id) {
            BeforeConnectOutcome::Accept
        } else {
            BeforeConnectOutcome::Reject
        }
    }

    async fn after_handshake(&self, connection: &Connection) -> AfterHandshakeOutcome {
        // iroh 1.6.0 hooks.rs:93-95: hole punching may disclose direct addresses before
        // authentication. Admission gates protocol sessions.
        if connection.alpn() != PAIR_ALPN {
            let mut live = self.connections.live.lock().expect("connections lock");
            if !self.paired(connection.remote_id()) {
                return AfterHandshakeOutcome::Reject {
                    error_code: 1u32.into(),
                    reason: b"not paired".to_vec(),
                };
            }
            live.insert(connection.stable_id(), connection.weak_handle());
            self.connections
                .seen
                .lock()
                .expect("seen lock")
                .insert(connection.remote_id().to_string(), crate::now_ms());
            self.named.track(connection);
        }
        AfterHandshakeOutcome::Accept
    }
}

pub struct Link {
    endpoint: Endpoint,
    state: State,
    name: String,
    named: Hints,
    stop: watch::Sender<bool>,
    refresh: Arc<Notify>,
    connections: Connections,
    task: Option<JoinHandle<()>>,
}

impl Link {
    pub async fn start(state: State, config: Config, network: Network) -> Result<Self> {
        Self::start_with_handler(state, config, network, None).await
    }

    pub async fn start_with_handler(
        state: State,
        config: Config,
        network: Network,
        protocol: Option<(&'static [u8], StreamHandler)>,
    ) -> Result<Self> {
        Self::start_with_protocols(
            state,
            config,
            network,
            protocol
                .into_iter()
                .map(|(alpn, handler)| (alpn, Handler::Stream(handler))),
        )
        .await
    }

    pub async fn start_with_protocols(
        state: State,
        config: Config,
        network: Network,
        protocols: impl IntoIterator<Item = (&'static [u8], Handler)>,
    ) -> Result<Self> {
        config.check()?;
        let mut handlers = BTreeMap::new();
        for (alpn, handler) in protocols {
            if alpn.is_empty()
                || alpn.len() > 255
                || [PAIR_ALPN, PEERS_ALPN].contains(&alpn)
                || config.forward.keys().any(|key| key.as_bytes() == alpn)
                || handlers.insert(alpn, handler).is_some()
            {
                return Err(Error::Config("invalid or duplicate in-process ALPN"));
            }
        }
        let protocols = Arc::new(handlers);
        let lock = state.hold_serve()?;
        let cleanup = Cleanup {
            state: state.clone(),
            _lock: lock,
        };
        state.delete("status.json")?;
        let key = state.secret()?;
        let mut alpns = vec![PAIR_ALPN.to_vec(), PEERS_ALPN.to_vec()];
        alpns.extend(config.forward.keys().map(|a| a.as_bytes().to_vec()));
        alpns.extend(protocols.keys().map(|alpn| alpn.to_vec()));
        let named = Hints::new(&config);
        let mut builder = match (network, config.port) {
            (Network::N0, None) => Endpoint::builder(presets::N0),
            (Network::N0, Some(port)) => {
                // A fixed port on every address, as the default binds one random port on v4 and v6.
                let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
                runtime(
                    runtime(
                        Endpoint::builder(presets::N0)
                            .clear_ip_transports()
                            .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))),
                    )?
                    .bind_addr_with_opts(v6, BindOpts::default().set_is_required(false)),
                )?
            }
            (Network::Direct(addr), port) => runtime(
                Endpoint::builder(presets::Minimal)
                    .relay_mode(RelayMode::Disabled)
                    .clear_ip_transports()
                    .bind_addr(SocketAddr::new(addr.ip(), port.unwrap_or(addr.port()))),
            )?,
            (Network::Configured(builder), None) => *builder,
            (Network::Configured(_), Some(_)) => {
                return Err(Error::Config("custom link network owns its listen port"));
            }
        };
        let connections = Connections::default();
        let admission = protocols
            .values()
            .any(|handler| matches!(handler, Handler::Connection(_)));
        if admission {
            sweep(&state, &connections);
            builder = builder.hooks(Admission {
                connections: connections.clone(),
                named: named.clone(),
            });
        }
        if !named.is_empty() {
            builder = builder.path_selector(Arc::new(Prefer(named.all())));
        }
        let endpoint =
            builder
                .secret_key(key)
                .alpns(alpns)
                .bind()
                .await
                .map_err(|_| match config.port {
                    Some(port) => Error::Port(port),
                    None => Error::Runtime("link operation failed"),
                })?;
        let name = config
            .name
            .clone()
            .unwrap_or_else(|| endpoint.id().to_string()[..10].to_string());
        let socket_path = state.dir.join(".link-control.sock");
        state.delete(".link-control.sock")?;
        let listener = runtime(UnixListener::bind(&socket_path))?;
        use std::os::unix::fs::PermissionsExt;
        runtime(std::fs::set_permissions(
            &socket_path,
            std::fs::Permissions::from_mode(0o600),
        ))?;
        publish(&state, &endpoint, &name)?;
        let (stop, receiver) = watch::channel(false);
        let refresh = Arc::new(Notify::new());
        let task = tokio::spawn(run(
            endpoint.clone(),
            state.clone(),
            name.clone(),
            config,
            named.clone(),
            listener,
            receiver,
            refresh.clone(),
            cleanup,
            protocols,
            connections.clone(),
            admission,
        ));
        Ok(Self {
            endpoint,
            state,
            name,
            named,
            stop,
            refresh,
            connections,
            task: Some(task),
        })
    }

    /// Open a connection to a paired peer by name.
    pub async fn connect(&self, peer: &str, alpn: &[u8]) -> Result<Connection> {
        let addr = self.named.dial(peer, self.state.peer_addr(peer)?);
        let connection = runtime(self.endpoint.connect(addr, alpn).await)?;
        self.named.track(&connection);
        Ok(connection)
    }
    /// The path each paired peer is reached on now, by peer name.
    pub fn paths(&self) -> std::collections::BTreeMap<String, crate::PathNow> {
        let peers = self.state.peers().unwrap_or_default();
        path::now(&peers, &self.named)
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }
    /// A cached snapshot of paired identities and their address hints.
    pub fn paired_peers(&self) -> watch::Receiver<Arc<PairedPeers>> {
        self.connections.peers.subscribe()
    }
    pub async fn join(&self, link: &PairLink) -> Result<Peer> {
        let peer = pairing::join(&self.endpoint, &self.state, &self.name, link).await?;
        swept(&self.state, &self.connections).await;
        self.refresh.notify_one();
        Ok(peer)
    }
    /// Exchange full membership snapshots; unreachable members never fail a sync.
    pub async fn sync_peers(&self) -> Result<()> {
        self.sync_peers_within(mesh::EXCHANGE_TIMEOUT).await
    }
    /// Like [`Self::sync_peers`], bounding each per-peer exchange by `peer_timeout`.
    pub async fn sync_peers_within(&self, peer_timeout: Duration) -> Result<()> {
        mesh::sync_within(&self.endpoint, &self.state, &self.named, peer_timeout).await?;
        swept(&self.state, &self.connections).await;
        self.refresh.notify_one();
        Ok(())
    }
    /// Reload membership and revoke removed connections immediately. It waits for the files on the calling thread.
    pub fn refresh_peers(&self) {
        sweep(&self.state, &self.connections);
        self.refresh.notify_one();
    }
    pub async fn stopped(&mut self) {
        if let Some(task) = self.task.as_mut() {
            let _ = task.await;
        }
        self.task = None;
    }
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}
impl Drop for Link {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

struct Cleanup {
    state: State,
    _lock: File,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = self.state.delete("status.json");
        let _ = self.state.delete("paths.json");
        let _ = self.state.delete(".link-control.sock");
    }
}
fn publish(state: &State, endpoint: &Endpoint, name: &str) -> Result<()> {
    let mut addr = endpoint.addr();
    // A local-only endpoint deliberately binds a loopback address. Discovery
    // can omit it, but a pairing client on the same machine needs that address.
    for socket in endpoint
        .bound_sockets()
        .into_iter()
        .filter(|socket| socket.ip().is_loopback())
    {
        addr = addr.with_ip_addr(socket);
    }
    state.write(
        "status.json",
        &RunningEndpoint {
            status: Status {
                pid: std::process::id(),
                id: endpoint.id().to_string(),
                name: name.to_string(),
            },
            ticket: EndpointTicket::new(addr).to_string(),
        },
    )
}

#[allow(clippy::too_many_arguments)]
async fn run(
    endpoint: Endpoint,
    state: State,
    name: String,
    config: Config,
    named: Hints,
    listener: UnixListener,
    mut stop: watch::Receiver<bool>,
    refresh: Arc<Notify>,
    cleanup: Cleanup,
    protocols: Protocols,
    connections: Connections,
    admission: bool,
) {
    let guard = Guard::default();
    let mut tasks = JoinSet::new();
    let mut poll = tokio::time::interval(Duration::from_secs(2));
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut periodic = tokio::time::interval_at(
        Instant::now() + Duration::from_secs(30),
        Duration::from_secs(30),
    );
    let mut syncing = JoinSet::new();
    let mut looking = JoinSet::new();
    let mut needs_sync = true;
    let snapshot = state.blocking(State::snapshot).await;
    let mut last_removed = snapshot.ok().map(|s| s.removed);
    loop {
        if needs_sync && syncing.is_empty() {
            needs_sync = false;
            let (endpoint, state, refresh) = (endpoint.clone(), state.clone(), refresh.clone());
            let (connections, named) = (connections.clone(), named.clone());
            syncing.spawn(async move {
                let changed = matches!(mesh::sync(&endpoint, &state, &named).await, Ok(true));
                swept(&state, &connections).await;
                if changed {
                    refresh.notify_one();
                }
            });
        }
        tokio::select! {
            _ = stop.changed() => break,
            // Whoever notifies has swept: a new peer can be dialled only once a sweep let it in.
            _ = refresh.notified() => needs_sync = true,
            _ = periodic.tick() => needs_sync = true,
            _ = syncing.join_next(), if !syncing.is_empty() => {},
            _ = poll.tick(), if looking.is_empty() => {
                let (endpoint, state, name) = (endpoint.clone(), state.clone(), name.clone());
                let (connections, named) = (connections.clone(), named.clone());
                looking.spawn(async move {
                    let look = move |state: &State| look(&endpoint, state, &name, &named, &connections);
                    state.blocking(look).await
                });
            },
            Some(looked) = looking.join_next(), if !looking.is_empty() => {
                let Ok(Ok(removed)) = looked else { break };
                if removed != last_removed { last_removed = removed; needs_sync = true; }
            },
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                // No slot is consumed until QUIC has validated the source address.
                if !incoming.remote_addr_validated() { let _ = incoming.retry(); continue; }
                let Some(slot) = guard.take(incoming.remote_addr()) else { incoming.refuse(); continue; };
                let deadline = Instant::now() + Duration::from_secs(10);
                tasks.spawn(handle(incoming, slot, state.clone(), endpoint.id().to_string(), config.clone(), named.clone(), connections.clone(), refresh.clone(), deadline, protocols.clone(), admission));
            },
            client = listener.accept() => {
                if let Ok((client, _)) = client {
                    let (endpoint, state, name) = (endpoint.clone(), state.clone(), name.clone());
                    let (connections, refresh, named) = (connections.clone(), refresh.clone(), named.clone());
                    tasks.spawn(async move { let _ = control(client, endpoint, state, name, named, connections, refresh).await; });
                }
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
        }
    }
    looking.abort_all();
    while looking.join_next().await.is_some() {}
    syncing.abort_all();
    while syncing.join_next().await.is_some() {}
    endpoint.close().await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    // An aborted task can leave work on the files behind. The cleanup takes its turn after it, and only then can
    // another link serve this directory.
    let clean = move |_: &State| {
        drop(cleanup);
        Ok(())
    };
    let _ = state.blocking(clean).await;
}

/// Applies what the files say now, and writes the running link's address and paths. Returns the removals on record.
fn look(
    endpoint: &Endpoint,
    state: &State,
    name: &str,
    named: &Hints,
    connections: &Connections,
) -> Result<Option<Vec<Removed>>> {
    sweep(state, connections);
    let removed = state.snapshot().ok().map(|s| s.removed);
    publish(state, endpoint, name)?;
    let peers = state.peers().unwrap_or_default();
    let _ = state.write("paths.json", &path::now(&peers, named));
    Ok(removed)
}

/// [`sweep`] for an async task.
async fn swept(state: &State, connections: &Connections) {
    let connections = connections.clone();
    let sweep = move |state: &State| {
        sweep(state, &connections);
        Ok(())
    };
    let _ = state.blocking(sweep).await;
}

fn sweep(state: &State, connections: &Connections) {
    // Serialize refreshes, but leave the connection lock free during disk I/O.
    let _refresh = connections.refresh.lock().expect("peer refresh lock");
    let seen = std::mem::take(&mut *connections.seen.lock().expect("seen lock"));
    if state.record_seen(&seen).is_err() {
        let mut queued = connections.seen.lock().expect("seen lock");
        for (id, at) in seen {
            queued.entry(id).or_insert(at);
        }
    }
    let peers = state.peers().ok().map(|peers| {
        peers
            .into_iter()
            .filter_map(|peer| Some((peer.id.parse().ok()?, peer)))
            .collect::<PairedPeers>()
    });
    let mut live = connections.live.lock().expect("connections lock");
    if let Some(peers) = &peers {
        connections.peers.send_if_modified(|current| {
            if current.as_ref() == peers {
                return false;
            }
            *current = Arc::new(peers.clone());
            true
        });
    }
    connections
        .membership_readable
        .store(peers.is_some(), Ordering::Release);
    live.retain(|_, weak| {
        let Some(connection) = weak.upgrade().filter(|c| c.close_reason().is_none()) else {
            return false;
        };
        if peers
            .as_ref()
            .is_some_and(|peers| !peers.contains_key(&connection.remote_id()))
        {
            connection.close(1u32.into(), b"not paired");
            return false;
        }
        true
    });
}

enum Session {
    Reply,
    Forward(std::path::PathBuf, SendStream, RecvStream),
    Protocol(ConnectionHandler),
}

#[allow(clippy::too_many_arguments)]
async fn handle(
    incoming: Incoming,
    mut slot: Slot,
    state: State,
    own_id: String,
    config: Config,
    named: Hints,
    connections: Connections,
    refresh: Arc<Notify>,
    deadline: Instant,
    protocols: Protocols,
    admission: bool,
) {
    let remote_addr = incoming.remote_addr();
    let Ok(accepting) = incoming.accept() else {
        return;
    };
    // Retain a close handle during TLS, but never read application data before authentication.
    let early = accepting.into_0rtt();
    let mut registered = None;
    let prepare = async {
        let connection = runtime(early.handshake_completed().await)?;
        let is_pair = connection.alpn() == PAIR_ALPN;
        if !is_pair && !admission {
            let id = connection.remote_id().to_string();
            if !state.blocking(move |state| state.admit(&id)).await? {
                connection.close(1u32.into(), b"not paired");
                return Err(Error::Runtime("not paired"));
            }
            let id = connection.stable_id();
            connections
                .live
                .lock()
                .expect("connections lock")
                .insert(id, connection.weak_handle());
            named.track(&connection);
            registered = Some(id);
        }
        if let Some(Handler::Connection(handler)) = protocols.get(connection.alpn()) {
            slot.trust();
            return Ok((connection, Session::Protocol(handler.clone())));
        }
        let (mut send, mut recv) = runtime(connection.accept_bi().await)?;
        if !is_pair {
            slot.trust();
        }
        if is_pair {
            let line = read_line(&mut recv).await?;
            let response = match serde_json::from_slice::<Request>(&line) {
                Ok(request) => {
                    let id = connection.remote_id();
                    let addr = EndpointAddr::from_parts(id, [remote_addr.into()]);
                    let ticket = EndpointTicket::new(addr).to_string();
                    state
                        .blocking(move |state| state.redeem(id, request, Some(ticket)))
                        .await?
                }
                Err(_) => Response::refused("invalid request"),
            };
            if response.ok {
                slot.trust();
                let id = connection.stable_id();
                connections
                    .live
                    .lock()
                    .expect("connections lock")
                    .insert(id, connection.weak_handle());
                registered = Some(id);
                swept(&state, &connections).await;
            }
            write_line(&mut send, &response).await?;
            runtime(send.finish())?;
            if response.ok {
                refresh.notify_one();
            }
            Ok((connection, Session::Reply))
        } else if connection.alpn() == PEERS_ALPN {
            if mesh::receive(&state, &own_id, &mut send, &mut recv).await? {
                swept(&state, &connections).await;
                refresh.notify_one();
            }
            Ok((connection, Session::Reply))
        } else if let Some(Handler::Stream(handler)) = protocols.get(connection.alpn()) {
            handler(connection.remote_id(), send, recv).await?;
            Ok((connection, Session::Reply))
        } else {
            let alpn = std::str::from_utf8(connection.alpn())
                .map_err(|_| Error::Runtime("invalid ALPN"))?;
            let path = config
                .forward
                .get(alpn)
                .cloned()
                .ok_or(Error::Runtime("unknown ALPN"))?;
            Ok((connection, Session::Forward(path, send, recv)))
        }
    };
    match timeout_at(deadline, prepare).await {
        Err(_) => early.close(1u32.into(), b"too slow"),
        Ok(Err(_)) => early.close(1u32.into(), b"link refused"),
        Ok(Ok((connection, Session::Reply))) => {
            // Keep the reply alive until acknowledged or the requester closes.
            let _ = timeout(Duration::from_secs(10), connection.closed()).await;
            connection.close(0u32.into(), b"done");
        }
        Ok(Ok((connection, Session::Protocol(handler)))) => {
            if handler(connection.clone()).await.is_ok() {
                connection.closed().await;
            } else {
                connection.close(1u32.into(), b"protocol refused");
            }
        }
        Ok(Ok((connection, Session::Forward(path, send, recv)))) => {
            let mut streams = JoinSet::new();
            streams.spawn(forward(path.clone(), send, recv));
            loop {
                tokio::select! {
                    _ = connection.closed() => break,
                    stream = connection.accept_bi(), if streams.len() < FORWARDED_STREAM_LIMIT => match stream {
                        Ok((send, recv)) => { streams.spawn(forward(path.clone(), send, recv)); },
                        Err(_) => break,
                    },
                    _ = streams.join_next(), if !streams.is_empty() => {},
                }
            }
            streams.abort_all();
            while streams.join_next().await.is_some() {}
        }
    }
    if let Some(id) = registered {
        connections
            .live
            .lock()
            .expect("connections lock")
            .remove(&id);
    }
}

async fn forward(
    path: std::path::PathBuf,
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
) {
    let Ok(socket) = UnixStream::connect(path).await else {
        return;
    };
    proxy(socket, send, recv).await;
}

async fn proxy(
    mut socket: UnixStream,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
) {
    let stopped = send.stopped();
    let (mut read, mut write) = socket.split();
    let upstream = async {
        let result = tokio::io::copy(&mut recv, &mut write).await;
        let _ = write.shutdown().await;
        result
    };
    let downstream = async {
        let result = tokio::io::copy(&mut read, &mut send).await;
        let _ = send.finish();
        result
    };
    // A peer can stop receiving while the forwarded service is idle. Drop the
    // Unix socket then, even when neither copy is doing a write that could fail.
    // A normal FIN acknowledgement still allows the reverse direction to finish.
    let cancelled = async {
        if matches!(stopped.await, Ok(None)) {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = async { let _ = tokio::try_join!(upstream, downstream); } => {},
        _ = cancelled => {},
    }
}

// A same-user local request lets the CLI reuse the running endpoint and its key.
async fn control(
    mut socket: UnixStream,
    endpoint: Endpoint,
    state: State,
    name: String,
    named: Hints,
    connections: Connections,
    refresh: Arc<Notify>,
) -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Dial {
        dial: String,
        #[serde(default = "default_dial_alpn")]
        alpn: String,
    }
    fn default_dial_alpn() -> String {
        "arca/mcp/1".into()
    }
    let operation = async {
        let text = read_line(&mut socket).await?;
        if let Ok(request) = serde_json::from_slice::<Dial>(&text) {
            let result: Result<_> = async {
                let alpn = request.alpn.as_str();
                if !matches!(
                    alpn,
                    "arca/mcp/1"
                        | "arca/http/1"
                        | "arca/vm-import/1"
                        | "arca/vm-export/1"
                        | "arca/fc-migrate/1"
                        | "arca/vm-move/1"
                ) {
                    return Err(Error::Config("unsupported dial ALPN"));
                }
                let addr = named.dial(&request.dial, state.peer_addr(&request.dial)?);
                let connection = runtime(endpoint.connect(addr, alpn.as_bytes()).await)?;
                named.track(&connection);
                let (send, recv) = runtime(connection.open_bi().await)?;
                Ok((connection, send, recv))
            }
            .await;
            return match result {
                Ok(stream) => {
                    write_line(&mut socket, &serde_json::json!({"ok": true})).await?;
                    Ok(Some(stream))
                }
                Err(error) => {
                    write_line(
                        &mut socket,
                        &serde_json::json!({"error": error.to_string()}),
                    )
                    .await?;
                    Ok(None)
                }
            };
        }
        let remove = serde_json::from_slice::<RemoveRequest>(&text).ok();
        let reply = if let Some(request) = remove {
            match state
                .blocking(move |state| state.remove(&request.remove))
                .await
            {
                Ok(count) => {
                    swept(&state, &connections).await;
                    refresh.notify_one();
                    serde_json::json!({"removed": count})
                }
                Err(_) => serde_json::json!({"error": "removal failed"}),
            }
        } else {
            let result = match std::str::from_utf8(&text)
                .ok()
                .and_then(|s| PairLink::parse(s).ok())
            {
                Some(link) => pairing::join(&endpoint, &state, &name, &link).await,
                None => Err(Error::InvalidLink),
            };
            match result {
                Ok(p) => {
                    swept(&state, &connections).await;
                    refresh.notify_one();
                    serde_json::json!({"id": p.id, "name": p.name})
                }
                Err(_) => serde_json::json!({"error": "pairing failed"}),
            }
        };
        write_line(&mut socket, &reply).await?;
        Ok(None)
    };
    if let Some((connection, send, recv)) =
        runtime(timeout(Duration::from_secs(12), operation).await)??
    {
        proxy(socket, send, recv).await;
        connection.close(0u32.into(), b"done");
    }
    Ok(())
}

/// Join through the existing node endpoint when `serve` holds the node lock.
pub async fn join_running(state: &State, text: &str) -> Result<Peer> {
    PairLink::parse(text)?;
    state.status()?;
    let operation = async {
        let mut socket = runtime(UnixStream::connect(state.dir.join(".link-control.sock")).await)?;
        runtime(socket.write_all(text.as_bytes()).await)?;
        runtime(socket.write_all(b"\n").await)?;
        let value: serde_json::Value =
            runtime(serde_json::from_slice(&read_line(&mut socket).await?))?;
        let (Some(id), Some(name)) = (value["id"].as_str(), value["name"].as_str()) else {
            return Err(Error::Runtime("pairing failed"));
        };
        state
            .peers()?
            .into_iter()
            .find(|p| p.id == id && p.name == name)
            .ok_or(Error::Runtime("paired peer is absent"))
    };
    runtime(timeout(Duration::from_secs(15), operation).await)?
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RemoveRequest {
    remove: String,
}

/// Remove through the running server so admission and existing streams change immediately.
pub async fn remove_running(state: &State, name: &str) -> Result<usize> {
    state.status()?;
    let operation = async {
        let mut socket = runtime(UnixStream::connect(state.dir.join(".link-control.sock")).await)?;
        write_line(
            &mut socket,
            &RemoveRequest {
                remove: name.to_string(),
            },
        )
        .await?;
        let value: serde_json::Value =
            runtime(serde_json::from_slice(&read_line(&mut socket).await?))?;
        value["removed"]
            .as_u64()
            .map(|n| n as usize)
            .ok_or(Error::Runtime("removal failed"))
    };
    runtime(timeout(Duration::from_secs(15), operation).await)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sweep_skips_read_errors_and_revokes_after_a_successful_read() {
        let client = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .bind()
            .await
            .unwrap();
        let id = client.id().to_string();
        let dir = std::env::temp_dir().join(format!("arca-sweep-{}", &id[..16]));
        let state = State::new(&dir).unwrap();
        let link = Link::start(state.clone(), Config::default(), Network::local())
            .await
            .unwrap();
        let connection = client
            .connect(
                EndpointAddr::new(link.endpoint().id())
                    .with_ip_addr(link.endpoint().bound_sockets()[0]),
                PAIR_ALPN,
            )
            .await
            .unwrap();
        let connections: Connections = Arc::default();
        connections
            .live
            .lock()
            .unwrap()
            .insert(connection.stable_id(), connection.weak_handle());
        std::fs::write(dir.join("peers.json"), b"{").unwrap();
        sweep(&state, &connections);
        assert!(
            connection.close_reason().is_none(),
            "a state read error must preserve connections"
        );
        state.write("peers.json", &Vec::<Peer>::new()).unwrap();
        sweep(&state, &connections);
        assert!(
            connection.close_reason().is_some(),
            "a readable empty peer list must revoke connections"
        );
        link.shutdown().await;
        client.close().await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}
