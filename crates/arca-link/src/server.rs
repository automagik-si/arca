use crate::{
    Config, Error, FORWARDED_STREAM_LIMIT, PAIR_ALPN, PEERS_ALPN, PairLink, Peer, Result, State,
    Status,
    guard::{Guard, Slot},
    mesh,
    pairing::{self, Request, Response, read_line, write_line, write_line_bounded},
    path::{self, Hints, Prefer},
    runtime,
    state::{Removed, RunningEndpoint, Snapshot},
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

pub(crate) type Connections = Arc<ConnectionState>;
type PairedPeers = BTreeMap<EndpointId, Peer>;

/// The open connections and the membership they were admitted under.
///
/// Locks are taken in this order: the turn of [`State::blocking`], `refresh`, the lock on the files, `live`, `seen`.
#[derive(Default)]
pub(crate) struct ConnectionState {
    live: Mutex<BTreeMap<usize, WeakConnectionHandle>>,
    peers: watch::Sender<Arc<PairedPeers>>,
    membership_readable: AtomicBool,
    seen: Mutex<BTreeMap<String, u64>>,
    refresh: Mutex<()>,
}

impl ConnectionState {
    /// Puts a connection on record, so that a sweep closes it once its peer is removed.
    fn remember(&self, id: usize, connection: WeakConnectionHandle) {
        let mut live = self.live.lock().expect("connections lock");
        live.insert(id, connection);
    }

    /// Takes a connection that is over off the record.
    pub(crate) fn forget(&self, id: usize) {
        self.live.lock().expect("connections lock").remove(&id);
    }

    /// Admits a paired peer and puts its connection on record as one step. A sweep between the two would miss the
    /// connection, and a peer removed at that moment would stay connected. A connection that closed while the files were
    /// busy is refused, and leaves the peer's record as it is.
    fn admit(
        &self,
        state: &State,
        peer: &str,
        id: usize,
        connection: WeakConnectionHandle,
    ) -> Result<bool> {
        let _refresh = self.refresh.lock().expect("peer refresh lock");
        let paired = state.admit(peer, || is_open(&connection))?;
        if paired && is_open(&connection) {
            self.remember(id, connection);
        }
        Ok(paired)
    }
}

fn is_open(connection: &WeakConnectionHandle) -> bool {
    connection
        .upgrade()
        .is_some_and(|connection| connection.close_reason().is_none())
}

/// Admits a connection by what the files say now and puts it on record, whichever side opened it. The peer may have been
/// removed since it was dialled, and a sweep closes only the connections on record.
pub(crate) async fn admit(
    state: &State,
    connections: &Connections,
    connection: &Connection,
) -> Result<()> {
    let (id, weak) = (connection.stable_id(), connection.weak_handle());
    let (peer, connections) = (connection.remote_id().to_string(), connections.clone());
    let admit = move |state: &State| connections.admit(state, &peer, id, weak);
    if !state.blocking(admit).await? {
        connection.close(1u32.into(), b"not paired");
        return Err(Error::Runtime("not paired"));
    }
    Ok(())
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
        let name = peer.to_string();
        let addr = self
            .state
            .blocking(move |state| state.peer_addr(&name))
            .await?;
        let addr = self.named.dial(peer, addr);
        let connection = runtime(self.endpoint.connect(addr, alpn).await)?;
        admit(&self.state, &self.connections, &connection).await?;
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
        let peer = pairing::join(
            &self.endpoint,
            &self.state,
            &self.name,
            &self.connections,
            link,
            std::future::pending(),
        )
        .await?;
        self.refresh.notify_one();
        Ok(peer)
    }
    /// Exchange full membership snapshots; unreachable members never fail a sync.
    pub async fn sync_peers(&self) -> Result<()> {
        self.sync_peers_within(mesh::EXCHANGE_TIMEOUT).await
    }
    /// Like [`Self::sync_peers`], bounding each per-peer exchange by `peer_timeout`.
    pub async fn sync_peers_within(&self, peer_timeout: Duration) -> Result<()> {
        mesh::sync_within(
            &self.endpoint,
            &self.state,
            &self.named,
            &self.connections,
            peer_timeout,
        )
        .await?;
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
    // Local requests are kept apart from the network's: one that began a change is answered before the link stops.
    let mut controls = JoinSet::new();
    let (closing, closed) = watch::channel(false);
    let mut poll = tokio::time::interval(Duration::from_secs(2));
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut periodic = tokio::time::interval_at(
        Instant::now() + Duration::from_secs(30),
        Duration::from_secs(30),
    );
    let mut syncing = JoinSet::new();
    let mut looking = JoinSet::new();
    let mut needs_sync = true;
    let mut last_removed = tokio::select! {
        _ = stop.changed() => None,
        snapshot = state.blocking(State::snapshot) => snapshot.ok().map(|s| s.removed),
    };
    // A link told to stop while it started does not begin a sync.
    while !*stop.borrow() {
        if needs_sync && syncing.is_empty() {
            needs_sync = false;
            let (endpoint, state, refresh) = (endpoint.clone(), state.clone(), refresh.clone());
            let (connections, named) = (connections.clone(), named.clone());
            syncing.spawn(async move {
                let changed = mesh::sync(&endpoint, &state, &named, &connections).await;
                if matches!(changed, Ok(true)) {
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
                    let closed = closed.clone();
                    controls.spawn(async move { let _ = control(client, endpoint, state, name, named, connections, refresh, closed).await; });
                }
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            _ = controls.join_next(), if !controls.is_empty() => {},
        }
    }
    // No new local request arrives from here on.
    drop(listener);
    looking.abort_all();
    while looking.join_next().await.is_some() {}
    syncing.abort_all();
    while syncing.join_next().await.is_some() {}
    endpoint.close().await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    // This ends the local requests that still wait for their client or for another node. A change to the files goes on,
    // and its caller hears what came of it.
    closing.send_replace(true);
    while controls.join_next().await.is_some() {}
    // No task is left to begin work on the files, but an aborted one can leave begun work behind. The cleanup takes its
    // turn after it, and only then can another link serve this directory.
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

/// Loads the membership and closes the connections of removed peers. Work that changes the membership ends with a sweep
/// in the same turn on the files, so nothing comes between the change and its effect. It waits for the files.
pub(crate) fn sweep(state: &State, connections: &Connections) {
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
    Pair(Request, SendStream, RecvStream),
    Peers(Snapshot, SendStream, RecvStream),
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
            registered = Some(connection.stable_id());
            admit(&state, &connections, &connection).await?;
            named.track(&connection);
        }
        if let Some(Handler::Connection(handler)) = protocols.get(connection.alpn()) {
            slot.trust();
            return Ok::<_, Error>((connection, Session::Protocol(handler.clone())));
        }
        let (mut send, mut recv) = runtime(connection.accept_bi().await)?;
        if !is_pair {
            slot.trust();
        }
        if is_pair {
            let line = read_line(&mut recv).await?;
            match serde_json::from_slice::<Request>(&line) {
                Ok(request) => Ok((connection, Session::Pair(request, send, recv))),
                Err(_) => {
                    write_line(&mut send, &Response::refused("invalid request")).await?;
                    runtime(send.finish())?;
                    Ok((connection, Session::Reply))
                }
            }
        } else if connection.alpn() == PEERS_ALPN {
            let snapshot = mesh::receive(&mut recv).await?;
            Ok((connection, Session::Peers(snapshot, send, recv)))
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
        // The deadline is for the requester. Once its request is in, the disk may take its time: the answer then says
        // what the files hold.
        Ok(Ok((connection, Session::Pair(request, mut send, _recv)))) => {
            let peer = connection.remote_id();
            let addr = EndpointAddr::from_parts(peer, [remote_addr.into()]);
            let ticket = EndpointTicket::new(addr).to_string();
            let (id, weak) = (connection.stable_id(), connection.weak_handle());
            registered = Some(id);
            let live = connections.clone();
            let redeem = move |state: &State| {
                let connected = || is_open(&weak);
                let response = state.redeem_while(peer, request, Some(ticket), connected)?;
                if response.ok {
                    live.remember(id, weak);
                    sweep(state, &live);
                }
                Ok(response)
            };
            let response = state.blocking(redeem).await;
            let paired = response.as_ref().is_ok_and(|response| response.ok);
            if paired {
                slot.trust();
            }
            answer(&connection, &mut send, response).await;
            if paired {
                refresh.notify_one();
            }
            acknowledged(&connection).await;
        }
        Ok(Ok((connection, Session::Peers(snapshot, mut send, _recv)))) => {
            let (live, sender_id) = (connections.clone(), connection.remote_id().to_string());
            let merge = move |state: &State| {
                let changed = mesh::merge(state, &live, snapshot, &own_id, &sender_id)?;
                Ok((changed, state.snapshot()))
            };
            let merged = state.blocking(merge).await;
            let changed = matches!(merged, Ok((true, _)));
            let snapshot = merged.and_then(|(_, snapshot)| snapshot);
            answer(&connection, &mut send, snapshot).await;
            if changed {
                refresh.notify_one();
            }
            acknowledged(&connection).await;
        }
        Ok(Ok((connection, Session::Reply))) => acknowledged(&connection).await,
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
        connections.forget(id);
    }
}

/// Sends what the work on the files came to. Refuses the connection if it failed or the requester does not take it.
async fn answer<T: serde::Serialize>(
    connection: &Connection,
    send: &mut SendStream,
    outcome: Result<T>,
) {
    let sending = async {
        write_line_bounded(send, &outcome?, mesh::LINE_LIMIT).await?;
        runtime(send.finish())
    };
    let sent = timeout(Duration::from_secs(10), sending).await;
    if !matches!(sent, Ok(Ok(()))) {
        connection.close(1u32.into(), b"link refused");
    }
}

/// Keep the reply alive until acknowledged or the requester closes.
async fn acknowledged(connection: &Connection) {
    let _ = timeout(Duration::from_secs(10), connection.closed()).await;
    connection.close(0u32.into(), b"done");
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

/// Returns once the link has closed its endpoint.
async fn wait_closed(closed: &mut watch::Receiver<bool>) {
    let _ = closed.wait_for(|closed| *closed).await;
}

// A same-user local request lets the CLI reuse the running endpoint and its key.
#[allow(clippy::too_many_arguments)]
async fn control(
    mut socket: UnixStream,
    endpoint: Endpoint,
    state: State,
    name: String,
    named: Hints,
    connections: Connections,
    refresh: Arc<Notify>,
    mut closed: watch::Receiver<bool>,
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
    let deadline = Instant::now() + Duration::from_secs(12);
    let text = tokio::select! {
        biased;
        text = timeout_at(deadline, read_line(&mut socket)) => runtime(text)??,
        _ = wait_closed(&mut closed) => return Ok(()),
    };
    if let Ok(request) = serde_json::from_slice::<Dial>(&text) {
        let operation = async {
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
                let peer = request.dial.clone();
                let addr = state.blocking(move |state| state.peer_addr(&peer)).await?;
                let addr = named.dial(&request.dial, addr);
                let connection = runtime(endpoint.connect(addr, alpn.as_bytes()).await)?;
                admit(&state, &connections, &connection).await?;
                named.track(&connection);
                let (send, recv) = runtime(connection.open_bi().await)?;
                Ok((connection, send, recv))
            }
            .await;
            match result {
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
            }
        };
        let opened = tokio::select! {
            opened = timeout_at(deadline, operation) => runtime(opened)??,
            _ = wait_closed(&mut closed) => return Ok(()),
        };
        if let Some((connection, send, recv)) = opened {
            tokio::select! {
                _ = proxy(socket, send, recv) => {},
                // A client that does not read would keep the stream open after its connection has closed.
                _ = wait_closed(&mut closed) => {},
            }
            connection.close(0u32.into(), b"done");
        }
        return Ok(());
    }
    // These change the files, so no deadline cuts them off: a change that goes on after the answer would make the
    // answer untrue. Pairing bounds its own wait for the other node.
    let reply = if let Ok(request) = serde_json::from_slice::<RemoveRequest>(&text) {
        let remove = move |state: &State| {
            let count = state.remove(&request.remove)?;
            sweep(state, &connections);
            Ok(count)
        };
        match state.blocking(remove).await {
            Ok(count) => {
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
            Some(link) => {
                let closed = wait_closed(&mut closed);
                pairing::join(&endpoint, &state, &name, &connections, &link, closed).await
            }
            None => Err(Error::InvalidLink),
        };
        match result {
            Ok(p) => {
                refresh.notify_one();
                serde_json::json!({"id": p.id, "name": p.name})
            }
            Err(_) => serde_json::json!({"error": "pairing failed"}),
        }
    };
    write_line(&mut socket, &reply).await
}

/// Hands a change to the running link and returns its answer. Only the handing over has a deadline: the link bounds its
/// wait for other nodes itself, and after that the change goes on for as long as the disk takes, whoever still waits.
async fn ask_running(state: &State, request: &[u8]) -> Result<serde_json::Value> {
    let hand_over = async {
        let mut socket = runtime(UnixStream::connect(state.dir.join(".link-control.sock")).await)?;
        runtime(socket.write_all(request).await)?;
        runtime(socket.write_all(b"\n").await)?;
        Ok::<_, Error>(socket)
    };
    let mut socket = runtime(timeout(Duration::from_secs(15), hand_over).await)??;
    runtime(serde_json::from_slice(&read_line(&mut socket).await?))
}

/// Join through the existing node endpoint when `serve` holds the node lock.
pub async fn join_running(state: &State, text: &str) -> Result<Peer> {
    PairLink::parse(text)?;
    state.blocking(State::status).await?;
    let value = ask_running(state, text.as_bytes()).await?;
    let (Some(id), Some(name)) = (value["id"].as_str(), value["name"].as_str()) else {
        return Err(Error::Runtime("pairing failed"));
    };
    state
        .blocking(State::peers)
        .await?
        .into_iter()
        .find(|p| p.id == id && p.name == name)
        .ok_or(Error::Runtime("paired peer is absent"))
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RemoveRequest {
    remove: String,
}

/// Remove through the running server so admission and existing streams change immediately.
pub async fn remove_running(state: &State, name: &str) -> Result<usize> {
    state.blocking(State::status).await?;
    let request = RemoveRequest {
        remove: name.to_string(),
    };
    let value = ask_running(state, &runtime(serde_json::to_vec(&request))?).await?;
    value["removed"]
        .as_u64()
        .map(|n| n as usize)
        .ok_or(Error::Runtime("removal failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::endpoint::ConnectionError;

    /// A client that is connected to a running link, and the directory of the link.
    async fn connected() -> (Endpoint, Link, Connection, std::path::PathBuf) {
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
        let link = Link::start(state, Config::default(), Network::local())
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
        (client, link, connection, dir)
    }

    /// Waits on the calling thread for what other threads do.
    fn wait_until(what: &str, done: impl Fn() -> bool) {
        let begun = std::time::Instant::now();
        while !done() {
            assert!(begun.elapsed() < Duration::from_secs(30), "never: {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A sweep that ran after an admission had read the files and before its connection was on record missed that
    /// connection: a peer removed at that moment stayed connected.
    #[tokio::test]
    async fn a_removal_during_an_admission_closes_the_admitted_connection() {
        let (client, link, connection, dir) = connected().await;
        let files = dir.with_extension("files");
        let state = State::new(&files).unwrap();
        let peer = Peer {
            id: connection.remote_id().to_string(),
            name: "peer".to_string(),
            paired: 1,
            seen: 1,
            ticket: None,
        };
        state.write("peers.json", &[&peer]).unwrap();
        let connections: Connections = Arc::default();
        {
            // Holds the admission where the files say it is admitted and its connection is not on record yet.
            let live = connections.live.lock().unwrap();
            let admitting = std::thread::spawn({
                let (state, connections) = (state.clone(), connections.clone());
                let (id, weak) = (connection.stable_id(), connection.weak_handle());
                move || connections.admit(&state, &peer.id, id, weak)
            });
            wait_until("the admission is in the files", || {
                state.peers().unwrap()[0].seen > 1
            });
            assert!(
                connections.refresh.try_lock().is_err(),
                "a sweep can run while an admitted connection is not on record"
            );
            let removing = std::thread::spawn({
                let (state, connections) = (state.clone(), connections.clone());
                move || {
                    let removed = state.remove("peer");
                    sweep(&state, &connections);
                    removed
                }
            });
            wait_until("the removal is in the files", || {
                state.peers().unwrap().is_empty()
            });
            drop(live);
            assert!(admitting.join().unwrap().unwrap());
            assert_eq!(removing.join().unwrap().unwrap(), 1);
        }
        assert_eq!(
            connection.close_reason(),
            Some(ConnectionError::LocallyClosed),
            "the removed peer is still connected"
        );
        assert!(connections.live.lock().unwrap().is_empty());
        link.shutdown().await;
        client.close().await;
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(files).unwrap();
    }

    /// Admission waits for the files, and the connection can close meanwhile. Its peer was once marked as seen then.
    #[tokio::test]
    async fn a_connection_that_closed_before_its_admission_leaves_no_trace() {
        let (client, link, connection, dir) = connected().await;
        let files = dir.with_extension("files");
        let state = State::new(&files).unwrap();
        let peer = Peer {
            id: connection.remote_id().to_string(),
            name: "peer".to_string(),
            paired: 1,
            seen: 1,
            ticket: None,
        };
        state.write("peers.json", &[&peer]).unwrap();
        let connections: Connections = Arc::default();
        connection.close(0u32.into(), b"done");
        assert!(admit(&state, &connections, &connection).await.is_err());
        assert_eq!(state.peers().unwrap(), [peer]);
        assert!(connections.live.lock().unwrap().is_empty());
        link.shutdown().await;
        client.close().await;
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(files).unwrap();
    }

    #[tokio::test]
    async fn sweep_skips_read_errors_and_revokes_after_a_successful_read() {
        let (client, link, connection, dir) = connected().await;
        let state = State::new(&dir).unwrap();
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
