//! Host-local HTTP ingress for paired Link peers on a standalone node.
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use arca_kernel::desired::Entry;
use arca_router::{sanitize_hop_headers, websocket_upgrade};
use axum::body::{Body, Bytes, HttpBody};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode, Version, header};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::config::NodeConfig;
use crate::route::{Reach, dns_label_ok, hostname_ok};
use crate::service::{Runtime, ServiceConfig};
use crate::workloads::Workloads;

pub(crate) const SOCKET: &str = ".http-ingress.sock";
pub(crate) const ALPN: &str = "arca/http/1";
const MAX_HEADERS: usize = 32 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) fn register_forward(cfg: &NodeConfig, link: &mut arca_link::Config) {
    if cfg.incus.is_none() {
        link.forward
            .entry(ALPN.into())
            .or_insert_with(|| cfg.state_dir.join(SOCKET));
    }
}

pub(crate) fn eligible(config: &ServiceConfig) -> bool {
    config.id.is_some()
        && config.function.is_none()
        && (config.backend.is_some() || config.runtime == Runtime::Firecracker)
}

struct Target {
    service: Arc<ServiceConfig>,
    port: u16,
}

#[derive(Clone, Default)]
pub(crate) struct Routes(Arc<ArcSwap<BTreeMap<String, Target>>>);

impl Routes {
    pub(crate) fn publish(&self, entries: &[Entry]) {
        let mut routes = BTreeMap::new();
        for (_, service) in crate::handlers::service_entries(entries) {
            if service.tenant.is_none() || !eligible(&service) {
                continue;
            }
            let service = Arc::new(service);
            for (host, rule) in &service.workload_routes {
                if rule.reach == Reach::Private
                    && rule.port > 0
                    && hostname_ok(host)
                    && (service.backend.is_some() || service.ports.contains(&rule.port))
                {
                    routes.insert(
                        host.clone(),
                        Target {
                            service: Arc::clone(&service),
                            port: rule.port,
                        },
                    );
                }
            }
        }
        self.0.store(Arc::new(routes));
    }

    fn get(&self, host: &str) -> Option<Target> {
        self.0.load().get(host).map(|target| Target {
            service: Arc::clone(&target.service),
            port: target.port,
        })
    }

    #[cfg(test)]
    pub(crate) fn port_for_test(&self, host: &str) -> Option<u16> {
        self.get(host)
            .filter(|target| !target.service.removing)
            .map(|target| target.port)
    }

    fn contains(&self, host: &str, target: &Target) -> bool {
        self.0.load().get(host).is_some_and(|current| {
            !current.service.removing
                && current.port == target.port
                && current.service.id == target.service.id
                && current.service.ipv4 == target.service.ipv4
                && current.service.start == target.service.start
        })
    }
}

#[derive(Clone)]
struct Proxy {
    cfg: Arc<NodeConfig>,
    routes: Routes,
    workloads: Option<Arc<Workloads>>,
    workspace_probes: Arc<Semaphore>,
    #[cfg(test)]
    test_upstream: Option<TestUpstream>,
}

#[cfg(test)]
#[derive(Clone)]
struct TestUpstream {
    address: SocketAddrV4,
    before_dispatch: Arc<dyn Fn() + Send + Sync>,
}

pub(crate) struct Ingress {
    listener: UnixListener,
    path: PathBuf,
    inode: (u64, u64),
    proxy: Proxy,
}

impl Ingress {
    /// The caller holds the kernel's exclusive state directory lock while the listener exists.
    pub(crate) fn bind(
        cfg: NodeConfig,
        routes: Routes,
        workloads: Option<Arc<Workloads>>,
    ) -> io::Result<Self> {
        let path = cfg.state_dir.join(SOCKET);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() => {
                match std::os::unix::net::UnixStream::connect(&path) {
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        fs::remove_file(&path)?
                    }
                    Err(error) => return Err(error),
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            "HTTP ingress is already listening",
                        ));
                    }
                }
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "HTTP ingress path is not a socket",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        let meta = fs::symlink_metadata(&path)?;
        let ingress = Self {
            listener,
            path,
            inode: (meta.dev(), meta.ino()),
            proxy: Proxy {
                cfg: Arc::new(cfg),
                routes,
                workloads,
                workspace_probes: Arc::new(Semaphore::new(16)),
                #[cfg(test)]
                test_upstream: None,
            },
        };
        fs::set_permissions(&ingress.path, fs::Permissions::from_mode(0o600))?;
        Ok(ingress)
    }

    #[cfg(test)]
    pub(crate) fn set_test_upstream(
        &mut self,
        address: SocketAddrV4,
        before_dispatch: impl Fn() + Send + Sync + 'static,
    ) {
        self.proxy.test_upstream = Some(TestUpstream {
            address,
            before_dispatch: Arc::new(before_dispatch),
        });
    }

    pub(crate) async fn serve(&self) -> io::Result<()> {
        let limit = Arc::new(Semaphore::new(128));
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = self.listener.accept() => {
                    let (stream, _) = accepted?;
                    let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                    let permit = Arc::new(permit);
                    let proxy = self.proxy.clone();
                    connections.spawn(async move {
                        let close_client = CancellationToken::new();
                        let client = close_client.clone();
                        let connection = hyper::server::conn::http1::Builder::new()
                            .max_buf_size(MAX_HEADERS)
                            .half_close(true)
                            .timer(TokioTimer::new())
                            .header_read_timeout(HEADER_TIMEOUT)
                            .serve_connection(TokioIo::new(stream), service_fn(move |request| {
                                let proxy = proxy.clone();
                                let permit = permit.clone();
                                let client = client.clone();
                                async move { Ok::<_, std::convert::Infallible>(proxy.forward(request, permit, client).await) }
                            }))
                            .with_upgrades();
                        tokio::select! {
                            biased;
                            () = close_client.cancelled() => {}
                            _ = connection => {}
                        }
                    });
                }
            }
        }
    }
}

impl Drop for Ingress {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| (meta.dev(), meta.ino()) == self.inode)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn hostname(headers: &HeaderMap) -> Option<String> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let value = hosts.next()?.to_str().ok()?;
    if hosts.next().is_some() {
        return None;
    }
    let (host, suffix) = if let Some(inner) = value.strip_prefix('[') {
        let (address, suffix) = inner.split_once(']')?;
        address.parse::<Ipv6Addr>().ok()?;
        (&value[..address.len() + 2], suffix)
    } else {
        let end = value.find(':').unwrap_or(value.len());
        let host = &value[..end];
        let labels = host.strip_suffix('.').unwrap_or(host);
        if labels.len() > 253 || !labels.to_ascii_lowercase().split('.').all(dns_label_ok) {
            return None;
        }
        (host, &value[end..])
    };
    if !suffix.is_empty() {
        let port = suffix.strip_prefix(':')?;
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        port.parse::<u16>().ok().filter(|&port| port != 0)?;
    }
    Some(host.to_ascii_lowercase())
}

fn response(status: StatusCode) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .expect("valid status")
}

struct ProxyBody {
    body: Incoming,
    uploaded: Option<oneshot::Sender<()>>,
    _activity: Arc<oneshot::Sender<()>>,
}

impl HttpBody for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let mut frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &mut frame
            && let Some(trailers) = frame.trailers_mut()
        {
            sanitize_hop_headers(trailers, false);
        }
        if matches!(frame, Poll::Ready(None)) || self.body.is_end_stream() {
            self.uploaded.take();
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Proxy {
    async fn workspace_address(&self, target: &Target) -> Option<Ipv4Addr> {
        let config = &target.service;
        if config.removing {
            return None;
        }
        let address = config.ipv4.parse().ok()?;
        let _permit = self.workspace_probes.try_acquire().ok()?;
        timeout(
            CONNECT_TIMEOUT,
            crate::workspace::inspect_running(&self.cfg, config),
        )
        .await
        .ok()?
        .unwrap_or(false)
        .then_some(address)
    }

    async fn forward(
        &self,
        mut request: Request<Incoming>,
        permit: Arc<OwnedSemaphorePermit>,
        close_client: CancellationToken,
    ) -> Response<Body> {
        let Some(host) = hostname(request.headers()) else {
            return response(StatusCode::BAD_REQUEST);
        };
        if request.method() == Method::CONNECT {
            return response(StatusCode::METHOD_NOT_ALLOWED);
        }
        let Some(target) = self.routes.get(&host) else {
            return response(StatusCode::NOT_FOUND);
        };
        let (ip, app) = if target.service.backend.is_some() {
            (self.workspace_address(&target).await, None)
        } else {
            let Some(node) = self
                .workloads
                .as_ref()
                .filter(|_| target.service.start && !target.service.removing)
            else {
                return response(StatusCode::SERVICE_UNAVAILABLE);
            };
            let app = node.lease_ingress_app(&target.service).await;
            let ip = app.as_ref().map(|lease| lease.address);
            (ip, app)
        };
        let Some(ip) = ip else {
            return response(StatusCode::SERVICE_UNAVAILABLE);
        };
        let cancel = app
            .as_ref()
            .map(|lease| lease.cancel.clone())
            .unwrap_or_default();
        let still_routable = || {
            self.routes.contains(&host, &target)
                && (target.service.backend.is_some()
                    || self
                        .workloads
                        .as_ref()
                        .and_then(|node| node.ingress_app_address(&target.service.entry_id()))
                        == Some(ip))
        };
        if !still_routable() {
            return response(StatusCode::SERVICE_UNAVAILABLE);
        }
        let upstream = SocketAddrV4::new(ip, target.port);
        #[cfg(test)]
        let upstream = self
            .test_upstream
            .as_ref()
            .map_or(upstream, |test| test.address);
        let stream = tokio::select! {
            biased;
            () = cancel.cancelled() => return response(StatusCode::SERVICE_UNAVAILABLE),
            stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(upstream)) => match stream {
                Ok(Ok(stream)) => stream,
                _ => return response(StatusCode::BAD_GATEWAY),
            },
        };
        if !still_routable() {
            return response(StatusCode::SERVICE_UNAVAILABLE);
        }
        let upgrade = request.method() == Method::GET
            && request.version() == Version::HTTP_11
            && websocket_upgrade(request.headers());
        let on_client = upgrade.then(|| hyper::upgrade::on(&mut request));
        let original_host = request.headers()[header::HOST].clone();
        sanitize_hop_headers(request.headers_mut(), upgrade);
        request.headers_mut().insert(header::HOST, original_host);
        *request.version_mut() = Version::HTTP_11;
        *request.uri_mut() = request
            .uri()
            .path_and_query()
            .map_or("/", |part| part.as_str())
            .parse()
            .expect("valid HTTP path");
        #[cfg(test)]
        if let Some(test) = &self.test_upstream {
            (test.before_dispatch)();
        }
        let (mut sender, connection) = tokio::select! {
            biased;
            () = cancel.cancelled() => return response(StatusCode::SERVICE_UNAVAILABLE),
            connection = hyper::client::conn::http1::Builder::new()
                .max_buf_size(MAX_HEADERS)
                .handshake(TokioIo::new(stream)) => match connection {
                    Ok(connection) => connection,
                    Err(_) => return response(StatusCode::BAD_GATEWAY),
                },
        };
        let (activity, mut finished) = oneshot::channel();
        let activity = Arc::new(activity);
        let cancel_connection = cancel.clone();
        let close_on_cancel = close_client.clone();
        tokio::spawn(async move {
            // The connection task owns the lease, so ending it also releases a
            // backpressured response or an upload that never supplies another byte.
            let mut connection = std::pin::pin!(connection.with_upgrades());
            tokio::select! {
                biased;
                _ = &mut finished => {
                    drop(app);
                    let _ = connection.await;
                }
                () = cancel_connection.cancelled() => close_on_cancel.cancel(),
                _ = &mut connection => {
                    tokio::select! {
                        biased;
                        _ = finished => {}
                        () = cancel_connection.cancelled() => close_on_cancel.cancel(),
                    }
                }
            }
        });
        let (uploaded, upload) = oneshot::channel();
        let request = request.map(|body| {
            let uploaded = (!body.is_end_stream()).then_some(uploaded);
            ProxyBody {
                body,
                uploaded,
                _activity: activity.clone(),
            }
        });
        let deadline = async {
            // Count from the end of the upload so a streaming request body can keep going.
            let _ = upload.await;
            sleep(HEADER_TIMEOUT).await;
        };
        let mut answer = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                close_client.cancel();
                return response(StatusCode::SERVICE_UNAVAILABLE);
            }
            answer = sender.send_request(request) => match answer {
                Ok(answer) => answer,
                Err(_) => return response(StatusCode::BAD_GATEWAY),
            },
            () = deadline => return response(StatusCode::BAD_GATEWAY),
        };
        let switched = answer.status() == StatusCode::SWITCHING_PROTOCOLS;
        if switched {
            let Some(client) = on_client.filter(|_| websocket_upgrade(answer.headers())) else {
                return response(StatusCode::BAD_GATEWAY);
            };
            let upstream = hyper::upgrade::on(&mut answer);
            let activity = activity.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _activity = activity;
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {}
                    () = async {
                        if let Ok((client, upstream)) = tokio::try_join!(client, upstream) {
                            let _ = tokio::io::copy_bidirectional(
                                &mut TokioIo::new(client),
                                &mut TokioIo::new(upstream),
                            ).await;
                        }
                    } => {}
                }
            });
        }
        sanitize_hop_headers(answer.headers_mut(), switched);
        answer.map(|body| {
            Body::new(ProxyBody {
                body,
                uploaded: None,
                _activity: activity,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arca_link::{Link, Network, PairLink, State};
    use iroh::EndpointAddr;
    use iroh_tickets::endpoint::EndpointTicket;
    use serde_json::json;
    use std::os::unix::fs::DirBuilderExt;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixStream};
    use tokio::sync::oneshot;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let mut nonce = [0; 8];
            getrandom::fill(&mut nonce).unwrap();
            let path =
                std::env::temp_dir().join(format!("arca-http-{:x}", u64::from_ne_bytes(nonce)));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn config(dir: &Scratch) -> NodeConfig {
        serde_json::from_value(json!({
            "stateDir": dir.0, "listen": {"unix":dir.0.join("arca.sock")},
            "tokens":{"hashDir":dir.0.join("tokens")},
            "kernel":{"projects":[],"droiddProjects":[]},
            "workloads": {"listen":"127.0.0.1:8088", "app":{"name":"apps","settings":{
                "subnet":"192.0.2.0/28", "uidRange":21, "dns":["192.0.2.53"], "egress":["192.0.2.53"],
                "kernel":"vmlinux", "supervisor":"workload.ext4", "scratch":"empty.ext4", "maxInstances":2,
                "helper":["sh","-c",r#"if test -f "$0"; then printf '{"root":"/","running":true}'; else printf '{"root":"/","running":false}'; fi"#,dir.0.join("running")]
            }}}
        })).unwrap()
    }

    fn route(port: u16, removing: bool) -> Entry {
        let config = json!({
            "removing":removing,
            "id":"svc_0123456789abcdef0123456789abcdef",
            "name":"demo","instance":"demo","template":"demo","ipv4":"127.0.0.1","ports":[port],
            "created":0,"source":null,"pool":"","project":"fixture","bridge":"","gateway":"127.0.0.1",
            "backend":{"type":"firecracker","rootfs":"workspace.ext4"},
            "tenant":{"id":"aaaaaaaa","block":"192.0.2.0/28"},
            "workloadRoutes":{"demo.example.com":{"port":port,"pathPrefix":"/"}}
        });
        crate::handlers::service_entry("service-demo", "arca.service", config)
    }

    fn routes(port: u16) -> Routes {
        let routes = Routes::default();
        routes.publish(&[route(port, false)]);
        routes
    }

    async fn read_until(io: &mut (impl AsyncRead + Unpin), end: &[u8]) -> String {
        let mut data = Vec::new();
        while !data.ends_with(end) {
            assert!(data.len() < MAX_HEADERS, "missing delimiter");
            data.push(io.read_u8().await.unwrap());
        }
        String::from_utf8(data).unwrap()
    }

    #[tokio::test]
    async fn standalone_http_validates_host_and_streams_through_the_unix_socket() {
        timeout(Duration::from_secs(30), async {
            let dir = Scratch::new();
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let path = dir.0.join(SOCKET);
            // An old socket can be replaced, while an active socket is refused.
            drop(UnixListener::bind(&path).unwrap());
            let port = backend.local_addr().unwrap().port();
            let routes = routes(port);
            let ingress = Arc::new(Ingress::bind(config(&dir), routes.clone(), None).unwrap());
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
            assert_eq!(Ingress::bind(config(&dir), routes.clone(), None).err().unwrap().kind(), io::ErrorKind::AddrInUse);
            let serving = tokio::spawn({
                let ingress = ingress.clone();
                async move { ingress.serve().await.unwrap() }
            });

            for (headers, expected) in [
                ("", 400),
                ("Host: demo.example.com\r\nHost: demo.example.com\r\n", 400),
                ("Host: demo.example.com:bad\r\n", 400),
                ("Host: demo.example.com/a\r\n", 400),
                ("Host: missing.example.com\r\n", 404),
                ("Host: demo.example.com\r\n", 503),
            ] {
                let mut client = UnixStream::connect(&path).await.unwrap();
                client.write_all(format!("GET / HTTP/1.1\r\n{headers}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
                let status = read_until(&mut client, b"\r\n").await;
                assert!(status.starts_with(&format!("HTTP/1.1 {expected} ")), "{status}");
            }
            fs::write(dir.0.join("running"), []).unwrap();
            let (send_last, wait_last) = oneshot::channel();
            let upstream = tokio::spawn(async move {
                let (mut socket, _) = backend.accept().await.unwrap();
                let head = read_until(&mut socket, b"\r\n\r\n").await;
                assert!(head.starts_with("POST /events?q=1 HTTP/1.1\r\n"), "{head}");
                assert!(head.contains("host: DEMO.Example.COM:443\r\n"), "{head}");
                assert!(!head.contains("x-hop") && !head.contains("proxy-authorization"), "{head}");
                let upload = read_until(&mut socket, b"0\r\n\r\n").await;
                assert!(upload.contains("abc"));
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: x-backend-hop\r\nX-Backend-Hop: hide\r\n\r\nb\r\ndata: one\n\n\r\n").await.unwrap();
                wait_last.await.unwrap();
                socket.write_all(b"b\r\ndata: two\n\n\r\n0\r\n\r\n").await.unwrap();
            });
            let mut client = UnixStream::connect(&path).await.unwrap();
            client.write_all(b"POST /events?q=1 HTTP/1.1\r\nHost: DEMO.Example.COM:443\r\nTransfer-Encoding: chunked\r\nConnection: close, x-hop\r\nX-Hop: hide\r\nProxy-Authorization: hide\r\n\r\n3\r\nabc\r\n0\r\n\r\n").await.unwrap();
            let head = read_until(&mut client, b"\r\n\r\n").await;
            assert!(head.starts_with("HTTP/1.1 200") && head.contains("text/event-stream"));
            assert!(!head.contains("x-backend-hop"));
            read_until(&mut client, b"data: one\n\n").await;
            send_last.send(()).unwrap();
            read_until(&mut client, b"data: two\n\n").await;
            upstream.await.unwrap();
            let mut client = UnixStream::connect(&path).await.unwrap();
            client.write_all(b"GET / HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n").await.unwrap();
            assert!(read_until(&mut client, b"\r\n").await.starts_with("HTTP/1.1 502 "));
            routes.publish(&[route(port, true)]);
            let mut client = UnixStream::connect(&path).await.unwrap();
            client.write_all(b"GET / HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n").await.unwrap();
            assert!(read_until(&mut client, b"\r\n").await.starts_with("HTTP/1.1 503 "));
            serving.abort();
            assert!(serving.await.unwrap_err().is_cancelled());
            drop(ingress);
            assert!(!path.exists());
            fs::write(&path, b"keep").unwrap();
            assert!(Ingress::bind(config(&dir), Routes::default(), None).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"keep");
        }).await.unwrap();
    }

    #[tokio::test]
    async fn standalone_only_upgrades_http_11_get_requests() {
        timeout(Duration::from_secs(10), async {
            let dir = Scratch::new();
            fs::write(dir.0.join("running"), []).unwrap();
            let backend = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let routes = routes(backend.local_addr().unwrap().port());
            let ingress = Ingress::bind(config(&dir), routes, None).unwrap();
            let serving = tokio::spawn(async move { ingress.serve().await.unwrap() });

            for line in ["POST /ws HTTP/1.1", "GET /ws HTTP/1.0"] {
                let mut client = UnixStream::connect(dir.0.join(SOCKET)).await.unwrap();
                let request = format!(
                    "{line}\r\nHost: demo.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                );
                client.write_all(request.as_bytes()).await.unwrap();
                let (mut app, _) = backend.accept().await.unwrap();
                let head = read_until(&mut app, b"\r\n\r\n").await.to_ascii_lowercase();
                assert!(!head.contains("upgrade"), "{line}: {head}");
                app.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
                let status = read_until(&mut client, b"\r\n").await;
                assert!(status.contains(" 502 "), "{line}: {status}");
            }
            serving.abort();
        }).await.unwrap();
    }

    #[tokio::test]
    async fn standalone_websocket_echoes_through_a_paired_link_dial() {
        timeout(Duration::from_secs(60), async {
            let (dir, guest_dir) = (Scratch::new(), Scratch::new());
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            fs::write(dir.0.join("running"), []).unwrap();
            let cfg = config(&dir);
            let mut forward = cfg.link_config();
            register_forward(&cfg, &mut forward);
            let ingress = Ingress::bind(cfg, routes(backend.local_addr().unwrap().port()), None).unwrap();
            let serving = tokio::spawn(async move { ingress.serve().await.unwrap() });
            let upstream = tokio::spawn(async move {
                let (mut socket, _) = backend.accept().await.unwrap();
                let head = read_until(&mut socket, b"\r\n\r\n").await.to_ascii_lowercase();
                assert!(head.contains("connection: upgrade\r\n") && head.contains("upgrade: websocket\r\n"), "{head}");
                socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
                let mut frame = [0; 10];
                socket.read_exact(&mut frame).await.unwrap();
                assert_eq!(&frame[..6], &[0x81, 0x84, 1, 2, 3, 4]);
                let mut echo = vec![0x81, 4];
                echo.extend(frame[6..].iter().zip([1, 2, 3, 4]).map(|(byte, mask)| byte ^ mask));
                socket.write_all(&echo).await.unwrap();
            });

            let state = State::new(&dir.0).unwrap();
            forward.name = Some("fixture".into());
            let host = Link::start(state.clone(), forward, Network::local()).await.unwrap();
            let client_link = Link::start(State::new(&guest_dir.0).unwrap(), Default::default(), Network::local()).await.unwrap();
            let mut invite = state.pair(5).unwrap().link;
            let ticket = EndpointTicket::new(EndpointAddr::new(host.endpoint().id())
                .with_ip_addr(host.endpoint().bound_sockets()[0]));
            invite.truncate(invite.find("&t=").unwrap() + 3);
            invite.push_str(&ticket.to_string());
            client_link.join(&PairLink::parse(&invite).unwrap()).await.unwrap();

            let mut client = UnixStream::connect(guest_dir.0.join(".link-control.sock")).await.unwrap();
            client.write_all(b"{\"dial\":\"fixture\",\"alpn\":\"arca/http/1\"}\n").await.unwrap();
            assert_eq!(read_until(&mut client, b"\n").await.trim(), r#"{"ok":true}"#);
            client.write_all(b"GET /ws HTTP/1.1\r\nHost: demo.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
            let head = read_until(&mut client, b"\r\n\r\n").await;
            assert!(head.starts_with("HTTP/1.1 101") && head.contains("upgrade: websocket"), "{head}");
            client.write_all(&[0x81, 0x84, 1, 2, 3, 4, b'p'^1, b'i'^2, b'n'^3, b'g'^4]).await.unwrap();
            let mut frame = [0; 6];
            client.read_exact(&mut frame).await.unwrap();
            assert_eq!(&frame, b"\x81\x04ping");
            upstream.await.unwrap();
            client_link.shutdown().await;
            host.shutdown().await;
            serving.abort();
            let _ = serving.await;
        }).await.unwrap();
    }
}
