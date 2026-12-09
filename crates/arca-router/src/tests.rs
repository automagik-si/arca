use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::body::HttpBody as _;
use tokio::net::TcpListener;
use tokio::sync::Notify;

use super::*;

struct Fake {
    activations: AtomicUsize,
    releases: AtomicUsize,
    fail: AtomicBool,
    panic_next: AtomicBool,
    started: Notify,
    unblock: Notify,
    address: IpAddr,
}

impl Activator for Fake {
    fn activate<'a>(&'a self, route: &'a RouteEntry, deadline: Instant) -> Operation<'a, Instance> {
        Box::pin(async move {
            self.activations.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            assert!(
                !self.panic_next.swap(false, Ordering::SeqCst),
                "fixture activation panic"
            );
            timeout_at(deadline, self.unblock.notified())
                .await
                .map_err(|_| "deadline")?;
            if self.fail.load(Ordering::SeqCst) {
                return Err("pool exhausted".into());
            }
            Ok(match route.backend {
                ServiceBackend::App(_) => Instance::App(self.address),
                ServiceBackend::Function(_) => Instance::Function,
            })
        })
    }

    fn drain_and_release<'a>(
        &'a self,
        _: &'a RouteEntry,
        _: &'a Instance,
        _: bool,
    ) -> Operation<'a, ()> {
        Box::pin(async move {
            self.releases.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
    fn invoke<'a>(
        &'a self,
        _: &'a RouteEntry,
        payload: Bytes,
        _: Instant,
    ) -> Operation<'a, Response<Body>> {
        Box::pin(async move { Ok(Response::new(Body::from(payload))) })
    }
}

async fn setup() -> (Router, RouteEntry, Arc<Fake>) {
    let (router, route, fake, _) = setup_with_backend().await;
    (router, route, fake)
}

const STATIC_HOP_HEADERS: [&str; 4] = ["te", "keep-alive", "proxy-connection", "upgrade"];

async fn setup_with_backend() -> (Router, RouteEntry, Arc<Fake>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = serve_backend(listener);
    let fake = Arc::new(Fake {
        activations: AtomicUsize::new(0),
        releases: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
        panic_next: AtomicBool::new(false),
        started: Notify::new(),
        unblock: Notify::new(),
        address: address.ip(),
    });
    let route = RouteEntry {
        id: "work".into(),
        host: "example.test".into(),
        path_prefix: "/".into(),
        backend: ServiceBackend::App("work".into()),
        pool_id: "apps".into(),
        target_port: address.port(),
        edge_only: false,
        activation_deadline: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(60),
        max_queue_depth: 1,
        max_concurrent: 2,
    };
    (Router::new(fake.clone()), route, fake, backend)
}

fn serve_backend(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    let router = axum::Router::new().fallback(|request: Request<Body>| async move {
        let (parts, body) = request.into_parts();
        if parts.uri.path() == "/stream" {
            assert_eq!(parts.uri.path_and_query().unwrap().as_str(), "/stream?x=1");
            assert_eq!(parts.headers[header::HOST], "EXAMPLE.test:443");
            assert_eq!(parts.headers["x-forwarded-for"], "192.0.2.3");
            assert_eq!(parts.headers["x-forwarded-proto"], "http");
            for name in STATIC_HOP_HEADERS {
                assert!(!parts.headers.contains_key(name), "{name}");
            }
            assert!(!parts.headers.contains_key("x-request-hop"));
        }
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header("connection", "x-response-hop")
            .header("x-response-hop", "strip")
            .header("x-end-to-end", "keep");
        for name in STATIC_HOP_HEADERS {
            response = response.header(name, "fixture");
        }
        response.body(body).unwrap()
    });
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() })
}

fn request(path: &str, body: Body) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, "EXAMPLE.test:443")
        .header(header::CONNECTION, "x-request-hop")
        .header("x-request-hop", "strip")
        .header("x-forwarded-for", "198.51.100.77")
        .header("x-forwarded-proto", "https");
    for name in STATIC_HOP_HEADERS {
        request = request.header(name, "fixture");
    }
    request.body(body).unwrap()
}

async fn send(router: Router, path: &str, body: Body) -> Response<Body> {
    router
        .handle(request(path, body), "192.0.2.3".parse().unwrap())
        .await
}

fn retry(answer: Response<Body>) {
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.headers()[header::RETRY_AFTER], "1");
}

#[tokio::test]
async fn coalesces_activation_and_refuses_queue_overflow() {
    let (router, entry, fake) = setup().await;
    router.register(entry).unwrap();
    let first = tokio::spawn(send(router.clone(), "/", Body::empty()));
    fake.started.notified().await;
    let second = tokio::spawn(send(router.clone(), "/", Body::empty()));
    let route = router.lookup("example.test", "/").unwrap();
    while route.queue.available_permits() != 0 {
        tokio::task::yield_now().await;
    }
    retry(send(router.clone(), "/", Body::empty()).await);
    fake.unblock.notify_one();
    assert_eq!(first.await.unwrap().status(), StatusCode::OK);
    assert_eq!(second.await.unwrap().status(), StatusCode::OK);
    assert_eq!(fake.activations.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn returns_retry_after_for_activation_timeout_and_pool_exhaustion() {
    let (router, mut entry, fake) = setup().await;
    entry.activation_deadline = Duration::from_millis(25);
    router.register(entry.clone()).unwrap();
    retry(send(router.clone(), "/", Body::empty()).await);
    assert_eq!(fake.activations.load(Ordering::SeqCst), 1);

    entry.activation_deadline = Duration::from_secs(1);
    router.register(entry).unwrap();
    fake.fail.store(true, Ordering::SeqCst);
    fake.unblock.notify_one();
    retry(send(router, "/", Body::empty()).await);
    assert_eq!(fake.activations.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn idle_reaper_releases_only_after_response_finishes() {
    let (router, entry, fake) = setup().await;
    router.register(entry).unwrap();
    fake.unblock.notify_one();
    let response = send(router.clone(), "/", Body::from("response")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let route = router.lookup("example.test", "/").unwrap();
    let past = || Instant::now() - Duration::from_secs(61);
    lock(&route.state).last_activity = Some(past());
    router.reap().await;
    assert_eq!(fake.releases.load(Ordering::SeqCst), 0);
    assert_eq!(
        axum::body::to_bytes(response.into_body(), 100)
            .await
            .unwrap(),
        "response"
    );
    lock(&route.state).last_activity = Some(past());
    router.reap().await;
    assert_eq!(fake.releases.load(Ordering::SeqCst), 1);
    assert!(lock(&route.state).ready.is_none());
    fake.unblock.notify_one();
    assert_eq!(
        send(router, "/", Body::empty()).await.status(),
        StatusCode::OK
    );
    assert_eq!(fake.activations.load(Ordering::SeqCst), 2);
}

struct Chunks(tokio::sync::mpsc::Receiver<Bytes>);

impl axum::body::HttpBody for Chunks {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|bytes| bytes.map(|bytes| Ok(hyper::body::Frame::data(bytes))))
    }
}

#[tokio::test]
async fn proxy_filters_hop_headers_and_streams_in_both_directions() {
    let (router, entry, fake) = setup().await;
    router.register(entry).unwrap();
    fake.unblock.notify_one();
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tx.send(Bytes::from_static(b"one")).await.unwrap();
    let mut response = tokio::time::timeout(
        Duration::from_secs(2),
        send(router, "/stream?x=1", Body::new(Chunks(rx))),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key("x-response-hop"));
    for name in STATIC_HOP_HEADERS {
        assert!(!response.headers().contains_key(name), "{name}");
    }
    assert_eq!(response.headers()["x-end-to-end"], "keep");
    assert_eq!(
        std::future::poll_fn(|cx| Pin::new(response.body_mut()).poll_frame(cx))
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap(),
        "one"
    );
    tx.send(Bytes::from_static(b"two")).await.unwrap();
    drop(tx);
    assert_eq!(
        std::future::poll_fn(|cx| Pin::new(response.body_mut()).poll_frame(cx))
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap(),
        "two"
    );
    assert!(
        std::future::poll_fn(|cx| Pin::new(response.body_mut()).poll_frame(cx))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn a_path_prefix_matches_whole_segments() {
    let (router, mut entry, fake) = setup().await;
    entry.path_prefix = "/api".into();
    router.register(entry).unwrap();
    assert_eq!(
        send(router.clone(), "/apix", Body::empty()).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(fake.activations.load(Ordering::SeqCst), 0);
    fake.unblock.notify_one();
    for path in ["/api", "/api/x"] {
        assert_eq!(
            send(router.clone(), path, Body::empty()).await.status(),
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn concurrent_admission_counts_open_bodies_and_recovers_when_they_close() {
    let (router, mut entry, fake) = setup().await;
    entry.max_concurrent = 1;
    router.register(entry).unwrap();
    fake.unblock.notify_one();
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tx.send(Bytes::from_static(b"first")).await.unwrap();
    let response = send(router.clone(), "/", Body::new(Chunks(rx))).await;
    assert_eq!(response.status(), StatusCode::OK);
    retry(send(router.clone(), "/", Body::empty()).await);
    drop(response);
    assert_eq!(
        send(router, "/", Body::empty()).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dead_backend_gets_retry_after_then_is_released_and_reactivated() {
    let (router, entry, fake, backend) = setup_with_backend().await;
    let target = SocketAddr::new(fake.address, entry.target_port);
    router.register(entry).unwrap();
    fake.unblock.notify_one();
    assert_eq!(
        send(router.clone(), "/", Body::empty()).await.status(),
        StatusCode::OK
    );
    backend.abort();
    assert!(backend.await.unwrap_err().is_cancelled());
    retry(send(router.clone(), "/", Body::empty()).await);
    router.reap().await;
    assert_eq!(fake.releases.load(Ordering::SeqCst), 1);
    let _replacement = serve_backend(TcpListener::bind(target).await.unwrap());
    fake.unblock.notify_one();
    assert_eq!(
        send(router, "/", Body::empty()).await.status(),
        StatusCode::OK
    );
    assert_eq!(fake.activations.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn activator_panic_does_not_leave_a_stale_activation() {
    let (router, entry, fake) = setup().await;
    router.register(entry).unwrap();
    fake.panic_next.store(true, Ordering::SeqCst);
    retry(send(router.clone(), "/", Body::empty()).await);
    fake.unblock.notify_one();
    assert_eq!(
        send(router, "/", Body::empty()).await.status(),
        StatusCode::OK
    );
    assert_eq!(fake.activations.load(Ordering::SeqCst), 2);
}

struct BrokenBody;

impl HttpBody for BrokenBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        std::task::Poll::Ready(Some(Err(std::io::Error::other("upload interrupted"))))
    }
}

#[tokio::test]
async fn rejects_oversize_and_broken_function_payloads_before_activation() {
    let (router, mut entry, fake) = setup().await;
    entry.backend = ServiceBackend::Function("work".into());
    router.register(entry).unwrap();
    // Supply the body as separate frames and let the router count the bytes.
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tx.send(Bytes::from(vec![1; 64 << 10])).await.unwrap();
    tx.send(Bytes::from_static(b"x")).await.unwrap();
    drop(tx);
    let oversize = send(router.clone(), "/", Body::new(Chunks(rx))).await;
    assert_eq!(oversize.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        send(router.clone(), "/", Body::new(BrokenBody))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(fake.activations.load(Ordering::SeqCst), 0);
    fake.unblock.notify_one();
    let answer = send(router, "/", Body::from(vec![1; 64 << 10])).await;
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(
        axum::body::to_bytes(answer.into_body(), 64 << 10)
            .await
            .unwrap()
            .len(),
        64 << 10
    );
}
