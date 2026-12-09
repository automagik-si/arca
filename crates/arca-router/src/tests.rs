use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::body::HttpBody as _;
use tokio::net::TcpListener;
use tokio::sync::Notify;

use super::*;

struct Fake {
    activations: AtomicUsize,
    releases: AtomicUsize,
    fail: AtomicBool,
    started: Notify,
    unblock: Notify,
    address: IpAddr,
}

impl Activator for Fake {
    fn activate<'a>(&'a self, _: &'a RouteEntry, deadline: Instant) -> Operation<'a, Instance> {
        Box::pin(async move {
            self.activations.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            timeout_at(deadline, self.unblock.notified())
                .await
                .map_err(|_| "deadline")?;
            if self.fail.load(Ordering::SeqCst) {
                return Err("pool exhausted".into());
            }
            Ok(Instance::App(self.address))
        })
    }

    fn drain_and_release<'a>(&'a self, _: &'a RouteEntry, _: &'a Instance) -> Operation<'a, ()> {
        Box::pin(async move {
            self.releases.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

async fn setup() -> (Router, RouteEntry, Arc<Fake>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = axum::Router::new().fallback(|request: Request<Body>| async move {
        let (parts, body) = request.into_parts();
        if parts.uri.path() == "/stream" {
            assert_eq!(parts.uri.path_and_query().unwrap().as_str(), "/stream?x=1");
            assert_eq!(parts.headers[header::HOST], "EXAMPLE.test:443");
            assert_eq!(parts.headers["x-forwarded-for"], "192.0.2.3");
            assert_eq!(parts.headers["x-forwarded-proto"], "https");
            assert!(!parts.headers.contains_key("x-request-hop"));
        }
        Response::builder()
            .status(StatusCode::OK)
            .header("connection", "x-response-hop")
            .header("x-response-hop", "strip")
            .header("x-end-to-end", "keep")
            .body(body)
            .unwrap()
    });
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fake = Arc::new(Fake {
        activations: AtomicUsize::new(0),
        releases: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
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
        activation_deadline: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(60),
        max_queue_depth: 1,
        max_concurrent: 2,
    };
    (Router::new(fake.clone()), route, fake)
}

fn request(path: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, "EXAMPLE.test:443")
        .header(header::CONNECTION, "x-request-hop")
        .header("x-request-hop", "strip")
        .header("x-forwarded-for", "fake")
        .body(body)
        .unwrap()
}

async fn send(router: Router, path: &str, body: Body) -> Response<Body> {
    router
        .handle(request(path, body), "192.0.2.3".parse().unwrap(), "https")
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
