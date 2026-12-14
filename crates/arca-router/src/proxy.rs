use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version, header,
};
use hyper::body::{Frame, SizeHint};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

use super::{Lease, ProxyError, aborted};

fn connection_fields(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
        .map(<[u8]>::trim_ascii)
}

/// Whether the peer nominated a single WebSocket protocol for HTTP upgrade.
pub fn websocket_upgrade(headers: &HeaderMap) -> bool {
    let mut protocols = headers.get_all(header::UPGRADE).iter();
    protocols
        .next()
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && protocols.next().is_none()
        && connection_fields(headers).any(|name| name.eq_ignore_ascii_case(b"upgrade"))
}

/// Remove hop-by-hop fields and restore only the negotiated WebSocket upgrade.
pub fn sanitize_hop_headers(headers: &mut HeaderMap, upgrade: bool) {
    let nominated: Vec<_> = connection_fields(headers)
        .filter_map(|name| HeaderName::from_bytes(name).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    if upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
}

pub(super) async fn send(
    mut request: Request<Body>,
    target: SocketAddr,
    peer: IpAddr,
    from_edge: bool,
    lease: Lease,
    connect_timeout: Duration,
    response_header_timeout: Duration,
) -> Result<Response<Body>, ProxyError> {
    let host = request.headers().get(header::HOST).cloned();
    let abort = lease.abort.clone();
    let upgrade = request.method() == Method::GET
        && request.version() == Version::HTTP_11
        && websocket_upgrade(request.headers());
    let client = upgrade.then(|| hyper::upgrade::on(&mut request));
    sanitize_hop_headers(request.headers_mut(), upgrade);
    if let Some(host) = host {
        request.headers_mut().insert(header::HOST, host);
    }
    forwarded(request.headers_mut(), peer, from_edge);
    *request.version_mut() = Version::HTTP_11;
    *request.uri_mut() = request
        .uri()
        .path_and_query()
        .map_or("/", |part| part.as_str())
        .parse()
        .expect("request path and query is a valid URI");
    let connect = async {
        let stream = TcpStream::connect(target)
            .await
            .map_err(|_| ProxyError::DeadBackend)?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| ProxyError::DeadBackend)?;
        let disconnect = abort.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = aborted(disconnect) => {}
                _ = connection.with_upgrades() => {}
            }
        });
        sender.ready().await.map_err(|_| ProxyError::DeadBackend)?;
        Ok(sender)
    };
    let exchange = async {
        let mut sender = timeout(connect_timeout, connect)
            .await
            .map_err(|_| ProxyError::DeadBackend)??;
        let (finished, uploaded) = oneshot::channel();
        let request = request.map(|body| Upload::new(body, finished));
        let header_deadline = async {
            // Hyper can also drop the body if the upstream replies before reading it.
            let _ = uploaded.await;
            sleep(response_header_timeout).await;
        };
        let mut answer = tokio::select! {
            biased;
            answer = sender.send_request(request) => answer,
            () = header_deadline => return Err(ProxyError::ResponseTimeout),
        }
        .map_err(|error| {
            if error.is_user() {
                ProxyError::ClientError
            } else {
                ProxyError::UpstreamError
            }
        })?;
        let switched = answer.status() == StatusCode::SWITCHING_PROTOCOLS;
        if switched {
            let client = client
                .filter(|_| websocket_upgrade(answer.headers()))
                .ok_or(ProxyError::UpstreamError)?;
            let upstream = hyper::upgrade::on(&mut answer);
            // A 101 has no response body. Hold the lease until the tunnel closes or the app drains.
            tokio::spawn(async move {
                tokio::select! {
                    () = aborted(lease.abort.clone()) => {}
                    () = async {
                        if let Ok((client, upstream)) = tokio::try_join!(client, upstream) {
                            let _ = tokio::io::copy_bidirectional(
                                &mut TokioIo::new(client), &mut TokioIo::new(upstream),
                            ).await;
                        }
                    } => {}
                }
            });
            sanitize_hop_headers(answer.headers_mut(), true);
            return Ok(answer.map(|_| Body::empty()));
        }
        sanitize_hop_headers(answer.headers_mut(), false);
        Ok(answer.map(|body| leased(Body::new(Guarded(body)), lease)))
    };
    tokio::select! {
        biased;
        () = aborted(abort.clone()) => Err(ProxyError::Draining),
        answer = exchange => answer,
    }
}

struct Upload {
    body: Guarded<Body>,
    finished: Option<oneshot::Sender<()>>,
}

impl Upload {
    fn new(body: Body, finished: oneshot::Sender<()>) -> Self {
        let mut upload = Self {
            body: Guarded(body),
            finished: Some(finished),
        };
        if upload.is_end_stream() {
            upload.finish();
        }
        upload
    }

    fn finish(&mut self) {
        if let Some(finished) = self.finished.take() {
            let _ = finished.send(());
        }
    }
}

impl HttpBody for Upload {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if matches!(&frame, Poll::Ready(None))
            || matches!(&frame, Poll::Ready(Some(Ok(frame))) if frame.is_trailers() || self.is_end_stream())
        {
            self.finish();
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

fn forwarded(headers: &mut HeaderMap, peer: IpAddr, from_edge: bool) {
    headers.remove("forwarded");
    headers.remove("x-forwarded-host");
    let mut chain: Vec<IpAddr> = if from_edge {
        headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .filter_map(|ip| ip.trim().parse().ok())
            .collect()
    } else {
        Vec::new()
    };
    chain.push(peer);
    let chain = chain
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_str(&chain).expect("IP address list"),
    );
    let proto = if from_edge
        && headers
            .get("x-forwarded-proto")
            .is_some_and(|value| value == "https")
    {
        "https"
    } else {
        "http"
    };
    headers.insert("x-forwarded-proto", HeaderValue::from_static(proto));
}

pub(super) fn leased(body: Body, lease: Lease) -> Body {
    if body.is_end_stream() {
        return body;
    }
    Body::new(Leased {
        body,
        abort: Box::pin(aborted(lease.abort.clone())),
        lease: Some(lease),
    })
}

struct Leased {
    body: Body,
    abort: Pin<Box<dyn Future<Output = ()> + Send>>,
    lease: Option<Lease>,
}

impl HttpBody for Leased {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.lease.is_none() {
            return Poll::Ready(None);
        }
        if self.abort.as_mut().poll(cx).is_ready() {
            self.lease.take();
            self.body = Body::empty();
            return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::other(
                "workload was drained",
            )))));
        }
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if self.body.is_end_stream() || matches!(frame, Poll::Ready(None | Some(Err(_)))) {
            self.lease.take();
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.lease.is_none() || self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

struct Guarded<B>(B);

impl<B: HttpBody<Data = Bytes> + Unpin> HttpBody for Guarded<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut self.0).poll_frame(cx).map(|frame| {
            frame.map(|frame| {
                frame.map(|frame| match frame.into_trailers() {
                    Ok(mut trailers) => {
                        sanitize_hop_headers(&mut trailers, false);
                        Frame::trailers(trailers)
                    }
                    Err(frame) => frame,
                })
            })
        })
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }
}
