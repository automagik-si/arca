use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, Response, Version, header};
use hyper::body::{Frame, SizeHint};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

use super::{Lease, ProxyError, aborted};

fn strip_hop(headers: &mut HeaderMap) {
    let nominated: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
        .filter_map(|name| HeaderName::from_bytes(name.trim_ascii()).ok())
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
}

pub(super) async fn send(
    mut request: Request<Body>,
    target: SocketAddr,
    peer: IpAddr,
    from_edge: bool,
    abort: watch::Receiver<bool>,
) -> Result<Response<Body>, ProxyError> {
    let host = request.headers().get(header::HOST).cloned();
    strip_hop(request.headers_mut());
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
    let exchange = async {
        let stream = TcpStream::connect(target)
            .await
            .map_err(|_| ProxyError::Upstream)?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| ProxyError::Upstream)?;
        let disconnect = abort.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = aborted(disconnect) => {}
                _ = connection => {}
            }
        });
        let request = request.map(|body| Body::new(Guarded(body)));
        let answer = sender.send_request(request).await.map_err(|error| {
            // A client upload that failed is not evidence of a dead backend.
            if error.is_user() {
                ProxyError::Draining
            } else {
                ProxyError::Upstream
            }
        })?;
        let (mut parts, body) = answer.into_parts();
        strip_hop(&mut parts.headers);
        Ok(Response::from_parts(parts, Body::new(Guarded(body))))
    };
    tokio::select! {
        biased;
        () = aborted(abort.clone()) => Err(ProxyError::Draining),
        answer = timeout(Duration::from_secs(15), exchange) => {
            answer.unwrap_or(Err(ProxyError::Upstream))
        }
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
                        strip_hop(&mut trailers);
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
