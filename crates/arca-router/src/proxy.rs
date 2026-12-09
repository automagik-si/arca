use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes, HttpBody};
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Version, header,
};
use hyper::body::{Frame, SizeHint};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use super::{Lease, response, unavailable};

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
    scheme: &'static str,
    deadline: Instant,
) -> Response<Body> {
    let host = request.headers().get(header::HOST).cloned();
    strip_hop(request.headers_mut());
    if let Some(host) = host {
        request.headers_mut().insert(header::HOST, host);
    }
    request.headers_mut().remove("forwarded");
    request.headers_mut().remove("x-forwarded-host");
    request.headers_mut().insert(
        "x-forwarded-for",
        HeaderValue::from_str(&peer.to_string()).expect("IP address is a valid header"),
    );
    request
        .headers_mut()
        .insert("x-forwarded-proto", HeaderValue::from_static(scheme));
    *request.version_mut() = Version::HTTP_11;
    *request.uri_mut() = request
        .uri()
        .path_and_query()
        .map_or("/", |part| part.as_str())
        .parse()
        .expect("request path and query is a valid URI");
    let connect = async {
        let stream = TcpStream::connect(target).await?;
        hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(std::io::Error::other)
    };
    let (mut sender, connection) = match timeout_at(deadline, connect).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(_)) => return response(StatusCode::BAD_GATEWAY),
        Err(_) => return unavailable(),
    };
    tokio::spawn(connection);
    let request = request.map(|body| Body::new(Guarded { body, lease: None }));
    let Ok(answer) = sender.send_request(request).await else {
        return response(StatusCode::BAD_GATEWAY);
    };
    let (mut parts, body) = answer.into_parts();
    strip_hop(&mut parts.headers);
    Response::from_parts(parts, Body::new(Guarded { body, lease: None }))
}

pub(super) fn leased(body: Body, lease: Lease) -> Body {
    Body::new(Guarded {
        body,
        lease: Some(lease),
    })
}

struct Guarded<B> {
    body: B,
    lease: Option<Lease>,
}

impl<B: HttpBody<Data = Bytes> + Unpin> HttpBody for Guarded<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match Pin::new(&mut self.body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let frame = match frame.into_trailers() {
                    Ok(mut trailers) => {
                        strip_hop(&mut trailers);
                        Frame::trailers(trailers)
                    }
                    Err(frame) => frame,
                };
                if self.body.is_end_stream() {
                    self.lease.take();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(result) => {
                self.lease.take();
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
