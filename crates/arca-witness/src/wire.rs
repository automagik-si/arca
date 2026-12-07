use crate::{
    Error, LeaseStore, MAX_FRAME_BYTES, Refusal, Request, Response, SignedLease, WITNESS_ALPN,
    verify_lease,
};
use arca_link::{Config, Link, Network, State, StreamHandler};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{
    EndpointId, SecretKey,
    endpoint::{ReadToEndError, RecvStream, SendStream},
};
use std::{io::Read, sync::Arc, time::Duration};
use tokio::{
    sync::Mutex,
    time::{Instant, sleep, timeout},
};

const ATTEMPTS: u8 = 8;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Start a Link with one authenticated witness request per connection.
pub async fn serve(state: State, config: Config, network: Network) -> Result<Link, Error> {
    let store = Arc::new(Mutex::new(LeaseStore::open(state.clone())?));
    let handler: StreamHandler =
        Arc::new(move |peer, send, recv| Box::pin(respond(store.clone(), peer, send, recv)));
    Ok(Link::start_with_handler(state, config, network, Some((WITNESS_ALPN, handler))).await?)
}

async fn respond(
    store: Arc<Mutex<LeaseStore>>,
    peer: EndpointId,
    mut send: SendStream,
    mut recv: RecvStream,
) -> arca_link::Result<()> {
    let refused = arca_link::Error::Runtime("witness stream failed");
    let request = match timeout(IO_TIMEOUT, recv.read_to_end(MAX_FRAME_BYTES)).await {
        Ok(Ok(bytes)) => serde_json::from_slice::<Request>(&bytes).ok(),
        Ok(Err(ReadToEndError::TooLong)) => None,
        _ => return Err(refused),
    };
    let response = match request {
        Some(request) => {
            // Wait in the guarded Link task. Keep the lock with the disk job
            // after a timeout so blocked writes cannot queue blocking workers.
            let store = store.lock_owned().await;
            tokio::task::spawn_blocking(move || store.handle(peer, request))
                .await
                .map_err(|_| arca_link::Error::Runtime("witness judge failed"))?
        }
        None => Response::Refused {
            reason: Refusal::InvalidFrame,
        },
    };
    let bytes =
        encode(&response).map_err(|_| arca_link::Error::Runtime("invalid witness reply"))?;
    timeout(IO_TIMEOUT, send.write_all(&bytes))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(refused)?;
    send.finish()
        .map_err(|_| arca_link::Error::Runtime("witness stream failed"))
}

fn encode(message: &impl serde::Serialize) -> Result<Vec<u8>, Error> {
    let bytes = serde_json::to_vec(message).map_err(|_| Error::InvalidFrame)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Error::InvalidFrame);
    }
    Ok(bytes)
}

/// Parse a bounded JSON lease for offline use.
pub fn read_lease(reader: impl Read) -> Result<SignedLease, Error> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_FRAME_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Error::InvalidFrame);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::InvalidFrame)
}

pub struct WitnessClient<'a> {
    link: &'a Link,
    witness_peer: &'a str,
    expected_witness: EndpointId,
}

impl<'a> WitnessClient<'a> {
    /// Pin the judge identity across retries and changes to the Link peer list.
    pub fn new(link: &'a Link, witness_peer: &'a str, expected_witness: EndpointId) -> Self {
        Self {
            link,
            witness_peer,
            expected_witness,
        }
    }

    /// Start timing before calling this method. Use a recovered grant's `remaining_ms`
    /// when present, or the signed lease's `ttl_ms` for a fresh grant.
    pub async fn request(&self, request: Request) -> Result<Response, Error> {
        request_with(self.link.endpoint().id(), request, async |bytes| {
            self.exchange(bytes).await
        })
        .await
    }

    async fn exchange(&self, bytes: &[u8]) -> Result<(EndpointId, Response), Error> {
        let connection = self
            .link
            .connect(self.witness_peer, WITNESS_ALPN)
            .await
            .map_err(|_| Error::Unreachable)?;
        let remote = connection.remote_id();
        if remote != self.expected_witness {
            connection.close(1u32.into(), b"unexpected witness");
            return Err(Error::UnexpectedWitness);
        }
        let (mut send, mut recv) = connection.open_bi().await.map_err(|_| Error::Unreachable)?;
        send.write_all(bytes)
            .await
            .map_err(|_| Error::Unreachable)?;
        send.finish().map_err(|_| Error::Unreachable)?;
        let reply = recv
            .read_to_end(MAX_FRAME_BYTES)
            .await
            .map_err(|err| match err {
                ReadToEndError::TooLong => Error::InvalidFrame,
                _ => Error::Unreachable,
            })?;
        connection.close(0u32.into(), b"done");
        let response = serde_json::from_slice(&reply).map_err(|_| Error::InvalidFrame)?;
        Ok((remote, response))
    }
}

fn prepare_request(mut request: Request) -> Request {
    if let Request::Claim { request_id, .. } = &mut request {
        *request_id = Some(URL_SAFE_NO_PAD.encode(&SecretKey::generate().to_bytes()[..16]));
    }
    request
}

async fn request_with(
    caller: EndpointId,
    request: Request,
    mut exchange: impl AsyncFnMut(&[u8]) -> Result<(EndpointId, Response), Error>,
) -> Result<Response, Error> {
    let started = Instant::now();
    let request = prepare_request(request);
    let bytes = encode(&request)?;
    for attempt in 0..ATTEMPTS {
        match timeout(ATTEMPT_TIMEOUT, exchange(&bytes)).await {
            Ok(Ok((remote, response))) => {
                return accept_reply(
                    caller,
                    remote,
                    &request,
                    response,
                    attempt > 0,
                    started.elapsed(),
                );
            }
            Ok(Err(Error::Unreachable)) | Err(_) => {}
            Ok(Err(err)) => return Err(err),
        }
        if attempt + 1 < ATTEMPTS {
            let jitter = u64::from(caller.as_bytes()[usize::from(attempt)] % 35);
            sleep(Duration::from_millis((20 << attempt) + jitter)).await;
        }
    }
    Err(Error::Unreachable)
}

fn accept_reply(
    caller: EndpointId,
    remote: EndpointId,
    request: &Request,
    response: Response,
    retried: bool,
    elapsed: Duration,
) -> Result<Response, Error> {
    let witness = remote.to_string();
    let valid = |lease: &SignedLease, cluster: &str, resource: &str| {
        lease.cluster_id == cluster
            && lease.resource_id == resource
            && verify_lease(&witness, lease).is_ok()
    };
    match (request, &response) {
        (
            Request::Claim {
                cluster_id,
                resource_id,
                expected_epoch,
                fence_target_node_id,
                ttl_ms,
                request_id,
                ..
            },
            _,
        ) => {
            let matches = |lease: &SignedLease| {
                lease.holder_node_id == caller.to_string()
                    && expected_epoch.checked_add(1) == Some(lease.epoch)
                    && lease.fence_target_node_id == *fence_target_node_id
                    && lease.ttl_ms == *ttl_ms
            };
            match response {
                Response::Granted {
                    ref lease,
                    remaining_ms: None,
                } if valid(lease, cluster_id, resource_id) && matches(lease) => {}
                Response::Conflict {
                    current_epoch,
                    current_lease: Some(ref lease),
                    active,
                    remaining_ms,
                    request_id: ref committed_request_id,
                } if current_epoch == lease.epoch && valid(lease, cluster_id, resource_id) => {
                    let budget = remaining_ms.min(lease.ttl_ms);
                    if active
                        && retried
                        && request_id.is_some()
                        && request_id == committed_request_id
                        && matches(lease)
                        && elapsed < Duration::from_millis(budget)
                    {
                        return Ok(Response::Granted {
                            lease: lease.clone(),
                            remaining_ms: Some(budget),
                        });
                    }
                }
                Response::Conflict {
                    current_epoch: 0,
                    current_lease: None,
                    active: false,
                    remaining_ms: 0,
                    request_id: None,
                } => {}
                Response::LeaseHeld {
                    ref lease,
                    retry_after_ms,
                } if valid(lease, cluster_id, resource_id)
                    && lease.epoch == *expected_epoch
                    && lease.holder_node_id != caller.to_string()
                    && retry_after_ms > 0 => {}
                Response::Refused { .. } => {}
                _ => return Err(Error::InvalidFrame),
            }
        }
        (Request::Release { epoch, .. }, Response::Released { epoch: current })
            if epoch == current => {}
        (
            Request::Inspect {
                cluster_id,
                resource_id,
            },
            Response::Inspected {
                epoch,
                lease: Some(lease),
                ..
            },
        ) if *epoch == lease.epoch && valid(lease, cluster_id, resource_id) => {}
        (
            Request::Inspect { .. },
            Response::Inspected {
                epoch: 0,
                lease: None,
                active: false,
            },
        ) => {}
        (
            Request::Ping,
            Response::Pong {
                witness_node_id, ..
            },
        ) if *witness_node_id == witness => {}
        (_, Response::Refused { .. }) => {}
        _ => return Err(Error::InvalidFrame),
    }
    Ok(response)
}

#[cfg(test)]
mod tests;
