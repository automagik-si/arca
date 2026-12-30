//! Full snapshots converge membership without requiring every member to be online.
use crate::{
    PEERS_ALPN, Result, State,
    pairing::{read_line_bounded, write_line_bounded},
    path::Hints,
    runtime,
    server::{Connections, admit, sweep},
    state::Snapshot,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use iroh::{Endpoint, endpoint::RecvStream};
use std::{collections::BTreeSet, time::Duration};
use tokio::time::timeout;

pub(crate) const LINE_LIMIT: usize = 64 * 1024;

/// Reads the snapshot another member sends.
pub(crate) async fn receive(recv: &mut RecvStream) -> Result<Snapshot> {
    runtime(serde_json::from_slice(
        &read_line_bounded(recv, LINE_LIMIT).await?,
    ))
}

/// Merges what the member `sender_id` knows and applies it to the open connections, as one piece of work on the files.
pub(crate) fn merge(
    state: &State,
    connections: &Connections,
    snapshot: Snapshot,
    own_id: &str,
    sender_id: &str,
) -> Result<bool> {
    let changed = state.merge_from(snapshot, own_id, sender_id)?;
    if changed {
        sweep(state, connections);
    }
    Ok(changed)
}

pub(crate) const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

async fn exchange(
    endpoint: Endpoint,
    state: State,
    named: Hints,
    connections: Connections,
    peer: crate::Peer,
    peer_timeout: Duration,
) -> Result<bool> {
    let mut registered = None;
    let operation = async {
        let connection = runtime(
            endpoint
                .connect(named.dial(&peer.name, peer.addr()?), PEERS_ALPN)
                .await,
        )?;
        registered = Some(connection.stable_id());
        let result: Result<_> = async {
            // The peer may have been removed since the members were read.
            admit(&state, &connections, &connection).await?;
            named.track(&connection);
            let (mut send, mut recv) = runtime(connection.open_bi().await)?;
            let snapshot = state.blocking(State::snapshot).await?;
            write_line_bounded(&mut send, &snapshot, LINE_LIMIT).await?;
            runtime(send.finish())?;
            let snapshot = receive(&mut recv).await?;
            Ok((snapshot, connection.remote_id().to_string()))
        }
        .await;
        connection.close(0u32.into(), b"done");
        result
    };
    let exchanged = timeout(peer_timeout, operation).await;
    if let Some(id) = registered {
        connections.forget(id);
    }
    let (snapshot, sender_id) = runtime(exchanged)??;
    // The deadline is for the other member. A merge that has begun is waited for, so its outcome is known.
    let own_id = endpoint.id().to_string();
    state
        .blocking(move |state| merge(state, &connections, snapshot, &own_id, &sender_id))
        .await
}

/// Try each member, including newly learned members, once. Offline peers are harmless.
pub(crate) async fn sync(
    endpoint: &Endpoint,
    state: &State,
    named: &Hints,
    connections: &Connections,
) -> Result<bool> {
    sync_within(endpoint, state, named, connections, EXCHANGE_TIMEOUT).await
}

/// Like [`sync`], bounding each per-peer exchange by `peer_timeout`.
///
/// The exchanges are part of this future and not tasks of their own: once it is dropped, none of them is left to begin
/// work on the files.
pub(crate) async fn sync_within(
    endpoint: &Endpoint,
    state: &State,
    named: &Hints,
    connections: &Connections,
    peer_timeout: Duration,
) -> Result<bool> {
    let own_id = endpoint.id().to_string();
    let mut attempted = BTreeSet::new();
    let mut changed = false;
    loop {
        // The sweep lets newly learned members be dialled. The last round finds none, so a sync ends with a sweep.
        let applied = connections.clone();
        let members = move |state: &State| {
            sweep(state, &applied);
            state.peers()
        };
        let peers: Vec<_> = state
            .blocking(members)
            .await?
            .into_iter()
            .filter(|p| p.id != own_id && attempted.insert(p.id.clone()))
            .collect();
        if peers.is_empty() {
            break;
        }
        let mut exchanges = FuturesUnordered::new();
        for peer in peers {
            if exchanges.len() == 16 {
                changed |= matches!(exchanges.next().await, Some(Ok(true)));
            }
            exchanges.push(exchange(
                endpoint.clone(),
                state.clone(),
                named.clone(),
                connections.clone(),
                peer,
                peer_timeout,
            ));
        }
        while let Some(result) = exchanges.next().await {
            changed |= matches!(result, Ok(true));
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Peer};
    use iroh::{EndpointAddr, RelayMode, SecretKey, endpoint::presets};
    use iroh_tickets::endpoint::EndpointTicket;
    use std::net::{Ipv4Addr, SocketAddr};

    async fn endpoint() -> Endpoint {
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .alpns(vec![PEERS_ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    /// The record of `other` as a peer, and files of `own` that list it.
    fn paired(own: &Endpoint, other: &Endpoint) -> (Peer, State) {
        let addr = EndpointAddr::new(other.id()).with_ip_addr(other.bound_sockets()[0]);
        let peer = Peer {
            id: other.id().to_string(),
            name: "peer".to_string(),
            paired: 1,
            seen: 1,
            ticket: Some(EndpointTicket::new(addr).to_string()),
        };
        let id = own.id().to_string();
        let dir = std::env::temp_dir().join(format!("arca-mesh-{}", &id[..16]));
        let state = State::new(dir).unwrap();
        state.write("peers.json", &[&peer]).unwrap();
        (peer, state)
    }

    /// The members are read before they are dialled. A peer removed in between was once synced with all the same.
    #[tokio::test]
    async fn a_peer_removed_before_it_is_dialled_is_not_synced_with() {
        let (own, other) = (endpoint().await, endpoint().await);
        let (peer, state) = paired(&own, &other);
        let introduced = Snapshot {
            peers: vec![Peer {
                id: SecretKey::from_bytes(&[7; 32]).public().to_string(),
                ticket: None,
                ..peer.clone()
            }],
            removed: vec![],
        };
        // This peer answers a sync, so only the admission stands between its snapshot and the files.
        let answering = tokio::spawn({
            let other = other.clone();
            async move {
                let connection = runtime(other.accept().await.unwrap().await)?;
                let (mut send, mut recv) = runtime(connection.accept_bi().await)?;
                receive(&mut recv).await?;
                write_line_bounded(&mut send, &introduced, LINE_LIMIT).await?;
                runtime(send.finish())?;
                connection.closed().await;
                Ok::<_, crate::Error>(())
            }
        });
        assert_eq!(state.remove("peer").unwrap(), 1);
        let result = exchange(
            own.clone(),
            state.clone(),
            Hints::new(&Config::default()),
            Connections::default(),
            peer,
            EXCHANGE_TIMEOUT,
        )
        .await;
        assert_eq!(result.unwrap_err().to_string(), "not paired");
        assert!(state.peers().unwrap().is_empty());
        answering.abort();
        own.close().await;
        other.close().await;
        std::fs::remove_dir_all(state.dir()).unwrap();
    }

    /// The connection of a sync was once not on record, so the removal of its peer left it open.
    #[tokio::test]
    async fn a_removal_ends_the_sync_with_the_removed_peer() {
        let (own, other) = (endpoint().await, endpoint().await);
        let (peer, state) = paired(&own, &other);
        // This peer takes the connection and never answers.
        let silent = tokio::spawn({
            let other = other.clone();
            async move {
                let connection = other.accept().await.unwrap().await.unwrap();
                connection.closed().await
            }
        });
        let connections = Connections::default();
        let exchanging = tokio::spawn(exchange(
            own.clone(),
            state.clone(),
            Hints::new(&Config::default()),
            connections.clone(),
            peer,
            Duration::from_secs(90),
        ));
        let admitted = async {
            while state.peers().unwrap()[0].seen == 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(Duration::from_secs(30), admitted)
            .await
            .expect("the sync was never admitted");
        assert_eq!(state.remove("peer").unwrap(), 1);
        sweep(&state, &connections);
        let ended = timeout(Duration::from_secs(30), exchanging)
            .await
            .expect("the sync outlived the removal of its peer");
        assert!(ended.unwrap().is_err());
        let closed = timeout(Duration::from_secs(30), silent)
            .await
            .expect("the removed peer is still connected")
            .unwrap();
        assert!(closed.to_string().contains("not paired"), "{closed}");
        own.close().await;
        other.close().await;
        std::fs::remove_dir_all(state.dir()).unwrap();
    }
}
