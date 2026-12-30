//! Full snapshots converge membership without requiring every member to be online.
use crate::{
    PEERS_ALPN, Result, State,
    pairing::{read_line_bounded, write_line_bounded},
    path::Hints,
    runtime,
    server::{Connections, sweep},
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

/// Merges what another member knows and applies it to the open connections, as one piece of work on the files.
pub(crate) fn merge(
    state: &State,
    connections: &Connections,
    snapshot: Snapshot,
    own_id: &str,
) -> Result<bool> {
    let changed = state.merge(snapshot, own_id)?;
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
    let operation = async {
        let connection = runtime(
            endpoint
                .connect(named.dial(&peer.name, peer.addr()?), PEERS_ALPN)
                .await,
        )?;
        named.track(&connection);
        let result: Result<Snapshot> = async {
            let (mut send, mut recv) = runtime(connection.open_bi().await)?;
            let snapshot = state.blocking(State::snapshot).await?;
            write_line_bounded(&mut send, &snapshot, LINE_LIMIT).await?;
            runtime(send.finish())?;
            receive(&mut recv).await
        }
        .await;
        connection.close(0u32.into(), b"done");
        result
    };
    let snapshot = runtime(timeout(peer_timeout, operation).await)??;
    // The deadline is for the other member. A merge that has begun is waited for, so its outcome is known.
    let own_id = endpoint.id().to_string();
    state
        .blocking(move |state| merge(state, &connections, snapshot, &own_id))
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
