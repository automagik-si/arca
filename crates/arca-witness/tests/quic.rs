use arca_link::{Config, Link, Network, PairLink, State};
use arca_witness::{
    DEFAULT_TTL_MS, MAX_FRAME_BYTES, Refusal, Request, Response, WITNESS_ALPN, WitnessClient,
    serve, verify_lease,
};
use iroh::{EndpointAddr, SecretKey};
use std::{fs, path::PathBuf, time::Duration};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "aw-quic-{}",
            &SecretKey::generate().public().to_string()[..12]
        )))
    }

    fn state(&self, name: &str) -> State {
        State::new(self.0.join(name)).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(name: &str) -> Config {
    Config {
        name: Some(name.into()),
        ..Config::default()
    }
}

fn claim(expected_epoch: u64, target: Option<String>) -> Request {
    Request::Claim {
        cluster_id: "cluster".into(),
        resource_id: "tenant/ws".into(),
        expected_epoch,
        holder_node_id: None,
        fence_target_node_id: target,
        ttl_ms: DEFAULT_TTL_MS,
        request_id: None,
    }
}

async fn pair(node: &Link, state: &State) {
    let code = state.pair(10).unwrap();
    node.join(&PairLink::parse(&code.link).unwrap())
        .await
        .unwrap();
}

async fn send_frame(node: &Link, bytes: &[u8]) -> Response {
    let connection = node.connect("witness", WITNESS_ALPN).await.unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(bytes).await.unwrap();
    send.finish().unwrap();
    let response =
        serde_json::from_slice(&recv.read_to_end(MAX_FRAME_BYTES).await.unwrap()).unwrap();
    connection.close(0u32.into(), b"done");
    response
}

#[tokio::test]
async fn quic_authentication_bounds_and_a_single_grant_under_concurrent_claims() {
    tokio::time::timeout(Duration::from_secs(30), exercise_quic())
        .await
        .expect("QUIC integration deadline");
}

async fn exercise_quic() {
    let tmp = Temp::new();
    let state = tmp.state("w");
    let w = serve(state.clone(), config("witness"), Network::local())
        .await
        .unwrap();
    let a = Link::start(tmp.state("a"), config("node-a"), Network::local())
        .await
        .unwrap();
    let b = Link::start(tmp.state("b"), config("node-b"), Network::local())
        .await
        .unwrap();
    let rogue = Link::start(tmp.state("r"), config("rogue"), Network::local())
        .await
        .unwrap();
    pair(&a, &state).await;
    pair(&b, &state).await;
    let addr = EndpointAddr::new(w.endpoint().id()).with_ip_addr(w.endpoint().bound_sockets()[0]);
    let reason = match rogue.endpoint().connect(addr, WITNESS_ALPN).await {
        Ok(connection) => connection.closed().await,
        Err(
            iroh::endpoint::ConnectError::Connection { source, .. }
            | iroh::endpoint::ConnectError::Connecting {
                source: iroh::endpoint::ConnectingError::ConnectionError { source, .. },
                ..
            },
        ) => source,
        Err(error) => panic!("expected admission refusal: {error}"),
    };
    assert!(matches!(
        reason,
        iroh::endpoint::ConnectionError::ApplicationClosed(close) if close.reason.as_ref() == b"not paired"
    ));

    let a_id = a.endpoint().id().to_string();
    let b_id = b.endpoint().id().to_string();
    let witness = w.endpoint().id();
    let witness_id = witness.to_string();
    let client_a = WitnessClient::new(&a, "witness", witness);
    let client_b = WitnessClient::new(&b, "witness", witness);
    let wrong_witness = WitnessClient::new(&a, "witness", b.endpoint().id());
    assert!(matches!(
        wrong_witness.request(claim(0, None)).await,
        Err(arca_witness::Error::UnexpectedWitness)
    ));
    assert!(matches!(client_a.request(Request::Ping).await.unwrap(),
            Response::Pong { witness_node_id, resource_count: 0, .. } if witness_node_id == witness_id));

    let json_claim = |extra: serde_json::Value| {
        let mut request = serde_json::json!({
            "op": "claim", "clusterId": "cluster", "resourceId": "tenant/ws", "expectedEpoch": 0,
        });
        request
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::to_vec(&request).unwrap()
    };
    for (extra, reason) in [
        (
            serde_json::json!({"holderNodeId": b_id}),
            Refusal::HolderMismatch,
        ),
        (
            serde_json::json!({"holderNodeId": witness_id}),
            Refusal::HolderMismatch,
        ),
        (
            serde_json::json!({"fenceTargetNodeId": a_id}),
            Refusal::InvalidFenceTarget,
        ),
        (
            serde_json::json!({"fenceTargetNodeId": witness_id}),
            Refusal::InvalidFenceTarget,
        ),
        (
            serde_json::json!({"resourceId": "tenant/\0ws"}),
            Refusal::InvalidResource,
        ),
        (
            serde_json::json!({"clusterId": "x".repeat(129)}),
            Refusal::InvalidResource,
        ),
        (serde_json::json!({"ttlMs": 999}), Refusal::InvalidTtl),
        (serde_json::json!({"ttlMs": 300001}), Refusal::InvalidTtl),
        (serde_json::json!({"extra": true}), Refusal::InvalidFrame),
    ] {
        assert_eq!(
            send_frame(&a, &json_claim(extra)).await,
            Response::Refused { reason }
        );
    }
    let exact = serde_json::to_vec(&Request::Ping).unwrap();
    let mut padded = exact;
    padded.resize(MAX_FRAME_BYTES, b' ');
    assert!(matches!(
        send_frame(&a, &padded).await,
        Response::Pong {
            resource_count: 0,
            ..
        }
    ));
    padded.push(b' ');
    assert_eq!(
        send_frame(&a, &padded).await,
        Response::Refused {
            reason: Refusal::InvalidFrame
        }
    );

    let (ra, rb) = tokio::join!(
        client_a.request(claim(0, None)),
        client_b.request(claim(0, None))
    );
    let (lease, winner, loser) = match (ra.unwrap(), rb.unwrap()) {
        (
            Response::Granted { lease, .. },
            Response::Conflict {
                current_epoch: 1, ..
            },
        ) => (lease, &client_a, &client_b),
        (
            Response::Conflict {
                current_epoch: 1, ..
            },
            Response::Granted { lease, .. },
        ) => (lease, &client_b, &client_a),
        responses => panic!("expected exactly one epoch 1 grant: {responses:?}"),
    };
    assert_eq!(lease.epoch, 1);
    verify_lease(&witness_id, &lease).unwrap();
    assert!(
        matches!(loser.request(claim(1, Some(lease.holder_node_id.clone()))).await.unwrap(),
            Response::LeaseHeld { lease: held, retry_after_ms } if held == lease && retry_after_ms > 0)
    );

    let release = Request::Release {
        cluster_id: "cluster".into(),
        resource_id: "tenant/ws".into(),
        epoch: 1,
    };
    assert_eq!(
        loser.request(release.clone()).await.unwrap(),
        Response::Refused {
            reason: Refusal::NotHolder
        }
    );
    assert_eq!(
        winner.request(release).await.unwrap(),
        Response::Released { epoch: 1 }
    );
    assert_eq!(
        loser.request(claim(1, None)).await.unwrap(),
        Response::Refused {
            reason: Refusal::FenceTargetRequired
        }
    );
    let Response::Granted { lease: next, .. } = loser
        .request(claim(1, Some(lease.holder_node_id)))
        .await
        .unwrap()
    else {
        panic!("fenced prior holder should allow takeover");
    };
    assert_eq!(next.epoch, 2);
    verify_lease(&witness_id, &next).unwrap();
    assert!(matches!(
        send_frame(&a, &json_claim(serde_json::json!({"resourceId": "tenant/default"}))).await,
        Response::Granted { lease, .. } if lease.ttl_ms == DEFAULT_TTL_MS && lease.holder_node_id == a_id
    ));
    let release_a = Request::Release {
        cluster_id: "cluster".into(),
        resource_id: "tenant/default".into(),
        epoch: 1,
    };
    assert_eq!(
        client_a.request(release_a).await.unwrap(),
        Response::Released { epoch: 1 }
    );
    let takeover_b = Request::Claim {
        cluster_id: "cluster".into(),
        resource_id: "tenant/default".into(),
        expected_epoch: 1,
        holder_node_id: None,
        fence_target_node_id: Some(a_id),
        ttl_ms: DEFAULT_TTL_MS,
        request_id: None,
    };
    assert!(matches!(client_b.request(takeover_b).await.unwrap(),
        Response::Granted { lease, .. } if lease.holder_node_id == b_id && lease.epoch == 2
    ));
    a.shutdown().await;
    b.shutdown().await;
    rogue.shutdown().await;
    w.shutdown().await;
}
