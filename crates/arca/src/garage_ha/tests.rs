#![forbid(unsafe_code)]

use serde_json::{Value, json};

use super::*;

fn specs() -> Vec<GarageNodeSpec> {
    ('a'..='c')
        .rev()
        .map(|name| {
            let addr = |port| HostPort::new(&format!("node-{name}.example.test:{port}")).unwrap();
            GarageNodeSpec {
                node_id: name.to_string().repeat(64),
                host_id: format!("node-{name}"),
                zone: format!("cell-{name}"),
                rpc_addr: addr(3901),
                s3_addr: addr(3900),
                admin_addr: addr(3903),
                capacity_bytes: 5_000_000_000,
            }
        })
        .collect()
}

fn topology() -> GarageClusterTopology {
    GarageClusterTopology::new("fabric", 2, "garage", specs()).unwrap()
}

#[test]
fn environment_excludes_self_and_client_endpoints_prefer_the_local_host() {
    let topology = topology();
    let env = topology.member_env("node-b").unwrap();
    let peers = format!(
        "{}@node-a.example.test:3901,{}@node-c.example.test:3901",
        "a".repeat(64),
        "c".repeat(64)
    );
    assert_eq!(
        env.as_env(),
        [
            ("GARAGE_RPC_PUBLIC_ADDR", "node-b.example.test:3901"),
            ("GARAGE_BOOTSTRAP_PEERS", &peers),
            ("GARAGE_REPLICATION_FACTOR", "2"),
            ("GARAGE_S3_API_S3_REGION", "garage"),
        ]
    );
    assert_eq!(
        topology.s3_endpoints(Some("node-b")),
        [
            "http://node-b.example.test:3900",
            "http://node-a.example.test:3900",
            "http://node-c.example.test:3900",
        ]
    );
    assert_eq!(
        topology.member_env("node-d"),
        Err(GarageClusterError::UnknownHost)
    );
    let one = GarageClusterTopology::new("single", 1, "garage", vec![specs().remove(0)]).unwrap();
    assert!(one.member_env("node-c").unwrap().bootstrap_peers.is_empty());
}

#[test]
fn invalid_layouts_and_canonical_endpoint_collisions_are_rejected() {
    use GarageClusterError::*;

    let build = |nodes| GarageClusterTopology::new("fabric", 2, "garage", nodes);
    assert_eq!(build(vec![]), Err(InvalidNodeCount));
    assert_eq!(
        GarageClusterTopology::new("fabric", 4, "garage", specs()),
        Err(InvalidReplicationFactor)
    );
    assert_eq!(
        GarageClusterTopology::new("fabric", 2, "Garage", specs()),
        Err(InvalidS3Region)
    );
    let mut nodes = specs();
    nodes[0].rpc_addr = HostPort::new("NODE-A.example.test:3900").unwrap();
    assert_eq!(build(nodes), Err(DuplicateEndpoint));
    let mut nodes = specs();
    nodes[0].rpc_addr = HostPort::new("[::ffff:192.0.2.5]:3901").unwrap();
    nodes[1].admin_addr = HostPort::new("192.0.2.5:3901").unwrap();
    assert_eq!(build(nodes), Err(DuplicateEndpoint));
    let mut nodes = specs();
    nodes[0].node_id.make_ascii_uppercase();
    assert_eq!(build(nodes), Err(InvalidNodeId));
    let mut nodes = specs();
    nodes[0].host_id = nodes[1].host_id.clone();
    assert_eq!(build(nodes), Err(DuplicateHostId));
    let mut nodes = specs();
    for node in &mut nodes {
        node.zone = "cell-a".to_owned();
    }
    assert_eq!(build(nodes), Err(TooFewZones));
    for addr in [
        "localhost:3901",
        "[::1]:3901",
        "0.0.0.0:3901",
        "[::ffff:7f00:1]:3901",
    ] {
        assert!(HostPort::new(addr).is_err());
    }
}

#[test]
fn secret_validators_accept_only_the_documented_alphabets() {
    assert!(validate_rpc_secret(&"A9".repeat(32)).is_ok());
    assert!(validate_rpc_secret(&"Z9".repeat(32)).is_err());
    assert!(validate_rpc_secret(&"a".repeat(63)).is_err());
    assert!(validate_admin_token(&["test", "token", "93_"].join("-")).is_ok());
    for bad in ["", "space here", "line\nbreak", "bad+/"] {
        assert!(validate_admin_token(bad).is_err());
    }
}

fn snapshots(topology: &GarageClusterTopology) -> (Value, Value) {
    let nodes: Vec<_> = topology
        .nodes()
        .iter()
        .map(|node| {
            json!({"id": node.node_id, "isUp": true, "role": {
                "zone": node.zone, "capacity": node.capacity_bytes,
            }})
        })
        .collect();
    (
        json!({"layoutVersion": 1, "nodes": nodes}),
        json!({
            "status": "healthy", "knownNodes": 3, "connectedNodes": 3,
            "storageNodes": 3, "storageNodesUp": 3, "partitions": 256,
            "partitionsQuorum": 256, "partitionsAllOk": 256
        }),
    )
}

#[test]
fn published_garage_response_shape_and_legacy_storage_counter_work() {
    let topology = topology();
    let (status, mut health) = snapshots(&topology);
    let evaluate = |health: &Value| {
        evaluate_garage_health(&topology, 2, &status.to_string(), &health.to_string()).unwrap()
    };
    let result = evaluate(&health);
    assert!(result.healthy && result.quorum_ok);
    assert_eq!(result.connected_nodes, 3);
    assert_eq!(result.storage_nodes_ok, 3);
    assert_eq!(
        result.zones_online,
        BTreeSet::from(["cell-a".into(), "cell-b".into(), "cell-c".into()])
    );
    let count = health
        .as_object_mut()
        .unwrap()
        .remove("storageNodesUp")
        .unwrap();
    health["storageNodesOk"] = count;
    assert_eq!(evaluate(&health), result);
}

#[test]
fn legacy_status_joins_known_nodes_and_layout_without_hiding_duplicate_roles() {
    let topology = topology();
    let (_, mut health) = snapshots(&topology);
    health.as_object_mut().unwrap().remove("storageNodesUp");
    health["storageNodesOk"] = json!(3);
    let known = topology
        .nodes()
        .iter()
        .map(|node| json!({"id": node.node_id, "isUp": true}))
        .collect::<Vec<_>>();
    let roles = topology
        .nodes()
        .iter()
        .map(|node| {
            json!({
                "id": node.node_id, "zone": node.zone, "capacity": node.capacity_bytes,
            })
        })
        .collect::<Vec<_>>();
    let mut status = json!({"knownNodes": known, "layout": {"roles": roles}});
    let evaluate = |status: &Value| {
        evaluate_garage_health(&topology, 2, &status.to_string(), &health.to_string())
    };
    assert!(evaluate(&status).unwrap().healthy);
    status["layout"]["roles"]
        .as_array_mut()
        .unwrap()
        .push(roles[0].clone());
    assert_eq!(evaluate(&status), Err(GarageClusterError::DuplicateNodeRow));
}

#[test]
fn lost_quorum_stale_counts_and_mismatched_replication_cannot_look_healthy() {
    use GarageDegradedReason::*;

    let topology = topology();
    let rf3 = GarageClusterTopology::new("fabric", 3, "garage", specs()).unwrap();
    let (mut status, mut health) = snapshots(&topology);
    let evaluate = |topology: &GarageClusterTopology, factor, status: &Value, health: &Value| {
        evaluate_garage_health(topology, factor, &status.to_string(), &health.to_string()).unwrap()
    };
    let wrong_factor = evaluate(&topology, 3, &status, &health);
    assert_eq!(wrong_factor.degraded_reasons, [ReplicationMismatch]);
    assert!(!wrong_factor.healthy && !wrong_factor.quorum_ok);
    status["nodes"][0]["isUp"] = json!(false);
    let stale = evaluate(&topology, 2, &status, &health);
    assert!(stale.degraded_reasons.contains(&ObservationMismatch));
    assert!(!stale.healthy && !stale.quorum_ok);
    health["connectedNodes"] = json!(2);
    health["storageNodesUp"] = json!(2);
    health["status"] = json!("degraded");
    health["partitionsAllOk"] = json!(0);
    let degraded = evaluate(&rf3, 3, &status, &health);
    assert!(degraded.quorum_ok && !degraded.healthy);
    assert_eq!(
        degraded.degraded_reasons,
        [MemberOffline, NotHealthy, PartitionsDegraded]
    );
    health["partitionsQuorum"] = json!(120);
    health["partitionsAllOk"] = json!(120);
    let rf2_single_loss = evaluate(&topology, 2, &status, &health);
    assert!(!rf2_single_loss.quorum_ok && !rf2_single_loss.healthy);
    assert!(
        rf2_single_loss
            .degraded_reasons
            .contains(&PartitionQuorumLost)
    );

    status["nodes"][2]["isUp"] = json!(false);
    health["connectedNodes"] = json!(1);
    health["storageNodesUp"] = json!(1);
    health["partitionsQuorum"] = json!(0);
    health["partitionsAllOk"] = json!(0);
    let failed = evaluate(&rf3, 3, &status, &health);
    assert!(!failed.quorum_ok && !failed.healthy);
    assert!(failed.degraded_reasons.contains(&PartitionQuorumLost));
    assert!(failed.degraded_reasons.contains(&TooFewStorageNodes));
    assert!(failed.degraded_reasons.contains(&TooFewOnlineZones));
}

#[test]
fn malformed_duplicate_and_unknown_node_rows_fail_closed() {
    use GarageClusterError::*;

    let topology = topology();
    let (mut status, health) = snapshots(&topology);
    let evaluate = |status: &Value| {
        evaluate_garage_health(&topology, 2, &status.to_string(), &health.to_string())
    };
    let original = status["nodes"][1].clone();
    status["nodes"][1] = status["nodes"][0].clone();
    assert_eq!(evaluate(&status), Err(DuplicateNodeRow));
    status["nodes"][1] = original;
    status["nodes"][1]["id"] = json!("d".repeat(64));
    assert_eq!(evaluate(&status), Err(UnknownNode));
    status["nodes"][1]["isUp"] = json!("yes");
    assert_eq!(
        evaluate(&status),
        Err(MalformedSnapshot { endpoint: "status" })
    );
    assert_eq!(
        evaluate_garage_health(&topology, 2, "{}", "{}"),
        Err(MalformedSnapshot { endpoint: "status" })
    );
}
