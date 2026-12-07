#![forbid(unsafe_code)]

use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn members() -> Vec<NatsMemberSpec> {
    (1..=3)
        .map(|i| NatsMemberSpec {
            server_name: format!("bus-{i}"),
            node_id: format!("node-{i}"),
            cell: format!("cell-{i}"),
            role: if i == 3 {
                NatsNodeRole::Witness
            } else {
                NatsNodeRole::Storage
            },
            cluster_addr: HostPort::new(&format!("192.0.2.{i}:6222")).unwrap(),
            client_addr: HostPort::new(&format!("node-{i}.example.test:4222")).unwrap(),
        })
        .collect()
}

fn topology(members: Vec<NatsMemberSpec>) -> NatsClusterTopology {
    NatsClusterTopology::new("cluster-1", "fabric", "domain", members).unwrap()
}

#[test]
fn topology_rejects_invalid_names_members_and_duplicate_endpoints() {
    use NatsClusterError::*;

    for (id, name, domain, error) in [
        ("", "fabric", "domain", InvalidClusterId),
        ("cluster", "bad name", "domain", InvalidClusterName),
        ("cluster", "fabric", "bad.name", InvalidJetStreamDomain),
    ] {
        assert_eq!(
            NatsClusterTopology::new(id, name, domain, members()).unwrap_err(),
            error
        );
    }
    for count in [0, 1, 2, 4, 6] {
        let nodes = members().into_iter().cycle().take(count).collect();
        assert_eq!(
            NatsClusterTopology::new("cluster", "fabric", "domain", nodes).unwrap_err(),
            InvalidVotingMemberCount
        );
    }
    assert_eq!(
        NatsClusterTopology::new(
            "cluster",
            "fabric",
            "domain",
            members().into_iter().cycle().take(19).collect()
        )
        .unwrap_err(),
        TooManyPeerRoutes
    );
    type Edit = fn(&mut [NatsMemberSpec]);
    for (edit, error) in [
        (
            |m: &mut [NatsMemberSpec]| m[0].server_name = "-bad".into(),
            InvalidServerName,
        ),
        (|m| m[0].node_id = "bad\0id".into(), InvalidNodeId),
        (|m| m[0].cell = "a".repeat(33), InvalidCell),
        (
            |m| m[0].server_name = m[1].server_name.clone(),
            DuplicateServerName,
        ),
        (|m| m[0].node_id = m[1].node_id.clone(), DuplicateNodeId),
        (
            |m| m[0].cluster_addr = m[1].cluster_addr.clone(),
            DuplicateClusterAddress,
        ),
        (
            |m| m[0].client_addr = m[1].client_addr.clone(),
            DuplicateClientAddress,
        ),
        (|m| m[0].role = NatsNodeRole::Witness, TooFewStorageMembers),
    ] as [(Edit, NatsClusterError); 8]
    {
        let mut nodes = members();
        edit(&mut nodes);
        assert_eq!(
            NatsClusterTopology::new("cluster", "fabric", "domain", nodes).unwrap_err(),
            error
        );
    }
}

#[test]
fn topology_rejects_cluster_addresses_used_by_any_clients() {
    for client_member in [0, 1, 2] {
        let mut nodes = members();
        nodes[1].cluster_addr = nodes[client_member].client_addr.clone();
        assert_eq!(
            NatsClusterTopology::new("cluster", "fabric", "domain", nodes).unwrap_err(),
            NatsClusterError::DuplicateClusterAddress
        );
    }
}

#[test]
fn host_ports_reject_malformed_unroutable_and_injectable_addresses() {
    for bad in [
        "0.0.0.0:6222",
        "127.2.3.4:6222",
        "[::]:6222",
        "[::1]:6222",
        "[::ffff:127.0.0.1]:6222",
        "localhost:6222",
        "sub.localhost:6222",
        "999.0.0.1:6222",
        "192.0.2.01:6222",
        "192.0.2:6222",
        "a..example.test:6222",
        "a-.example.test:6222",
        "a.example.test.:6222",
        "-a:6222",
        "[2001:::1]:6222",
        "2001:db8::1:6222",
        "[2001:db8::1%eth0]:6222",
        "h:0",
        "h:04222",
        "h:65536",
        "h:+4222",
        "h:-1",
        "h:4222\n",
        "h:4222\0",
        "h: 4222",
        "a@h:4222",
        "h:4222/path",
        "h:4222\"",
    ] {
        assert_eq!(
            HostPort::new(bad),
            Err(NatsClusterError::InvalidEndpoint),
            "{bad:?}"
        );
    }
    for (input, canonical) in [
        ("NODE-1.Example.TEST:65535", "node-1.example.test:65535"),
        ("[2001:0DB8:0:0::1]:6222", "[2001:db8::1]:6222"),
        ("[::ffff:192.0.2.1]:6222", "192.0.2.1:6222"),
    ] {
        assert_eq!(HostPort::new(input).unwrap().as_str(), canonical);
    }
}

#[test]
fn member_config_and_client_order_are_stable_and_keep_witness_off_client_seed() {
    let mut nodes = members();
    nodes.reverse();
    let cluster = topology(nodes);
    assert_eq!(cluster.cluster_id(), "cluster-1");
    let env = cluster.member_env("bus-2").unwrap();
    assert_eq!(
        env.as_env(),
        [
            ("NATS_CLUSTER_NAME", "fabric"),
            ("NATS_SERVER_NAME", "bus-2"),
            ("NATS_JETSTREAM_DOMAIN", "domain"),
            ("NATS_NODE_ROLE", "storage"),
            ("NATS_CELL", "cell-2"),
            ("NATS_CLUSTER_ADVERTISE", "192.0.2.2:6222"),
            ("NATS_CLUSTER_ROUTES", "192.0.2.1:6222,192.0.2.3:6222"),
        ]
    );
    assert_eq!(
        cluster.member_env("bus-3").unwrap().role,
        NatsNodeRole::Witness
    );
    assert_eq!(
        cluster.member_env("unknown"),
        Err(NatsClusterError::UnknownServerName)
    );
    assert_eq!(
        cluster.client_urls(Some("node-2")),
        [
            "nats://node-2.example.test:4222",
            "nats://node-1.example.test:4222",
        ]
    );
    assert_eq!(
        cluster.client_seed_url(Some("node-2")),
        "nats://node-2.example.test:4222,node-1.example.test:4222"
    );
    assert_eq!(
        cluster.client_seed_url(Some("node-3")),
        cluster.client_seed_url(None)
    );
    assert_eq!(
        cluster.client_urls(Some("absent")),
        cluster.client_urls(None)
    );
    assert_eq!(cluster.recommended_stream_replicas(), 2);
    assert_eq!(NatsClusterTopology::storage_placement_tag(), "role:storage");

    let mut nodes = members();
    nodes[2].role = NatsNodeRole::Storage;
    assert_eq!(topology(nodes).recommended_stream_replicas(), 3);
}

struct Snapshot {
    varz: Value,
    jsz: Value,
    routez: Value,
}

fn snapshot(node: u8, leader: u8, peers: &[u8]) -> Snapshot {
    let name = format!("bus-{node}");
    let id = format!("server-id-{node}");
    let routes: Vec<_> = peers.iter().enumerate().map(|(rid, peer)| {
        json!({"rid": rid + 1, "remote_id": format!("server-id-{peer}"), "remote_name": format!("bus-{peer}")})
    }).collect();
    Snapshot {
        varz: json!({"server_id": id, "server_name": name, "cluster": {"name": "fabric"}}),
        jsz: json!({"server_id": id, "meta_cluster": {"name": "fabric", "leader": format!("bus-{leader}")}}),
        routez: json!({"server_id": id, "server_name": name, "num_routes": routes.len(), "routes": routes}),
    }
}

fn health(snapshots: &[Snapshot]) -> Result<NatsClusterHealth, NatsClusterError> {
    let serialized: Vec<_> = snapshots
        .iter()
        .map(|s| (s.varz.to_string(), s.jsz.to_string(), s.routez.to_string()))
        .collect();
    let borrowed: Vec<_> = serialized
        .iter()
        .map(|(varz, jsz, routez)| NatsMonitoringSnapshot { varz, jsz, routez })
        .collect();
    evaluate_cluster_health(&topology(members()), &borrowed)
}

#[test]
fn health_checks_quorum_full_mesh_and_storage_separately() {
    use NatsDegradedReason::*;
    // NATS route pools legitimately have several connections to the same named peer.
    let all = health(&[
        snapshot(1, 1, &[2, 2, 3]),
        snapshot(2, 1, &[1, 3]),
        snapshot(3, 1, &[1, 2]),
    ])
    .unwrap();
    assert!(all.healthy && all.quorum_ok);
    assert_eq!(
        (
            all.quorum_size,
            all.voting_members_online,
            all.storage_members_online
        ),
        (2, 3, 2)
    );
    assert_eq!(all.meta_leader.as_deref(), Some("bus-1"));
    assert!(all.degraded_reasons.is_empty());

    let witness_offline = health(&[snapshot(1, 1, &[2]), snapshot(2, 1, &[1])]).unwrap();
    assert!(witness_offline.healthy && witness_offline.quorum_ok);
    let storage_offline = health(&[snapshot(1, 1, &[3]), snapshot(3, 1, &[1])]).unwrap();
    assert!(storage_offline.quorum_ok && !storage_offline.healthy);
    assert_eq!(storage_offline.degraded_reasons, [StorageUnderReplicated]);

    let missing_mesh = health(&[snapshot(1, 1, &[2]), snapshot(2, 1, &[])]).unwrap();
    assert!(!missing_mesh.quorum_ok && !missing_mesh.healthy);
    assert!(missing_mesh.degraded_reasons.contains(&QuorumLost));
    assert!(
        missing_mesh
            .degraded_reasons
            .contains(&MissingClusterRoute {
                from: "bus-2".into(),
                to: "bus-1".into()
            })
    );

    let singleton = health(&[snapshot(1, 1, &[])]).unwrap();
    assert!(!singleton.quorum_ok);
    assert_eq!(
        singleton.degraded_reasons,
        [QuorumLost, StorageUnderReplicated]
    );
}

#[test]
fn health_needs_a_shared_online_leader_and_known_peer_identities() {
    use NatsDegradedReason::*;
    let split = health(&[snapshot(1, 1, &[2]), snapshot(2, 2, &[1])]).unwrap();
    assert!(!split.healthy && !split.quorum_ok);
    assert_eq!(split.meta_leader, None);
    assert!(split.degraded_reasons.contains(&SplitBrainMetaLeader));

    let mut leaderless = snapshot(2, 1, &[1]);
    leaderless
        .jsz
        .as_object_mut()
        .unwrap()
        .remove("meta_cluster");
    let missing = health(&[snapshot(1, 1, &[2]), leaderless]).unwrap();
    assert_eq!(missing.degraded_reasons, [NoMetaLeader, QuorumLost]);
    let offline = health(&[snapshot(1, 3, &[2]), snapshot(2, 3, &[1])]).unwrap();
    assert_eq!(offline.degraded_reasons, [NoMetaLeader, QuorumLost]);
    let unknown = health(&[snapshot(1, 1, &[2, 9]), snapshot(2, 1, &[1])]).unwrap();
    assert!(
        !unknown.quorum_ok
            && unknown.degraded_reasons.contains(&UnknownMember {
                server_name: "bus-9".into()
            })
    );

    let mut disabled = snapshot(1, 1, &[2, 3]);
    disabled.jsz["disabled"] = true.into();
    let mut wrong = snapshot(2, 1, &[1, 3]);
    wrong.varz["cluster"]["name"] = "another-cluster".into();
    let foreign = health(&[
        disabled,
        wrong,
        snapshot(3, 1, &[1, 2]),
        snapshot(9, 1, &[]),
    ])
    .unwrap();
    assert_eq!(foreign.voting_members_online, 1);
    assert!(foreign.degraded_reasons.contains(&JetStreamDisabled {
        server_name: "bus-1".into()
    }));
    assert!(foreign.degraded_reasons.contains(&ClusterNameMismatch {
        server_name: "bus-2".into()
    }));
    assert!(foreign.degraded_reasons.contains(&UnknownMember {
        server_name: "bus-9".into()
    }));
}

#[test]
fn health_rejects_partial_duplicate_and_inconsistent_snapshots() {
    use NatsClusterError::*;
    let bad_json = NatsMonitoringSnapshot {
        varz: "{",
        jsz: "",
        routez: "",
    };
    assert_eq!(
        evaluate_cluster_health(&topology(members()), &[bad_json]),
        Err(MalformedSnapshot { endpoint: "/varz" })
    );
    assert_eq!(
        health(&[snapshot(1, 1, &[]), snapshot(1, 1, &[])]),
        Err(DuplicateServerSnapshot)
    );

    type Edit = fn(&mut Snapshot);
    for (edit, error) in [
        (
            |s: &mut Snapshot| s.jsz = json!({}),
            MalformedSnapshot { endpoint: "/jsz" },
        ),
        (
            |s| s.routez["num_routes"] = 3.into(),
            MalformedSnapshot {
                endpoint: "/routez",
            },
        ),
        (
            |s| s.routez["routes"][0]["remote_id"] = Value::Null,
            MalformedSnapshot {
                endpoint: "/routez",
            },
        ),
        (
            |s| s.jsz["server_id"] = "different-id".into(),
            InconsistentServerIdentity,
        ),
        (
            |s| s.routez["routes"][1]["remote_name"] = "bus-2".into(),
            InconsistentServerIdentity,
        ),
        (
            |s| s.routez["routes"][1]["remote_id"] = "server-id-2".into(),
            InconsistentServerIdentity,
        ),
        (|s| s.routez["routes"][1]["rid"] = 1.into(), DuplicateRoute),
        (
            |s| s.jsz["meta_cluster"]["replicas"] = json!([{"name":"bus-2"}, {"name":"bus-2"}]),
            DuplicateMetaReplica,
        ),
    ] as [(Edit, NatsClusterError); 8]
    {
        let mut report = snapshot(1, 1, &[2, 3]);
        edit(&mut report);
        assert_eq!(health(&[report]), Err(error));
    }
}

fn compute(count: usize) -> Vec<CellNode> {
    (0..count)
        .map(|i| CellNode {
            node_id: format!("node-{}", i + 1),
            cell: format!("cell-{}", ['a', 'b', 'c', 'd'][i]),
            role: CellNodeRole::Compute,
            cpu_capacity_millis: 10_000,
            memory_capacity_bytes: 10_000,
            cpu_used_millis: 0,
            memory_used_bytes: 0,
            healthy: true,
        })
        .collect()
}

fn witness() -> CellNode {
    CellNode {
        node_id: "witness".into(),
        cell: String::new(),
        role: CellNodeRole::Witness,
        cpu_capacity_millis: 0,
        memory_capacity_bytes: 0,
        cpu_used_millis: 0,
        memory_used_bytes: 0,
        healthy: true,
    }
}

#[test]
fn cell_topology_validates_identity_capacity_and_witness_count() {
    use PlacementError::*;
    assert_eq!(
        CellPlacement::new("", compute(2)).unwrap_err(),
        InvalidClusterId
    );
    assert_eq!(
        CellPlacement::new("fabric", compute(1)).unwrap_err(),
        TooFewComputeNodes
    );
    let mut nodes = compute(3);
    nodes.push(witness());
    assert_eq!(
        CellPlacement::new("fabric", nodes).unwrap_err(),
        InvalidWitnessCount
    );
    let mut nodes = compute(2);
    nodes.extend([
        witness(),
        CellNode {
            node_id: "witness-2".into(),
            ..witness()
        },
    ]);
    assert_eq!(
        CellPlacement::new("fabric", nodes).unwrap_err(),
        InvalidWitnessCount
    );

    type Edit = fn(&mut [CellNode]);
    for (edit, error) in [
        (|n: &mut [CellNode]| n[0].node_id.clear(), InvalidNodeId),
        (|n| n[0].node_id = n[1].node_id.clone(), DuplicateNodeId),
        (|n| n[0].cell.clear(), InvalidCell),
        (|n| n[0].cell = n[1].cell.clone(), DuplicateCell),
        (|n| n[0].cpu_capacity_millis = 0, ZeroComputeCapacity),
        (|n| n[0].memory_used_bytes = 10_001, UsageExceedsCapacity),
    ] as [(Edit, PlacementError); 6]
    {
        let mut nodes = compute(2);
        edit(&mut nodes);
        assert_eq!(CellPlacement::new("fabric", nodes).unwrap_err(), error);
    }
}

#[test]
fn tenants_shard_deterministically_over_two_or_three_cells_in_cluster_scope() {
    for count in [2, 3] {
        let nodes = compute(count);
        let mut reversed = nodes.clone();
        reversed.reverse();
        let cluster = CellPlacement::new("fabric", nodes.clone()).unwrap();
        let reordered = CellPlacement::new("fabric", reversed).unwrap();
        let another = CellPlacement::new("other-fabric", nodes).unwrap();
        let mut distribution = BTreeMap::new();
        let mut differs = false;
        for i in 0..600 {
            let tenant = format!("tenant-{i}");
            let placement = cluster.assign_tenant(&tenant, 1, 1).unwrap();
            assert_eq!(placement, reordered.assign_tenant(&tenant, 1, 1).unwrap());
            differs |= placement.cell != another.assign_tenant(&tenant, 1, 1).unwrap().cell;
            assert_eq!(placement.failover_nodes.len(), count - 1);
            assert!(!placement.failover_nodes.contains(&placement.primary_node));
            if count == 3 {
                let tiebreaker = placement.tiebreaker_node.unwrap();
                assert_ne!(tiebreaker, placement.primary_node);
                assert_ne!(tiebreaker, placement.failover_nodes[0]);
            } else {
                assert_eq!(placement.tiebreaker_node, None);
            }
            *distribution.entry(placement.cell).or_insert(0usize) += 1;
        }
        assert!(differs);
        assert_eq!(distribution.len(), count);
        for seen in distribution.values() {
            assert!(seen.abs_diff(600 / count) < 45, "{distribution:?}");
        }
    }
}

#[test]
fn cells_fall_back_only_when_home_is_unhealthy_or_at_the_steady_state_cap() {
    let mut nodes = compute(2);
    nodes.push(witness());
    let healthy = CellPlacement::new("fabric", nodes.clone()).unwrap();
    let home = healthy.assign_tenant("tenant", 6000, 6000).unwrap();
    assert_eq!(home.tiebreaker_node.as_deref(), Some("witness"));
    let home_node = nodes
        .iter_mut()
        .find(|node| node.node_id == home.primary_node)
        .unwrap();
    home_node.memory_used_bytes = 1;
    let fallback = CellPlacement::new("fabric", nodes.clone())
        .unwrap()
        .assign_tenant("tenant", 6000, 6000)
        .unwrap();
    assert_eq!(fallback.primary_node, home.failover_nodes[0]);
    let home_node = nodes
        .iter_mut()
        .find(|node| node.node_id == home.primary_node)
        .unwrap();
    home_node.healthy = false;
    let fallback = CellPlacement::new("fabric", nodes)
        .unwrap()
        .assign_tenant("tenant", 1, 1)
        .unwrap();
    assert_eq!(fallback.primary_node, home.failover_nodes[0]);
    assert!(fallback.failover_nodes.is_empty());
    assert_eq!(
        healthy.assign_tenant("tenant", 6001, 0),
        Err(PlacementError::OverCapacity)
    );

    let cluster = CellPlacement::new("fabric", compute(3)).unwrap();
    assert_eq!(cluster.steady_state_cap_bps(), 6500);
    assert!(cluster.assign_tenant("tenant", 6500, 6500).is_ok());
    assert_eq!(
        cluster.assign_tenant("tenant", 0, 6501),
        Err(PlacementError::OverCapacity)
    );
    assert_eq!(
        cluster.assign_tenant("tenant", u64::MAX, u64::MAX),
        Err(PlacementError::OverCapacity)
    );
}

fn tenant_load(id: &str, cpu: u64, memory: u64) -> TenantLoad {
    TenantLoad {
        tenant_id: id.into(),
        cpu_millis: cpu,
        memory_bytes: memory,
    }
}

#[test]
fn two_cell_failover_can_fill_the_survivor_but_returns_no_partial_plan_on_overload() {
    let mut nodes = compute(2);
    nodes[1].cpu_used_millis = 6000;
    nodes[1].memory_used_bytes = 5000;
    let cluster = CellPlacement::new("fabric", nodes).unwrap();
    let plan = cluster
        .plan_failover(
            "node-1",
            &[tenant_load("a", 2000, 4000), tenant_load("b", 2000, 1000)],
        )
        .unwrap();
    assert_eq!(
        plan.survivors,
        [SurvivorUtilization {
            node_id: "node-2".into(),
            cpu_utilization_bps: 10_000,
            memory_utilization_bps: 10_000,
        }]
    );
    assert!(
        plan.assignments
            .iter()
            .all(|assignment| assignment.node_id == "node-2")
    );
    assert_eq!(
        cluster.plan_failover(
            "node-1",
            &[tenant_load("a", 2000, 4000), tenant_load("b", 2000, 1001)]
        ),
        Err(PlacementError::SurvivorOverCapacity {
            node_id: "node-2".into(),
            tenant_id: "b".into()
        })
    );
    assert_eq!(
        cluster.plan_failover("node-1", &[tenant_load("a", u64::MAX, 0)]),
        Err(PlacementError::SurvivorOverCapacity {
            node_id: "node-2".into(),
            tenant_id: "a".into()
        })
    );
}

#[test]
fn three_cell_failover_balances_load_independently_of_input_order() {
    let cluster = CellPlacement::new("fabric", compute(3)).unwrap();
    let mut tenants = [
        tenant_load("c", 1000, 1500),
        tenant_load("a", 2000, 3000),
        tenant_load("b", 1000, 1500),
    ];
    let plan = cluster.plan_failover("node-1", &tenants).unwrap();
    tenants.reverse();
    assert_eq!(plan, cluster.plan_failover("node-1", &tenants).unwrap());
    assert_eq!(plan.assignments.len(), tenants.len());
    assert_eq!(
        plan.survivors,
        ["node-2", "node-3"].map(|name| SurvivorUtilization {
            node_id: name.into(),
            cpu_utilization_bps: 2000,
            memory_utilization_bps: 3000,
        })
    );
    assert_eq!(
        cluster.plan_failover("unknown", &[]),
        Err(PlacementError::UnknownComputeNode)
    );
    assert_eq!(
        cluster.plan_failover("node-1", &[tenants[0].clone(), tenants[0].clone()]),
        Err(PlacementError::DuplicateTenantId)
    );
    assert_eq!(
        cluster.plan_failover("node-1", &[tenant_load("", 1, 1)]),
        Err(PlacementError::InvalidTenantId)
    );
    let mut nodes = compute(3);
    nodes.iter_mut().for_each(|node| node.healthy = false);
    let offline = CellPlacement::new("fabric", nodes).unwrap();
    assert_eq!(
        offline.assign_tenant("tenant", 1, 1),
        Err(PlacementError::NoHealthyCompute)
    );
    assert_eq!(
        offline.plan_failover("node-1", &tenants),
        Err(PlacementError::NoHealthyCompute)
    );
}
