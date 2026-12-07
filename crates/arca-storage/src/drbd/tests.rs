use super::{
    netlink::tests::{FakeNetlinkTransport, KernelState, Request},
    *,
};
use crate::tests::{
    FakeCommandRunner, Invocation, TempDir, lease, memory_authority, node, spec, volume,
};

#[derive(Default)]
struct FakeFence {
    fail: bool,
    calls: Mutex<Vec<(VolumeId, NodeId, u64)>>,
}

impl PeerFenceHook for FakeFence {
    fn fence_node(
        &self,
        id: &VolumeId,
        dead_node: &NodeId,
        lease: &SignedLease,
    ) -> Result<(), StorageError> {
        self.calls
            .lock()
            .unwrap()
            .push((id.clone(), dead_node.clone(), lease.epoch));
        if self.fail {
            Err(StorageError::FenceUnconfirmed)
        } else {
            Ok(())
        }
    }
}

fn config(directory: &Path) -> DrbdLvmConfig {
    DrbdLvmConfig {
        thin_pools: [
            NvmeThinPool {
                vg: "vg_nvme0".into(),
                thin_pool: "thin0".into(),
            },
            NvmeThinPool {
                vg: "vg_nvme1".into(),
                thin_pool: "thin1".into(),
            },
        ]
        .into(),
        nodes: (0..3)
            .map(|index| DrbdNodeSpec {
                node_id: node(index + 2),
                drbd_node_id: u32::from(index),
                hostname: format!("storage-{index}"),
                stor_addr: format!("192.0.2.{}", 10 + index).parse().unwrap(),
                mesh_addr: Some(format!("2001:db8::{}", 10 + index).parse().unwrap()),
                diskless_tiebreaker: index == 2,
            })
            .collect(),
        state_dir: directory.join("state"),
        res_dir: directory.join("resources"),
        base_minor: 10,
        max_minor: 13,
        base_port: 7700,
        max_port: 7703,
    }
}

fn vm_provisioning() -> [Invocation; 3] {
    [
        Invocation::ok(
            "lvcreate",
            &["-V", "1048577B", "-T", "vg_nvme0/thin0", "-n", "ws-vm"],
            "",
        ),
        Invocation::ok("drbdadm", &["create-md", "--force", "arca-vm"], ""),
        Invocation::ok("drbdadm", &["up", "arca-vm"], ""),
    ]
}

fn vm_backend(
    config: DrbdLvmConfig,
    runner: Arc<FakeCommandRunner>,
    transport: Arc<FakeNetlinkTransport>,
) -> DrbdLvmBackend {
    DrbdLvmBackend::new(
        config,
        memory_authority(2),
        runner,
        transport,
        Arc::new(FakeFence::default()),
    )
    .unwrap()
}

#[test]
fn validates_distinct_nodes_addresses_pools_and_allocation_ranges() {
    let dir = TempDir::new();
    let good = config(dir.path());
    assert_eq!(good.validate(&node(2)).unwrap(), 0);
    assert!(good.validate(&node(5)).is_err());
    for break_config in [
        (|c: &mut DrbdLvmConfig| c.nodes[0].diskless_tiebreaker = true) as fn(&mut DrbdLvmConfig),
        |c| c.nodes[0].node_id = c.nodes[1].node_id.clone(),
        |c| c.nodes[0].drbd_node_id = c.nodes[1].drbd_node_id,
        |c| c.nodes[0].drbd_node_id = 32,
        |c| c.nodes[0].hostname = c.nodes[1].hostname.to_uppercase(),
        |c| c.nodes[0].hostname = "unsafe;host".into(),
        |c| c.nodes[0].stor_addr = c.nodes[1].stor_addr,
        |c| c.nodes[0].mesh_addr = c.nodes[1].mesh_addr,
        |c| c.nodes[0].mesh_addr = Some(c.nodes[0].stor_addr),
        |c| c.thin_pools[0].thin_pool = "-bad".into(),
        |c| c.thin_pools[0].vg = "..".into(),
        |c| c.thin_pools[0].vg = c.thin_pools[1].vg.clone(),
        |c| c.base_minor = c.max_minor + 1,
        |c| c.base_port = 0,
    ] {
        let mut config = good.clone();
        break_config(&mut config);
        assert!(config.validate(&node(2)).is_err(), "{config:?}");
    }
}

#[test]
fn deterministic_thin_placement_and_unique_bindings_survive_restart() {
    let dir = TempDir::new();
    let mut config = config(dir.path());
    config.max_port = 7702;
    config.thin_pools.reverse();
    let runner = FakeCommandRunner::new([
        Invocation::ok(
            "lvcreate",
            &["-V", "1048577B", "-T", "vg_nvme0/thin0", "-n", "ws-a"],
            "",
        ),
        Invocation::ok("drbdadm", &["create-md", "--force", "arca-a"], ""),
        Invocation::ok("drbdadm", &["up", "arca-a"], ""),
        Invocation::ok(
            "lvcreate",
            &["-V", "1048577B", "-T", "vg_nvme1/thin1", "-n", "ws-b"],
            "",
        ),
        Invocation::ok("drbdadm", &["create-md", "--force", "arca-b"], ""),
        Invocation::ok("drbdadm", &["up", "arca-b"], ""),
        Invocation::ok(
            "lvcreate",
            &["-V", "1048577B", "-T", "vg_nvme1/thin1", "-n", "ws-c"],
            "",
        ),
        Invocation::ok("drbdadm", &["create-md", "--force", "arca-c"], ""),
        Invocation::ok("drbdadm", &["up", "arca-c"], ""),
        Invocation::ok(
            "lvcreate",
            &["-s", "-p", "r", "-n", "ws-c_snap_Daily.1", "vg_nvme1/ws-c"],
            "",
        ),
    ]);
    let transport = FakeNetlinkTransport::new(KernelState::default());
    let backend = vm_backend(config.clone(), runner.clone(), transport.clone());
    assert!(matches!(
        backend.create_volume(&volume("a"), &spec(Some("-wrong"))),
        Err(StorageError::InvalidInput(_))
    ));
    for (id, hint, minor) in [
        ("a", None, 10),
        ("b", None, 11),
        ("c", Some("vg_nvme1/thin1"), 12),
    ] {
        let id = volume(id);
        let handle = backend.create_volume(&id, &spec(hint)).unwrap();
        assert_eq!(handle.locator, format!("/dev/drbd{minor}"));
        assert_eq!(
            backend.volume_binding(&id).unwrap().port,
            7690 + minor as u16
        );
    }
    assert!(matches!(
        backend.create_volume(&volume("a"), &spec(None)),
        Err(StorageError::VolumeAlreadyExists(_))
    ));
    assert!(matches!(
        backend.create_volume(&volume("d"), &spec(None)),
        Err(StorageError::AllocationExhausted)
    ));

    let rendered = fs::read_to_string(config.res_dir.join("arca-c.res")).unwrap();
    for line in [
        "protocol C;",
        "quorum majority;",
        "on-no-quorum io-error;",
        "auto-promote no;",
        "fencing resource-and-stonith;",
        "allow-two-primaries no;",
        "disk /dev/vg_nvme1/ws-c;",
        "meta-disk internal;",
        "disk none;",
        "host storage-0 address ipv4 192.0.2.10:7702;",
        "host storage-1 address ipv6 [2001:db8::11]:7702;",
        "device /dev/drbd12;",
    ] {
        assert!(rendered.contains(line), "{line}");
    }
    assert_eq!(rendered.matches("connection {").count(), 3);
    assert_eq!(rendered.matches("path {").count(), 6);
    assert_eq!(rendered.matches("disk none;").count(), 1);
    let calls = runner.calls();
    let config_path = fs::canonicalize(config.res_dir.join("arca-a.res")).unwrap();
    assert_eq!(&calls[1].1[..2], &["-c", config_path.to_str().unwrap()]);
    drop(backend);
    let backend = vm_backend(config, runner.clone(), transport);
    assert_eq!(backend.volume_binding(&volume("c")).unwrap().minor, 12);
    backend.snapshot_create(&volume("c"), "Daily.1").unwrap();
    assert!(matches!(
        backend.snapshot_create(&volume("c"), "../bad"),
        Err(StorageError::InvalidInput(_))
    ));
    runner.assert_complete();
}

#[test]
fn failures_roll_back_in_dependency_order_and_reuse_a_confirmed_free_slot() {
    for failing_command in ["create-md", "up"] {
        let dir = TempDir::new();
        let config = config(dir.path());
        let mut script = vec![Invocation::ok(
            "lvcreate",
            &["-V", "1048577B", "-T", "vg_nvme0/thin0", "-n", "ws-vm"],
            "",
        )];
        if failing_command == "create-md" {
            script.push(Invocation::failed(
                "drbdadm",
                &["create-md", "--force", "arca-vm"],
            ));
        } else {
            script.extend([
                Invocation::ok("drbdadm", &["create-md", "--force", "arca-vm"], ""),
                Invocation::failed("drbdadm", &["up", "arca-vm"]),
                Invocation::ok("drbdadm", &["down", "arca-vm"], ""),
            ]);
        }
        script.push(Invocation::ok("lvremove", &["-f", "vg_nvme0/ws-vm"], ""));
        script.extend(vm_provisioning());
        let runner = FakeCommandRunner::new(script);
        let backend = vm_backend(
            config.clone(),
            runner.clone(),
            FakeNetlinkTransport::new(KernelState::default()),
        );
        let id = volume("vm");
        assert!(matches!(
            backend.create_volume(&id, &spec(Some("vg_nvme0"))),
            Err(StorageError::CommandFailed { .. })
        ));
        assert!(!config.res_dir.join("arca-vm.res").exists());
        assert!(matches!(
            backend.volume_binding(&id),
            Err(StorageError::UnknownVolume(_))
        ));
        assert_eq!(
            backend
                .create_volume(&id, &spec(Some("vg_nvme0")))
                .unwrap()
                .locator,
            "/dev/drbd10"
        );
        runner.assert_complete();
    }
}

#[test]
fn uncertain_cleanup_keeps_the_binding_reserved_and_refuses_access() {
    let dir = TempDir::new();
    let config = config(dir.path());
    let runner = FakeCommandRunner::new([
        Invocation::ok("lvcreate", &[], ""),
        Invocation::ok("drbdadm", &["create-md", "--force", "arca-vm"], ""),
        Invocation::failed("drbdadm", &["up", "arca-vm"]),
        Invocation::failed("drbdadm", &["down", "arca-vm"]),
    ]);
    let backend = vm_backend(
        config.clone(),
        runner.clone(),
        FakeNetlinkTransport::new(KernelState::default()),
    );
    let id = volume("vm");
    assert!(matches!(
        backend.create_volume(&id, &spec(None)),
        Err(StorageError::Rollback { .. })
    ));
    assert!(config.res_dir.join("arca-vm.res").exists());
    assert!(matches!(
        backend.volume_binding(&id),
        Err(StorageError::ProvisioningIncomplete(_))
    ));
    assert!(matches!(
        backend.create_volume(&id, &spec(None)),
        Err(StorageError::ProvisioningIncomplete(_))
    ));
    runner.assert_complete();
}

#[test]
fn diskless_tiebreaker_runs_only_drbd_up_and_cannot_promote_or_snapshot() {
    let dir = TempDir::new();
    let config = config(dir.path());
    let runner = FakeCommandRunner::new([Invocation::ok("drbdadm", &["up", "arca-vm"], "")]);
    let transport = FakeNetlinkTransport::new(KernelState::default());
    let backend = DrbdLvmBackend::new(
        config.clone(),
        memory_authority(4),
        runner.clone(),
        transport.clone(),
        Arc::new(FakeFence::default()),
    )
    .unwrap();
    let id = volume("vm");
    backend.create_volume(&id, &spec(None)).unwrap();
    assert!(
        fs::read_to_string(config.res_dir.join("arca-vm.res"))
            .unwrap()
            .contains("disk none;")
    );
    assert!(matches!(
        backend.attach_primary(&id, &lease(&id, 1, 4, None)),
        Err(StorageError::DisklessNode)
    ));
    assert!(matches!(
        backend.snapshot_create(&id, "today"),
        Err(StorageError::DisklessNode)
    ));
    assert!(transport.commands.lock().unwrap().is_empty());
    runner.assert_complete();
}

#[test]
fn promotion_checks_quorum_disk_and_suspension_then_requests_no_force() {
    let id = volume("vm");
    let bootstrap = lease(&id, 1, 2, None);
    let default = KernelState::default();
    for (state, expected) in [
        (default, None),
        (
            KernelState {
                quorum: false,
                ..default
            },
            Some("quorum"),
        ),
        (KernelState { disk: 6, ..default }, Some("disk")),
        (KernelState { disk: 5, ..default }, Some("disk")),
        (KernelState { disk: 0, ..default }, Some("disk")),
        (
            KernelState {
                suspended_quorum: true,
                ..default
            },
            Some("suspended"),
        ),
        (
            KernelState {
                suspended_fence: true,
                ..default
            },
            Some("suspended"),
        ),
        (
            KernelState {
                primary_code: 164,
                ..default
            },
            Some("kernel"),
        ),
    ] {
        let dir = TempDir::new();
        let runner = FakeCommandRunner::new(vm_provisioning());
        let transport = FakeNetlinkTransport::new(state);
        let backend = vm_backend(config(dir.path()), runner.clone(), transport.clone());
        backend.create_volume(&id, &spec(Some("vg_nvme0"))).unwrap();
        assert!(matches!(
            backend.attach_primary(&id, &lease(&id, 2, 2, Some(3))),
            Err(StorageError::FenceRequired { .. })
        ));
        assert!(transport.commands.lock().unwrap().is_empty());
        match (expected, backend.attach_primary(&id, &bootstrap)) {
            (None, Ok(path)) => assert_eq!(path, Path::new("/dev/drbd10")),
            (Some("quorum"), Err(StorageError::QuorumLost)) => {}
            (Some("disk"), Err(StorageError::DiskNotUpToDate(disk))) => assert_eq!(
                disk,
                match state.disk {
                    6 => DiskState::Outdated,
                    5 => DiskState::Inconsistent,
                    0 => DiskState::Diskless,
                    _ => unreachable!(),
                }
            ),
            (Some("suspended"), Err(StorageError::PromotionSuspended)) => {}
            (Some("kernel"), Err(StorageError::DrbdKernel(164))) => {}
            case => panic!("unexpected promotion result {case:?}"),
        }
        assert!(matches!(
            backend.attach_primary(&id, &bootstrap),
            Err(StorageError::StaleEpoch { .. })
        ));
        let promotes = [Request {
            command: 14,
            resource: "arca-vm".into(),
            peer: None,
            force: Some(false),
        }];
        let requests = transport.commands.lock().unwrap();
        assert_eq!(
            requests
                .iter()
                .map(|request| request.command)
                .take(4)
                .collect::<Vec<_>>(),
            [30, 31, 32, 33]
        );
        assert_eq!(
            &requests[4..],
            if expected.is_none() || expected == Some("kernel") {
                promotes.as_slice()
            } else {
                &[]
            }
        );
        runner.assert_complete();
    }
}

#[test]
fn fencing_requires_both_hook_and_kernel_and_health_includes_tiebreaker() {
    for (hook_fails, disconnect_code) in [(true, 101), (false, 158), (false, 101)] {
        let dir = TempDir::new();
        let id = volume("vm");
        let runner = FakeCommandRunner::new(vm_provisioning());
        let transport = FakeNetlinkTransport::new(KernelState {
            disconnect_code,
            ..KernelState::default()
        });
        let hook = Arc::new(FakeFence {
            fail: hook_fails,
            ..FakeFence::default()
        });
        let authority = memory_authority(2);
        let backend = DrbdLvmBackend::new(
            config(dir.path()),
            authority.clone(),
            runner.clone(),
            transport.clone(),
            hook.clone(),
        )
        .unwrap();
        backend.create_volume(&id, &spec(Some("vg_nvme0"))).unwrap();
        let unknown = lease(&id, 2, 2, Some(5));
        assert!(matches!(
            backend.fence_peer(&id, &node(5), &unknown),
            Err(StorageError::UnknownPeer(_))
        ));
        let takeover = lease(&id, 2, 2, Some(3));
        assert!(matches!(
            backend.attach_primary(&id, &takeover),
            Err(StorageError::FenceRequired { .. })
        ));
        let result = backend.fence_peer(&id, &node(3), &takeover);
        assert_eq!(*hook.calls.lock().unwrap(), [(id.clone(), node(3), 2)]);
        if hook_fails {
            assert!(matches!(result, Err(StorageError::FenceUnconfirmed)));
            assert!(transport.commands.lock().unwrap().is_empty());
        } else {
            assert_eq!(
                transport.commands.lock().unwrap()[0],
                Request {
                    command: 11,
                    resource: "arca-vm".into(),
                    peer: Some(1),
                    force: Some(true)
                }
            );
        }
        if hook_fails || disconnect_code != 101 {
            assert!(result.is_err());
            assert!(matches!(
                authority.authorize_promote(&id, &takeover),
                Err(StorageError::FenceRequired { .. })
            ));
        } else {
            result.unwrap();
            let health = backend.sync_status(&id).unwrap();
            assert_eq!(health.role, VolumeRole::Secondary);
            assert_eq!(health.local_disk, DiskState::UpToDate);
            assert!(health.quorum && health.in_sync);
            assert_eq!(health.lag_bytes, Some(0));
            assert_eq!(health.peers.len(), 2);
            assert_eq!(health.peers[0].peer_id, node(3).to_string());
            assert_eq!(health.peers[0].disk, DiskState::UpToDate);
            assert_eq!(health.peers[1].disk, DiskState::Diskless);
            assert!(health.peers[1].diskless_tiebreaker);
            assert!(
                health
                    .peers
                    .iter()
                    .all(|peer| peer.connected && peer.in_sync)
            );
            assert_eq!(
                backend.attach_primary(&id, &takeover).unwrap(),
                Path::new("/dev/drbd10")
            );
            backend.demote_secondary(&id).unwrap();
            assert_eq!(
                transport.commands.lock().unwrap().last().unwrap().command,
                15
            );
        }
        runner.assert_complete();
    }
}
