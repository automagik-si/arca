use super::{
    netlink::tests::{FakeNetlinkTransport, KernelState, Request},
    *,
};
use crate::tests::{
    FakeCommandRunner, Invocation, NOW, TempDir, authority, lease, memory_authority, node, spec,
    volume,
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
        fence_handlers: None,
    }
}

fn drbdadm_args<'a>(path: &'a Path, args: &[&'a str]) -> Vec<&'a str> {
    [&["-c", path.to_str().unwrap()], args].concat()
}

fn vm_provisioning(config: &DrbdLvmConfig) -> [Invocation; 3] {
    [
        Invocation::ok(
            "lvcreate",
            &["-V", "1048577B", "-T", "vg_nvme0/thin0", "-n", "ws-vm"],
            "",
        ),
        Invocation::ok(
            "drbdadm",
            &drbdadm_args(
                &config.res_dir.join("arca-vm.res"),
                &["create-md", "--force", "arca-vm"],
            ),
            "",
        ),
        Invocation::ok(
            "drbdadm",
            &drbdadm_args(&config.res_dir.join("arca-vm.res"), &["up", "arca-vm"]),
            "",
        ),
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
    let mut fqdn = good.clone();
    fqdn.nodes[0].hostname = "storage-0.example".into();
    assert!(fqdn.validate(&node(2)).is_ok());
    for break_config in [
        (|c: &mut DrbdLvmConfig| c.nodes[0].diskless_tiebreaker = true) as fn(&mut DrbdLvmConfig),
        |c| c.nodes[0].node_id = c.nodes[1].node_id.clone(),
        |c| c.nodes[0].drbd_node_id = c.nodes[1].drbd_node_id,
        |c| c.nodes[0].drbd_node_id = 32,
        |c| c.nodes[0].hostname = c.nodes[1].hostname.to_uppercase(),
        |c| c.nodes[0].hostname = "unsafe;host".into(),
        |c| c.nodes[0].hostname = ".storage.example".into(),
        |c| c.nodes[0].hostname = "storage.example.".into(),
        |c| c.nodes[0].hostname = "storage..example".into(),
        |c| c.nodes[0].hostname = "a".repeat(64),
        |c| c.nodes[0].hostname = vec!["a".repeat(63); 4].join("."),
        |c| c.nodes.truncate(2),
        |c| c.nodes[0].stor_addr = "::ffff:192.0.2.10".parse().unwrap(),
        |c| c.nodes[0].mesh_addr = Some("::ffff:192.0.2.50".parse().unwrap()),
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
        Invocation::ok(
            "drbdadm",
            &drbdadm_args(
                &config.res_dir.join("arca-a.res"),
                &["create-md", "--force", "arca-a"],
            ),
            "",
        ),
        Invocation::ok(
            "drbdadm",
            &drbdadm_args(&config.res_dir.join("arca-a.res"), &["up", "arca-a"]),
            "",
        ),
        Invocation::ok(
            "lvcreate",
            &["-V", "1048577B", "-T", "vg_nvme1/thin1", "-n", "ws-b"],
            "",
        ),
        Invocation::ok(
            "drbdadm",
            &drbdadm_args(
                &config.res_dir.join("arca-b.res"),
                &["create-md", "--force", "arca-b"],
            ),
            "",
        ),
        Invocation::ok(
            "drbdadm",
            &drbdadm_args(&config.res_dir.join("arca-b.res"), &["up", "arca-b"]),
            "",
        ),
        Invocation::ok(
            "lvcreate",
            &["-V", "1048577B", "-T", "vg_nvme1/thin1", "-n", "ws-c"],
            "",
        ),
        Invocation::ok(
            "drbdadm",
            &drbdadm_args(
                &config.res_dir.join("arca-c.res"),
                &["create-md", "--force", "arca-c"],
            ),
            "",
        ),
        Invocation::ok(
            "drbdadm",
            &drbdadm_args(&config.res_dir.join("arca-c.res"), &["up", "arca-c"]),
            "",
        ),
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
        "fencing dont-care;",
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
    assert!(!rendered.contains("handlers {"));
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
                &drbdadm_args(
                    &config.res_dir.join("arca-vm.res"),
                    &["create-md", "--force", "arca-vm"],
                ),
            ));
        } else {
            script.extend([
                Invocation::ok(
                    "drbdadm",
                    &drbdadm_args(
                        &config.res_dir.join("arca-vm.res"),
                        &["create-md", "--force", "arca-vm"],
                    ),
                    "",
                ),
                Invocation::failed(
                    "drbdadm",
                    &drbdadm_args(&config.res_dir.join("arca-vm.res"), &["up", "arca-vm"]),
                ),
                Invocation::ok(
                    "drbdadm",
                    &drbdadm_args(&config.res_dir.join("arca-vm.res"), &["down", "arca-vm"]),
                    "",
                ),
            ]);
        }
        script.push(Invocation::ok("lvremove", &["-f", "vg_nvme0/ws-vm"], ""));
        script.extend(vm_provisioning(&config));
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
        Invocation::ok(
            "lvcreate",
            &["-V", "1048577B", "-T", "vg_nvme0/thin0", "-n", "ws-vm"],
            "",
        ),
        Invocation::ok(
            "drbdadm",
            &drbdadm_args(
                &config.res_dir.join("arca-vm.res"),
                &["create-md", "--force", "arca-vm"],
            ),
            "",
        ),
        Invocation::failed(
            "drbdadm",
            &drbdadm_args(&config.res_dir.join("arca-vm.res"), &["up", "arca-vm"]),
        ),
        Invocation::failed(
            "drbdadm",
            &drbdadm_args(&config.res_dir.join("arca-vm.res"), &["down", "arca-vm"]),
        ),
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
    let runner = FakeCommandRunner::new([Invocation::ok(
        "drbdadm",
        &drbdadm_args(&config.res_dir.join("arca-vm.res"), &["up", "arca-vm"]),
        "",
    )]);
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
        let config = config(dir.path());
        let runner = FakeCommandRunner::new(vm_provisioning(&config));
        let transport = FakeNetlinkTransport::new(state);
        let backend = vm_backend(config, runner.clone(), transport.clone());
        backend.create_volume(&id, &spec(Some("vg_nvme0"))).unwrap();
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
        let dispatched = expected.is_none() || expected == Some("kernel");
        assert_eq!(
            backend
                .authority
                .epoch_state(&id)
                .unwrap()
                .last_observed_epoch,
            u64::from(dispatched)
        );
        assert_eq!(
            backend.volume_binding(&id).unwrap().initialized,
            expected.is_none()
        );

        let requests = transport.commands.lock().unwrap();
        let expected_reads = if dispatched { 8 } else { 4 };
        assert_eq!(
            requests[..expected_reads]
                .iter()
                .map(|request| request.command)
                .collect::<Vec<_>>(),
            [30, 31, 32, 33].repeat(expected_reads / 4)
        );
        let promote = Request {
            command: 14,
            resource: "arca-vm".into(),
            peer: None,
            force: Some(false),
        };
        assert_eq!(
            &requests[expected_reads..],
            if dispatched {
                std::slice::from_ref(&promote)
            } else {
                &[]
            }
        );
        runner.assert_complete();
    }
}

#[test]
fn fencing_requires_both_hook_and_kernel_and_health_includes_tiebreaker() {
    for (hook_fails, disconnect_code) in [(true, 101), (false, 1), (false, 158), (false, 101)] {
        let dir = TempDir::new();
        let id = volume("vm");
        let config = config(dir.path());
        let runner = FakeCommandRunner::new(vm_provisioning(&config));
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
            config,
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
        assert!(
            transport
                .commands
                .lock()
                .unwrap()
                .iter()
                .all(|request| request.command >= 30)
        );
        transport.commands.lock().unwrap().clear();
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

#[test]
fn resource_config_renders_both_fencing_modes() {
    let dir = TempDir::new();
    let mut config = config(dir.path());
    let binding = config
        .allocate(&Registry::new(), &volume("vm"), &spec(Some("vg_nvme0")))
        .unwrap();
    let golden = "resource arca-vm {
  protocol C;
  options { quorum majority; on-no-quorum io-error; auto-promote no; }
  net { fencing dont-care; allow-two-primaries no; }
  on storage-0 {
    device /dev/drbd10;
    disk /dev/vg_nvme0/ws-vm;
    meta-disk internal;
    node-id 0;
  }
  on storage-1 {
    device /dev/drbd10;
    disk /dev/vg_nvme0/ws-vm;
    meta-disk internal;
    node-id 1;
  }
  on storage-2 {
    device /dev/drbd10;
    disk none;
    node-id 2;
  }
  connection {
    path {
      host storage-0 address ipv4 192.0.2.10:7700;
      host storage-1 address ipv4 192.0.2.11:7700;
    }
    path {
      host storage-0 address ipv6 [2001:db8::10]:7700;
      host storage-1 address ipv6 [2001:db8::11]:7700;
    }
  }
  connection {
    path {
      host storage-0 address ipv4 192.0.2.10:7700;
      host storage-2 address ipv4 192.0.2.12:7700;
    }
    path {
      host storage-0 address ipv6 [2001:db8::10]:7700;
      host storage-2 address ipv6 [2001:db8::12]:7700;
    }
  }
  connection {
    path {
      host storage-1 address ipv4 192.0.2.11:7700;
      host storage-2 address ipv4 192.0.2.12:7700;
    }
    path {
      host storage-1 address ipv6 [2001:db8::11]:7700;
      host storage-2 address ipv6 [2001:db8::12]:7700;
    }
  }
}
";
    assert_eq!(config.render("arca-vm", &binding), golden);

    let helpers = DrbdFenceHandlers {
        fence_peer: "/usr/libexec/fence-peer".into(),
        unfence_peer: "/usr/libexec/unfence-peer".into(),
    };
    config.fence_handlers = Some(helpers.clone());
    assert!(config.validate(&node(2)).is_ok());
    assert_eq!(config.render("arca-vm", &binding), golden.replace(
        "  net { fencing dont-care; allow-two-primaries no; }",
        "  net { fencing resource-and-stonith; allow-two-primaries no; }\n  handlers {\n    fence-peer \"/usr/libexec/fence-peer\";\n    unfence-peer \"/usr/libexec/unfence-peer\";\n  }",
    ));

    for path in [
        "fence-peer",
        "/",
        "/usr/libexec/",
        "/usr/../libexec/fence-peer",
        &format!("/{}", "a".repeat(256)),
        "/a b",
        "/a;b",
        "/a'b",
        "/a\"b",
        "/a\nb",
        "/a$(b)",
    ] {
        config.fence_handlers = Some(DrbdFenceHandlers {
            fence_peer: path.into(),
            ..helpers.clone()
        });
        assert!(matches!(
            config.validate(&node(2)),
            Err(StorageError::InvalidInput(_))
        ));
        config.fence_handlers = Some(DrbdFenceHandlers {
            unfence_peer: path.into(),
            ..helpers.clone()
        });
        assert!(matches!(
            config.validate(&node(2)),
            Err(StorageError::InvalidInput(_))
        ));
    }
}

#[test]
fn rejects_lvm_reserved_volume_names_before_provisioning() {
    let dir = TempDir::new();
    let runner = FakeCommandRunner::new([]);
    let backend = vm_backend(
        config(dir.path()),
        runner.clone(),
        FakeNetlinkTransport::new(KernelState::default()),
    );
    for part in [
        "_tmeta", "_tdata", "_rimage", "_mlog", "_cdata", "_cmeta", "_pmspare", "_vorigin",
        "_corig", "_iorig", "_mimage", "_rmeta", "_vdata", "_wcorig", "snapshot", "pvmove",
    ] {
        let id = volume(&format!("vm{part}"));
        assert!(matches!(
            backend.create_volume(&id, &spec(None)),
            Err(StorageError::InvalidInput("LVM volume name"))
        ));
    }
    assert!(runner.calls().is_empty());
}

struct BootstrapRunner {
    runner: Arc<FakeCommandRunner>,
    transport: Arc<FakeNetlinkTransport>,
    authority: LeaseAuthority,
    expected_epoch: u64,
}

impl CommandRunner for BootstrapRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<crate::CommandOutput, StorageError> {
        let result = self.runner.run(program, args)?;
        if args.get(2) == Some(&"new-current-uuid") {
            assert_eq!(
                self.authority
                    .epoch_state(&volume("vm"))
                    .unwrap()
                    .last_observed_epoch,
                if result.status_code == 0 {
                    self.expected_epoch
                } else {
                    1
                }
            );
            assert!(
                self.transport
                    .commands
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|request| request.command >= 30)
            );
            if result.status_code == 0 {
                let mut state = self.transport.state.lock().unwrap();
                state.disk = 9;
                state.peer_disk = 9;
            }
        }
        Ok(result)
    }
}

#[test]
fn bootstrap_initializes_fresh_thin_replicas_once_and_promotes_without_force() {
    bootstrap_fresh_thin_replicas(1);
}

#[test]
fn bootstrap_after_a_lost_epoch_one_uses_the_explicit_rebootstrap_permit() {
    bootstrap_fresh_thin_replicas(3);
}

fn bootstrap_fresh_thin_replicas(epoch: u64) {
    let dir = TempDir::new();
    let config = config(dir.path());
    let id = volume("vm");
    let witness = lease(&id, epoch, 2, None);
    let authority = memory_authority(2);
    let transport = FakeNetlinkTransport::new(KernelState {
        disk: 5,
        peer_disk: 5,
        ..KernelState::default()
    });
    let runner =
        FakeCommandRunner::new(vm_provisioning(&config).into_iter().chain([Invocation::ok(
            "drbdadm",
            &drbdadm_args(
                &config.res_dir.join("arca-vm.res"),
                &["new-current-uuid", "--clear-bitmap", "arca-vm/0"],
            ),
            "",
        )]));
    let backend = DrbdLvmBackend::new(
        config.clone(),
        authority.clone(),
        Arc::new(BootstrapRunner {
            runner: runner.clone(),
            transport: transport.clone(),
            authority,
            expected_epoch: epoch,
        }),
        transport.clone(),
        Arc::new(FakeFence::default()),
    )
    .unwrap();
    backend.create_volume(&id, &spec(Some("vg_nvme0"))).unwrap();
    assert!(!backend.volume_binding(&id).unwrap().initialized);
    if epoch > 1 {
        assert!(matches!(
            backend.attach_primary(&id, &witness),
            Err(StorageError::DiskNotUpToDate(DiskState::Inconsistent))
        ));
        backend
            .authority
            .prepare_rebootstrap(&id, &witness, epoch, || Ok(()))
            .unwrap();
        let stale = backend.attach_primary(&id, &lease(&id, 1, 2, None));
        assert!(!backend.volume_binding(&id).unwrap().bootstrap_pending);
        assert!(matches!(
            stale,
            Err(StorageError::DiskNotUpToDate(DiskState::Inconsistent))
        ));
        let state = backend.authority.epoch_state(&id).unwrap();
        assert!(!state.is_bootstrap_epoch(1));
        assert!(state.is_bootstrap_epoch(epoch));
    }
    assert_eq!(
        backend.attach_primary(&id, &witness).unwrap(),
        Path::new("/dev/drbd10")
    );
    runner.assert_complete();
    assert_eq!(
        transport.commands.lock().unwrap().last().unwrap(),
        &Request {
            command: 14,
            resource: "arca-vm".into(),
            peer: None,
            force: Some(false),
        }
    );

    drop(backend);
    let backend = vm_backend(config, runner, transport.clone());
    assert!(backend.volume_binding(&id).unwrap().initialized);
    let mut state = transport.state.lock().unwrap();
    state.disk = 5;
    state.peer_disk = 5;
    drop(state);
    // A persisted initialized flag also prevents bootstrap with a fresh ledger.
    assert!(matches!(
        backend.attach_primary(&id, &witness),
        Err(StorageError::DiskNotUpToDate(DiskState::Inconsistent))
    ));
    assert_eq!(
        backend
            .authority
            .epoch_state(&id)
            .unwrap()
            .last_observed_epoch,
        0
    );
}

#[test]
fn inconsistent_disk_cannot_bootstrap_with_nonfresh_peers_or_without_bootstrap_history() {
    let id = volume("vm");
    for (peer_disk, epoch, observed, fence) in [
        (9, 1, false, None), // UpToDate
        (8, 1, false, None), // Consistent
        (7, 1, false, None), // Unknown
        (6, 1, false, None), // Outdated
        (0, 1, false, None), // Unexpectedly diskless data peer
        (5, 2, false, Some(3)),
        (5, 1, false, Some(3)),
        (5, 2, true, None),
    ] {
        let dir = TempDir::new();
        let config = config(dir.path());
        let runner = FakeCommandRunner::new(vm_provisioning(&config));
        let transport = FakeNetlinkTransport::new(KernelState {
            disk: 5,
            peer_disk,
            ..KernelState::default()
        });
        let backend = vm_backend(config, runner.clone(), transport.clone());
        backend.create_volume(&id, &spec(Some("vg_nvme0"))).unwrap();
        if observed {
            backend
                .authority
                .authorize_promote(&id, &lease(&id, 1, 2, None))
                .unwrap();
        }
        assert!(matches!(
            backend.attach_primary(&id, &lease(&id, epoch, 2, fence)),
            Err(StorageError::DiskNotUpToDate(DiskState::Inconsistent))
        ));
        assert_eq!(
            backend
                .authority
                .epoch_state(&id)
                .unwrap()
                .last_observed_epoch,
            u64::from(observed)
        );
        assert!(!backend.volume_binding(&id).unwrap().initialized);
        assert!(
            transport
                .commands
                .lock()
                .unwrap()
                .iter()
                .all(|request| request.command >= 30)
        );
        runner.assert_complete();
    }
}

#[test]
fn bootstrap_retries_after_uuid_command_failure() {
    check_bootstrap_retry(false);
}

#[test]
fn bootstrap_retries_after_post_authorization_health_failure() {
    check_bootstrap_retry(true);
}

fn check_bootstrap_retry(fail_health: bool) {
    use crate::{FakeClock, FileEpochStore};

    let dir = TempDir::new();
    let config = config(dir.path());
    let id = volume("vm");
    let open_authority = || {
        authority(
            2,
            Arc::new(FakeClock::new(NOW)),
            Arc::new(FileEpochStore::open(&config.state_dir).unwrap()),
        )
    };
    let transport = FakeNetlinkTransport::new(KernelState {
        disk: 5,
        peer_disk: 5,
        ..KernelState::default()
    });
    let res_path = config.res_dir.join("arca-vm.res");
    let initialize = drbdadm_args(
        &res_path,
        &["new-current-uuid", "--clear-bitmap", "arca-vm/0"],
    );
    let mut script = Vec::from(vm_provisioning(&config));
    if fail_health {
        // The first health read finishes all four dumps. Fail the next read.
        *transport.fail_after_requests.lock().unwrap() = Some(4);
    } else {
        script.push(Invocation::failed("drbdadm", &initialize));
    }
    script.push(Invocation::ok("drbdadm", &initialize, ""));
    let runner = FakeCommandRunner::new(script);
    let open_backend = || {
        let authority = open_authority();
        DrbdLvmBackend::new(
            config.clone(),
            authority.clone(),
            Arc::new(BootstrapRunner {
                runner: runner.clone(),
                transport: transport.clone(),
                authority,
                expected_epoch: 2,
            }),
            transport.clone(),
            Arc::new(FakeFence::default()),
        )
        .unwrap()
    };

    let backend = open_backend();
    backend.create_volume(&id, &spec(Some("vg_nvme0"))).unwrap();
    assert!(!backend.volume_binding(&id).unwrap().bootstrap_pending);
    let error = backend
        .attach_primary(&id, &lease(&id, 1, 2, None))
        .unwrap_err();
    if fail_health {
        assert!(
            matches!(error, StorageError::Io(err) if err.kind() == std::io::ErrorKind::TimedOut)
        );
    } else {
        assert!(matches!(error, StorageError::CommandFailed { .. }));
    }
    assert_eq!(
        backend
            .authority
            .epoch_state(&id)
            .unwrap()
            .last_observed_epoch,
        1
    );
    let binding = backend.volume_binding(&id).unwrap();
    assert!(binding.bootstrap_pending);
    assert!(!binding.initialized);
    drop(backend);

    let backend = open_backend();
    assert!(backend.volume_binding(&id).unwrap().bootstrap_pending);
    assert!(matches!(
        backend.attach_primary(&id, &lease(&id, 3, 2, None)),
        Err(StorageError::DiskNotUpToDate(DiskState::Inconsistent))
    ));
    assert!(matches!(
        backend.attach_primary(&id, &lease(&id, 2, 2, Some(3))),
        Err(StorageError::DiskNotUpToDate(DiskState::Inconsistent))
    ));
    transport.state.lock().unwrap().peer_disk = 8;
    let retry = lease(&id, 2, 2, None);
    assert!(matches!(
        backend.attach_primary(&id, &retry),
        Err(StorageError::DiskNotUpToDate(DiskState::Inconsistent))
    ));
    assert_eq!(
        backend
            .authority
            .epoch_state(&id)
            .unwrap()
            .last_observed_epoch,
        1
    );
    transport.state.lock().unwrap().peer_disk = 5;
    assert_eq!(
        backend.attach_primary(&id, &retry).unwrap(),
        Path::new("/dev/drbd10")
    );
    assert_eq!(
        transport.commands.lock().unwrap().last().unwrap(),
        &Request {
            command: 14,
            resource: "arca-vm".into(),
            peer: None,
            force: Some(false),
        }
    );
    drop(backend);

    let backend = open_backend();
    let binding = backend.volume_binding(&id).unwrap();
    assert!(binding.initialized);
    assert!(!binding.bootstrap_pending);
    {
        let mut state = transport.state.lock().unwrap();
        state.disk = 5;
        state.peer_disk = 5;
    }
    assert!(matches!(
        backend.attach_primary(&id, &lease(&id, 3, 2, None)),
        Err(StorageError::DiskNotUpToDate(DiskState::Inconsistent))
    ));
    assert_eq!(
        backend
            .authority
            .epoch_state(&id)
            .unwrap()
            .last_observed_epoch,
        2
    );
    runner.assert_complete();
}
