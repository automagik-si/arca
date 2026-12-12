use super::*;

fn config(mirrored: bool) -> CephRbdConfig {
    CephRbdConfig {
        mirror_interval: mirrored.then(|| "1m".into()),
        peer_storage_ips: [(node(3), "192.0.2.3".parse().unwrap())].into(),
        local_storage_ip: Some("192.0.2.2".parse().unwrap()),
        ..CephRbdConfig::default()
    }
}

fn backend(config: CephRbdConfig, runner: Arc<FakeCommandRunner>) -> CephRbdBackend {
    CephRbdBackend::new(config, memory_authority(2), runner).unwrap()
}

const CREATE: &[&str] = &[
    "create",
    "--size",
    "2",
    "--image-feature",
    "layering,exclusive-lock",
    "ws-vm",
];
pub(super) const METADATA: &[&str] = &["image-meta", "list", "ws-vm", "--format", "json"];
pub(super) const STAMPED: &str = r#"{"arca.owner":"arca-storage"}"#;
const OWNER: &[&str] = &["image-meta", "set", "ws-vm", "arca.owner", "arca-storage"];
const ENABLE: &[&str] = &["mirror", "image", "enable", "ws-vm", "snapshot"];
const SCHEDULE: &[&str] = &[
    "mirror",
    "snapshot",
    "schedule",
    "add",
    "--pool",
    "incus",
    "--namespace",
    "arca-workspaces",
    "--image",
    "ws-vm",
    "1m",
];
const STATUS: &[&str] = &["status", "ws-vm", "--format", "json"];
const BLOCKLIST: &[&str] = &["osd", "blocklist", "ls", "--format", "json"];
pub(super) const INFO: &[&str] = &["info", "ws-vm", "--format", "json"];
pub(super) const IMAGE: &str = r#"{"name":"ws-vm","id":"10412ae8944a","size":2097152,"objects":1,"order":22,"object_size":4194304,"block_name_prefix":"rbd_data.10412ae8944a","format":2,"features":["layering","exclusive-lock"],"op_features":[],"flags":[],"create_timestamp":"Thu Jan  1 00:00:00 2026"}"#;
const MIRROR: &[&str] = &["mirror", "image", "status", "ws-vm", "--format", "json"];
pub(super) const MAPPINGS: &[&str] = &["device", "list", "--format", "json"];
const MAPPED: &str = r#"[{"id":0,"pool":"incus","namespace":"arca-workspaces","name":"ws-vm","snap":"-","device":"/dev/rbd7"}]"#;
const WRONG_MAPPINGS: &str = r#"[
 {"id":"1","pool":"incus","namespace":"others","name":"ws-vm","snap":"-","device":"/dev/rbd1"},
 {"id":"2","pool":"others","namespace":"arca-workspaces","name":"ws-vm","snap":"-","device":"/dev/rbd2"},
 {"id":"3","pool":"incus","namespace":"arca-workspaces","name":"ws-vm-similar","snap":"-","device":"/dev/rbd3"}
]"#;
const SNAPSHOT_MAPPED: &str = r#"[{"id":"8","pool":"incus","namespace":"arca-workspaces","name":"ws-vm","snap":"backup1","device":"/dev/rbd8"}]"#;
// Fields emitted by Ceph Squid's rbd info and mirror image status formatters.
const PRIMARY_INFO: &str = r#"{"name":"ws-vm","id":"10412ae8944a","size":2097152,"format":2,"mirroring":{"mode":"snapshot","state":"enabled","global_id":"ec3459d8-a8c0-44c0-8d9c-61a973a61544","primary":true}}"#;
const SECONDARY_INFO: &str = r#"{"name":"ws-vm","id":"10412ae8944a","size":2097152,"format":2,"mirroring":{"mode":"snapshot","state":"enabled","global_id":"ec3459d8-a8c0-44c0-8d9c-61a973a61544","primary":false}}"#;

pub(super) fn cluster<'a>(args: &[&'a str]) -> Vec<&'a str> {
    [&["--cluster", "ceph", "--id", "arca-workspaces"], args].concat()
}

pub(super) fn scoped<'a>(args: &[&'a str]) -> Vec<&'a str> {
    cluster(&[&["--pool", "incus", "--namespace", "arca-workspaces"], args].concat())
}

#[test]
fn validates_ceph_config_and_creates_with_exact_scope() {
    let id = volume("vm");
    for bad in ["", "-cluster", "path/name", "a@b", "a..b", "x y", "a\n"] {
        let config = CephRbdConfig {
            namespace: bad.into(),
            ..config(false)
        };
        assert!(
            CephRbdBackend::new(config, memory_authority(2), FakeCommandRunner::new([])).is_err()
        );
    }
    for bad in [
        "10s",
        "0m",
        "1000001d",
        "9999999999999999999d",
        "01h",
        "-1s",
        "20fortnights",
        "2 x",
        "1m\n",
        "é",
        "18446744073709551616s",
    ] {
        let config = CephRbdConfig {
            mirror_interval: Some(bad.into()),
            ..config(false)
        };
        assert!(
            CephRbdBackend::new(config, memory_authority(2), FakeCommandRunner::new([])).is_err()
        );
    }
    let runner = FakeCommandRunner::new([
        Invocation::ok("rbd", &scoped(CREATE), ""),
        Invocation::ok("rbd", &scoped(OWNER), ""),
    ]);
    let backend = backend(config(false), runner.clone());
    assert!(backend.create_volume(&id, &spec(Some("other"))).is_err());
    let handle = backend.create_volume(&id, &spec(Some("incus"))).unwrap();
    assert_eq!(handle.locator, "incus/arca-workspaces/ws-vm");
    assert_eq!(handle.size_bytes, 2 << 20);
    assert_eq!(
        &runner.calls()[0].1[..8],
        &[
            "--cluster",
            "ceph",
            "--id",
            "arca-workspaces",
            "--pool",
            "incus",
            "--namespace",
            "arca-workspaces"
        ]
    );
    runner.assert_complete();
}

#[test]
fn mirrored_create_enables_schedules_and_rolls_back_failures() {
    let id = volume("vm");
    for failure in [None, Some("owner"), Some("enable"), Some("schedule")] {
        let mut script = vec![Invocation::ok("rbd", &scoped(CREATE), "")];
        if failure != Some("owner") {
            script.push(Invocation::ok("rbd", &scoped(OWNER), ""));
        }
        if failure == Some("owner") {
            script.push(Invocation::failed("rbd", &scoped(OWNER)));
        } else if failure == Some("enable") {
            script.push(Invocation::failed("rbd", &scoped(ENABLE)));
        } else {
            script.push(Invocation::ok("rbd", &scoped(ENABLE), ""));
            script.push(if failure == Some("schedule") {
                Invocation::failed("rbd", &cluster(SCHEDULE))
            } else {
                Invocation::ok("rbd", &cluster(SCHEDULE), "")
            });
        }
        if failure.is_some() {
            script.push(Invocation::ok("rbd", &scoped(&["rm", "ws-vm"]), ""));
        }
        let runner = FakeCommandRunner::new(script);
        let backend = backend(config(true), runner.clone());
        assert_eq!(
            backend.create_volume(&id, &spec(None)).is_err(),
            failure.is_some()
        );
        runner.assert_complete();
    }
}

#[test]
fn takeover_blocklists_every_matching_watcher_and_confirms_before_forced_promotion() {
    let id = volume("vm");
    let next = lease(&id, 2, 2, Some(3));
    let precheck = || {
        [
            Invocation::ok("rbd", &scoped(INFO), SECONDARY_INFO),
            Invocation::ok("rbd", &cluster(MAPPINGS), WRONG_MAPPINGS),
            Invocation::ok("rbd", &scoped(METADATA), STAMPED),
        ]
    };
    let mut script = Vec::from(precheck());
    script.extend([
        Invocation::ok(
            "rbd", &scoped(STATUS),
            r#"{"watchers":[{"address":"192.0.2.3:0/20"},{"address":"v2:192.0.2.3:3300/10"},{"address":"192.0.2.30:0/20"}]}"#,
        ),
    ]);
    for address in ["192.0.2.3:0/0", "192.0.2.3:0/20", "192.0.2.3:3300/10"] {
        script.push(Invocation::ok(
            "ceph",
            &cluster(&["osd", "blocklist", "add", address, "86400"]),
            "",
        ));
    }
    script.push(Invocation::ok(
        "ceph", &cluster(BLOCKLIST),
        r#"{"blocklist":[{"addr":"any:192.0.2.3:0/0"},{"addr":"192.0.2.3:0/20"},{"addr":"192.0.2.3:3300/10"},{"addr":"unrelated-incompatible-format"}],"range_blocklist":[]}"#,
    ));
    script.extend(precheck());
    script.extend([
        Invocation::ok("rbd", &scoped(INFO), SECONDARY_INFO),
        Invocation::ok(
            "rbd",
            &scoped(&["mirror", "image", "promote", "ws-vm", "--force"]),
            "",
        ),
        Invocation::ok("rbd", &scoped(&["map", "ws-vm"]), "/dev/rbd0\n"),
    ]);
    script.extend(precheck());
    let runner = FakeCommandRunner::new(script);
    let backend = backend(config(true), runner.clone());
    assert!(matches!(
        backend.attach_primary(&id, &next),
        Err(StorageError::FenceRequired { .. })
    ));
    backend.fence_peer(&id, &node(3), &next).unwrap();
    assert_eq!(
        backend.attach_primary(&id, &next).unwrap(),
        Path::new("/dev/rbd0")
    );
    assert!(matches!(
        backend.attach_primary(&id, &next),
        Err(StorageError::StaleEpoch { .. })
    ));
    runner.assert_complete();
}

#[test]
fn fence_checks_unknown_peer_self_addresses_and_unconfirmed_entries() {
    let id = volume("vm");
    let lease3 = lease(&id, 2, 2, Some(3));
    for ip in ["192.0.2.2", "::ffff:192.0.2.2"] {
        let mut config = config(false);
        config.peer_storage_ips.insert(node(3), ip.parse().unwrap());
        assert!(
            CephRbdBackend::new(config, memory_authority(2), FakeCommandRunner::new([])).is_err()
        );
    }
    let mut self_node = config(false);
    self_node
        .peer_storage_ips
        .insert(node(2), "192.0.2.4".parse().unwrap());
    assert!(
        CephRbdBackend::new(self_node, memory_authority(2), FakeCommandRunner::new([])).is_err()
    );
    let unknown = backend(config(false), FakeCommandRunner::new([]));
    assert!(matches!(
        unknown.fence_peer(&id, &node(4), &lease(&id, 2, 2, Some(4))),
        Err(StorageError::UnknownPeer(_))
    ));

    for (ip, address, absent) in [
        (
            "192.0.2.3",
            "192.0.2.3:0/0",
            r#"[{"addr":"192.0.2.30:0/0"}]"#,
        ),
        (
            "2001:db8::3",
            "[2001:db8::3]:0/0",
            r#"{"blocklist":[],"range_blocklist":[{"addr":"[2001:db8::3]:0/0"}]}"#,
        ),
    ] {
        let runner = FakeCommandRunner::new([
            Invocation::ok("rbd", &scoped(STATUS), r#"{"watchers":[]}"#),
            Invocation::ok(
                "ceph",
                &cluster(&["osd", "blocklist", "add", address, "86400"]),
                "",
            ),
            Invocation::ok("ceph", &cluster(BLOCKLIST), absent),
            Invocation::ok("rbd", &scoped(STATUS), r#"{"watchers":[]}"#),
            Invocation::ok(
                "ceph",
                &cluster(&["osd", "blocklist", "add", address, "86400"]),
                "",
            ),
            Invocation::ok(
                "ceph",
                &cluster(BLOCKLIST),
                &format!(r#"[{{"addr":"{address}"}}]"#),
            ),
        ]);
        let mut config = config(false);
        config.peer_storage_ips.insert(node(3), ip.parse().unwrap());
        let authority = memory_authority(2);
        let backend = CephRbdBackend::new(config, authority.clone(), runner.clone()).unwrap();
        assert!(matches!(
            backend.fence_peer(&id, &node(3), &lease3),
            Err(StorageError::FenceUnconfirmed)
        ));
        assert!(matches!(
            authority.authorize_promote(&id, &lease3),
            Err(StorageError::FenceRequired { .. })
        ));
        backend.fence_peer(&id, &node(3), &lease3).unwrap();
        assert_eq!(authority.authorize_promote(&id, &lease3).unwrap(), 2);
        runner.assert_complete();
    }
}

#[test]
fn upgrading_an_unmarked_mirror_requires_authorization_and_rolls_back_a_failed_stamp() {
    let id = volume("vm");
    let mut info: serde_json::Value = serde_json::from_str(SECONDARY_INFO).unwrap();
    info["features"] = serde_json::json!(["layering", "exclusive-lock"]);
    let info = info.to_string();
    let precheck = || {
        [
            Invocation::ok("rbd", &scoped(INFO), &info),
            Invocation::ok("rbd", &cluster(MAPPINGS), "[]"),
            Invocation::ok("rbd", &scoped(METADATA), ""),
        ]
    };
    let mut script = Vec::from(precheck());
    script.extend(precheck());
    script.extend([
        Invocation::ok("rbd", &scoped(INFO), &info),
        Invocation::ok("rbd", &scoped(&["mirror", "image", "promote", "ws-vm"]), ""),
        Invocation::failed("rbd", &scoped(OWNER)),
        Invocation::ok("rbd", &scoped(&["mirror", "image", "demote", "ws-vm"]), ""),
    ]);
    let runner = FakeCommandRunner::new(script);
    let backend = backend(config(true), runner.clone());
    assert!(matches!(
        backend.attach_primary(&id, &lease(&id, 2, 2, Some(3))),
        Err(StorageError::FenceRequired { .. })
    ));
    assert!(matches!(
        backend.attach_primary(&id, &lease(&id, 1, 2, None)),
        Err(StorageError::CommandFailed { .. })
    ));
    runner.assert_complete();
}

#[test]
fn lease_expiry_during_owner_stamp_demotes_the_promoted_image() {
    struct ExpireOnStamp {
        commands: Arc<FakeCommandRunner>,
        clock: Arc<FakeClock>,
    }
    impl CommandRunner for ExpireOnStamp {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, StorageError> {
            let output = self.commands.run(program, args)?;
            if args.ends_with(OWNER) {
                self.clock.set(NOW + TTL + 1);
            }
            Ok(output)
        }
    }

    let id = volume("vm");
    let mut info: serde_json::Value = serde_json::from_str(SECONDARY_INFO).unwrap();
    info["features"] = serde_json::json!(["exclusive-lock"]);
    let info = info.to_string();
    let commands = FakeCommandRunner::new([
        Invocation::ok("rbd", &scoped(INFO), &info),
        Invocation::ok("rbd", &cluster(MAPPINGS), "[]"),
        Invocation::ok("rbd", &scoped(METADATA), ""),
        Invocation::ok("rbd", &scoped(INFO), &info),
        Invocation::ok("rbd", &scoped(&["mirror", "image", "promote", "ws-vm"]), ""),
        Invocation::ok("rbd", &scoped(OWNER), ""),
        Invocation::ok("rbd", &scoped(&["mirror", "image", "demote", "ws-vm"]), ""),
    ]);
    let clock = Arc::new(FakeClock::new(NOW));
    let backend = CephRbdBackend::new(
        config(true),
        authority(2, clock.clone(), Arc::new(MemoryEpochStore::default())),
        Arc::new(ExpireOnStamp {
            commands: commands.clone(),
            clock,
        }),
    )
    .unwrap();
    assert!(matches!(
        backend.attach_primary(&id, &lease(&id, 1, 2, None)),
        Err(StorageError::LeaseExpired)
    ));
    commands.assert_complete();
}

#[test]
fn failed_map_or_invalid_device_after_promotion_unmaps_before_demotion() {
    let id = volume("vm");
    for map in [
        Invocation::failed("rbd", &scoped(&["map", "ws-vm"])),
        Invocation::ok("rbd", &scoped(&["map", "ws-vm"]), "invalid device"),
    ] {
        let runner = FakeCommandRunner::new([
            Invocation::ok("rbd", &scoped(INFO), SECONDARY_INFO),
            Invocation::ok("rbd", &cluster(MAPPINGS), "[]"),
            Invocation::ok("rbd", &scoped(METADATA), STAMPED),
            Invocation::ok("rbd", &scoped(INFO), SECONDARY_INFO),
            Invocation::ok("rbd", &scoped(&["mirror", "image", "promote", "ws-vm"]), ""),
            map,
            Invocation::ok("rbd", &cluster(MAPPINGS), MAPPED),
            Invocation::ok("rbd", &cluster(&["unmap", "/dev/rbd7"]), ""),
            Invocation::ok("rbd", &cluster(MAPPINGS), "[]"),
            Invocation::ok("rbd", &scoped(&["mirror", "image", "demote", "ws-vm"]), ""),
        ]);
        let error = backend(config(true), runner.clone())
            .attach_primary(&id, &lease(&id, 1, 2, None))
            .unwrap_err();
        assert!(matches!(
            error,
            StorageError::CommandFailed { .. } | StorageError::InvalidResponse(_)
        ));
        runner.assert_complete();
    }
}

#[test]
fn bootstrap_never_forces_and_bad_device_paths_consume_the_accepted_epoch() {
    let id = volume("vm");
    let lease = lease(&id, 1, 2, None);
    let runner = FakeCommandRunner::new([
        Invocation::ok("rbd", &scoped(INFO), SECONDARY_INFO),
        Invocation::ok("rbd", &cluster(MAPPINGS), MAPPED),
        Invocation::ok("rbd", &scoped(METADATA), STAMPED),
        Invocation::ok("rbd", &scoped(INFO), SECONDARY_INFO),
        Invocation::ok("rbd", &scoped(&["mirror", "image", "promote", "ws-vm"]), ""),
    ]);
    assert_eq!(
        backend(config(true), runner.clone())
            .attach_primary(&id, &lease)
            .unwrap(),
        Path::new("/dev/rbd7")
    );
    assert!(
        runner
            .calls()
            .iter()
            .all(|(_, args)| !args.iter().any(|arg| arg == "--force"))
    );
    runner.assert_complete();

    for path in [
        "/tmp/evil",
        "../",
        "/dev/mapper/rbd1",
        "/dev/rbd1/../evil",
        "/dev/rbd",
        "/dev/rbd01",
        "/dev/rbd1 trailing",
        " /dev/rbd1",
        "/dev/rbd1\n\n",
    ] {
        let runner = FakeCommandRunner::new([
            Invocation::ok("rbd", &scoped(INFO), IMAGE),
            Invocation::ok("rbd", &cluster(MAPPINGS), "[]"),
            Invocation::ok("rbd", &scoped(METADATA), STAMPED),
            Invocation::ok("rbd", &scoped(&["map", "ws-vm"]), path),
            Invocation::ok("rbd", &scoped(INFO), IMAGE),
            Invocation::ok("rbd", &cluster(MAPPINGS), "[]"),
            Invocation::ok("rbd", &scoped(METADATA), STAMPED),
        ]);
        let backend = backend(config(false), runner.clone());
        assert!(
            matches!(
                backend.attach_primary(&id, &lease),
                Err(StorageError::InvalidResponse(_))
            ),
            "{path:?}"
        );
        assert!(matches!(
            backend.attach_primary(&id, &lease),
            Err(StorageError::StaleEpoch { .. })
        ));
        runner.assert_complete();
    }
}

#[test]
fn attach_and_demote_ignore_snapshot_when_no_image_is_mapped() {
    let id = volume("vm");
    let runner = FakeCommandRunner::new([
        Invocation::ok("rbd", &scoped(INFO), IMAGE),
        Invocation::ok("rbd", &cluster(MAPPINGS), SNAPSHOT_MAPPED),
        Invocation::ok("rbd", &scoped(METADATA), STAMPED),
        Invocation::ok("rbd", &scoped(&["map", "ws-vm"]), "/dev/rbd7\n"),
        Invocation::ok("rbd", &cluster(MAPPINGS), SNAPSHOT_MAPPED),
    ]);
    let backend = backend(config(false), runner.clone());
    assert_eq!(
        backend
            .attach_primary(&id, &lease(&id, 1, 2, None))
            .unwrap(),
        Path::new("/dev/rbd7")
    );
    backend.demote_secondary(&id).unwrap();
    runner.assert_complete();
}

#[test]
fn attach_and_demote_select_only_image_when_snapshot_is_also_mapped() {
    let id = volume("vm");
    let mappings = format!(
        "[{},{}]",
        SNAPSHOT_MAPPED.trim_matches(['[', ']']),
        MAPPED.trim_matches(['[', ']'])
    );
    let runner = FakeCommandRunner::new([
        Invocation::ok("rbd", &scoped(INFO), IMAGE),
        Invocation::ok("rbd", &cluster(MAPPINGS), &mappings),
        Invocation::ok("rbd", &scoped(METADATA), STAMPED),
        Invocation::ok("rbd", &cluster(MAPPINGS), &mappings),
        Invocation::ok("rbd", &cluster(&["unmap", "/dev/rbd7"]), ""),
        Invocation::ok("rbd", &cluster(MAPPINGS), SNAPSHOT_MAPPED),
    ]);
    let backend = backend(config(false), runner.clone());
    assert_eq!(
        backend
            .attach_primary(&id, &lease(&id, 1, 2, None))
            .unwrap(),
        Path::new("/dev/rbd7")
    );
    backend.demote_secondary(&id).unwrap();
    runner.assert_complete();
}

#[test]
fn demote_requires_verified_unmap_and_snapshot_names_are_checked() {
    let id = volume("vm");
    for still_mapped in [false, true] {
        let mut script = vec![
            Invocation::ok("rbd", &cluster(MAPPINGS), MAPPED),
            Invocation::ok("rbd", &cluster(&["unmap", "/dev/rbd7"]), ""),
            Invocation::ok(
                "rbd",
                &cluster(MAPPINGS),
                if still_mapped { MAPPED } else { WRONG_MAPPINGS },
            ),
        ];
        if !still_mapped {
            script.push(Invocation::ok(
                "rbd",
                &scoped(&["mirror", "image", "demote", "ws-vm"]),
                "",
            ));
        }
        script.push(Invocation::ok(
            "rbd",
            &scoped(&["snap", "create", "ws-vm@Snap.1"]),
            "",
        ));
        let runner = FakeCommandRunner::new(script);
        let backend = backend(config(true), runner.clone());
        assert_eq!(backend.demote_secondary(&id).is_err(), still_mapped);
        for invalid in ["-rf", "a@b", "../x"] {
            assert!(matches!(
                backend.snapshot_create(&id, invalid),
                Err(StorageError::InvalidInput(_))
            ));
        }
        backend.snapshot_create(&id, "Snap.1").unwrap();
        runner.assert_complete();
    }
}

// Adapted from the recorded snapshot-mirror status in the Ceph Storage 4
// Block Device Guide, using Ceph Squid's JSON field names.
const PRIMARY_STATUS: &str = r#"{
    "name":"ws-vm",
    "global_id":"47fd1aae-5f19-4193-a5df-562b5c644ea7",
    "state":"up+stopped",
    "description":"local image is primary",
    "last_update":"2022-01-20 12:42:54",
    "peer_sites":[{
        "site_name":"site-b",
        "mirror_uuids":"bfd09289-c9c9-40c8-b2d3-ead9b6a99a45",
        "state":"up+replaying",
        "description":"replaying, {\"bytes_per_second\":0.0,\"bytes_per_snapshot\":0.0,\"local_snapshot_timestamp\":1642693094,\"remote_snapshot_timestamp\":1642693094,\"replay_state\":\"idle\"}",
        "last_update":"2022-01-20 12:42:59"
    }]
}"#;
const DOWN_STATUS: &str = r#"{"name":"ws-vm","global_id":"ec3459d8-a8c0-44c0-8d9c-61a973a61544","state":"down+unknown","description":"status not found","last_update":"2022-01-20 12:42:54"}"#;

#[test]
fn healthy_primary_without_local_mirror_daemon_keeps_quorum() {
    let mut status: serde_json::Value = serde_json::from_str(PRIMARY_STATUS).unwrap();
    let local = status.as_object_mut().unwrap();
    for field in ["state", "description", "last_update"] {
        local.remove(field);
    }
    let absent = status.to_string();
    status["state"] = "down+unknown".into();
    status["description"] = "status not found".into();
    let down_unknown = status.to_string();
    for status in [absent, down_unknown] {
        let runner = FakeCommandRunner::new([
            Invocation::ok("rbd", &scoped(INFO), PRIMARY_INFO),
            Invocation::ok("rbd", &scoped(MIRROR), &status),
        ]);
        let health = backend(config(true), runner.clone())
            .sync_status(&volume("vm"))
            .unwrap();
        assert_eq!(health.role, VolumeRole::Primary);
        assert!(health.quorum && health.in_sync);
        assert_eq!(
            health.degraded_reason.as_deref(),
            Some("no local rbd-mirror daemon")
        );
        runner.assert_complete();
    }
}

#[test]
fn idle_secondary_without_peer_rows_reports_healthy_replay() {
    // Sanitized Ceph Octopus image record from verbose mirror pool status.
    let status = r#"{
        "name":"ws-vm",
        "global_id":"ec3459d8-a8c0-44c0-8d9c-61a973a61544",
        "state":"up+replaying",
        "description":"replaying, {\"bytes_per_second\":0.0,\"bytes_per_snapshot\":1613010944.0,\"local_snapshot_timestamp\":1671100623,\"remote_snapshot_timestamp\":1671100623,\"replay_state\":\"idle\"}",
        "daemon_service":{"service_id":"1","instance_id":"2","daemon_id":"mirror","hostname":"storage.example"},
        "last_update":"2023-01-12 11:57:41"
    }"#;
    let runner = FakeCommandRunner::new([
        Invocation::ok("rbd", &scoped(INFO), SECONDARY_INFO),
        Invocation::ok("rbd", &scoped(MIRROR), status),
    ]);
    let health = backend(config(true), runner.clone())
        .sync_status(&volume("vm"))
        .unwrap();
    assert_eq!(health.role, VolumeRole::Secondary);
    assert!(health.in_sync);
    assert_eq!(health.lag_bytes, None);
    runner.assert_complete();
}

#[test]
fn mirror_health_uses_snapshot_progress_and_authoritative_role() {
    let id = volume("vm");
    let healthy = PRIMARY_STATUS;
    let uuid = "bfd09289-c9c9-40c8-b2d3-ead9b6a99a45";
    let array_uuid = healthy.replace(&format!("\"{uuid}\""), &format!("[\"{uuid}\",\"other\"]"));
    let no_uuid = healthy.replace(&format!("\"{uuid}\""), "[]");
    let syncing = healthy.replace(r#"\"idle\""#, r#"\"syncing\""#).replace(
        r#"\"bytes_per_snapshot\":0.0"#,
        r#"\"bytes_per_snapshot\":262144.25"#,
    );
    let split_brain = healthy
        .replace("up+replaying", "up+error")
        .replace("replaying, ", "split-brain detected, ");
    let error = healthy.replace("up+stopped", "up+error");
    let runner = FakeCommandRunner::new(
        [
            healthy,
            &array_uuid,
            &no_uuid,
            &syncing,
            &split_brain,
            &error,
            DOWN_STATUS,
        ]
        .into_iter()
        .flat_map(|status| {
            [
                Invocation::ok("rbd", &scoped(INFO), PRIMARY_INFO),
                Invocation::ok("rbd", &scoped(MIRROR), status),
            ]
        }),
    );
    let mirror = backend(config(true), runner.clone());
    for expected_id in [uuid, uuid, "site-b"] {
        let primary = mirror.sync_status(&id).unwrap();
        assert_eq!(primary.role, VolumeRole::Primary);
        assert!(primary.in_sync);
        assert_eq!(primary.peers[0].peer_id, expected_id);
        assert_eq!(
            primary.peers[0].last_update.as_deref(),
            Some("2022-01-20 12:42:59")
        );
        assert_eq!(primary.peers[0].lag_bytes, None);
    }
    let replay = mirror.sync_status(&id).unwrap();
    assert!(!replay.in_sync && !replay.peers[0].in_sync);
    assert_eq!(replay.peers[0].disk, DiskState::Consistent);
    assert_eq!(replay.peers[0].lag_bytes, Some(262145));
    for problem in ["split-brain", "up+error", "down+unknown"] {
        let unhealthy = mirror.sync_status(&id).unwrap();
        assert_eq!(unhealthy.role, VolumeRole::Primary);
        assert!(!unhealthy.in_sync);
        assert!(unhealthy.degraded_reason.unwrap().contains(problem));
    }
    runner.assert_complete();
}

#[test]
fn already_primary_image_is_mapped_while_mirror_daemon_is_down() {
    let id = volume("vm");
    let runner = FakeCommandRunner::new([
        Invocation::ok("rbd", &scoped(INFO), PRIMARY_INFO),
        Invocation::ok("rbd", &scoped(MIRROR), DOWN_STATUS),
        Invocation::ok("rbd", &scoped(INFO), PRIMARY_INFO),
        Invocation::ok("rbd", &cluster(MAPPINGS), WRONG_MAPPINGS),
        Invocation::ok("rbd", &scoped(METADATA), STAMPED),
        Invocation::ok("rbd", &scoped(INFO), PRIMARY_INFO),
        Invocation::ok("rbd", &scoped(&["map", "ws-vm"]), "/dev/rbd8\n"),
    ]);
    let backend = backend(config(true), runner.clone());
    assert_eq!(backend.sync_status(&id).unwrap().role, VolumeRole::Primary);
    assert_eq!(
        backend
            .attach_primary(&id, &lease(&id, 1, 2, None))
            .unwrap(),
        Path::new("/dev/rbd8")
    );
    runner.assert_complete();
}

#[test]
fn transient_ceph_precheck_failures_leave_the_promotion_epoch_available() {
    let id = volume("vm");
    let runner = FakeCommandRunner::new([
        Invocation::failed("rbd", &scoped(INFO)),
        Invocation::ok("rbd", &scoped(INFO), r#"{"name":"ws-vm","size":0}"#),
        Invocation::ok("rbd", &scoped(INFO), IMAGE),
        Invocation::failed("rbd", &cluster(MAPPINGS)),
        Invocation::ok("rbd", &scoped(INFO), IMAGE),
        Invocation::ok("rbd", &cluster(MAPPINGS), MAPPED),
        Invocation::ok("rbd", &scoped(METADATA), STAMPED),
        Invocation::ok("rbd", &scoped(INFO), IMAGE),
        Invocation::ok("rbd", &cluster(MAPPINGS), MAPPED),
    ]);
    let backend = backend(config(false), runner.clone());
    let token = lease(&id, 1, 2, None);
    assert!(matches!(
        backend.attach_primary(&id, &token),
        Err(StorageError::CommandFailed { .. })
    ));
    assert!(matches!(
        backend.attach_primary(&id, &token),
        Err(StorageError::InvalidResponse(_))
    ));
    assert!(matches!(
        backend.attach_primary(&id, &token),
        Err(StorageError::CommandFailed { .. })
    ));
    assert_eq!(
        backend.attach_primary(&id, &token).unwrap(),
        Path::new("/dev/rbd7")
    );
    let health = backend.sync_status(&id).unwrap();
    assert_eq!(health.role, VolumeRole::Primary);
    assert_eq!(health.local_disk, DiskState::UpToDate);
    runner.assert_complete();
}
