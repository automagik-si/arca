use super::*;

fn config(mirrored: bool) -> CephRbdConfig {
    CephRbdConfig {
        mirror_interval: mirrored.then(|| "10s".into()),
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
const ENABLE: &[&str] = &[
    "mirror",
    "image",
    "enable",
    "incus/arca-workspaces/ws-vm",
    "snapshot",
];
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
    "10s",
];
const STATUS: &[&str] = &["status", "ws-vm", "--format", "json"];
const BLOCKLIST: &[&str] = &["osd", "blocklist", "ls", "--format", "json"];
const MIRROR: &[&str] = &["mirror", "image", "status", "ws-vm", "--format", "json"];
const MAPPINGS: &[&str] = &["device", "list", "--format", "json"];
const MAPPED: &str =
    r#"[{"pool":"incus","namespace":"arca-workspaces","name":"ws-vm","device":"/dev/rbd7"}]"#;
const WRONG_MAPPINGS: &str = r#"[
 {"pool":"incus","namespace":"others","name":"ws-vm","device":"/dev/rbd1"},
 {"pool":"others","namespace":"arca-workspaces","name":"ws-vm","device":"/dev/rbd2"},
 {"pool":"incus","namespace":"arca-workspaces","name":"ws-vm-similar","device":"/dev/rbd3"}
]"#;
const SECONDARY: &str =
    r#"{"state":"up+replaying","last_update":"2026-01-01 00:00:00","up":true,"primary":false}"#;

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
        "0s",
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
    let runner = FakeCommandRunner::new([Invocation::ok("rbd", CREATE, "")]);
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
    for failure in [None, Some("enable"), Some("schedule")] {
        let mut script = vec![Invocation::ok("rbd", CREATE, "")];
        if failure == Some("enable") {
            script.push(Invocation::failed("rbd", ENABLE));
        } else {
            script.push(Invocation::ok("rbd", ENABLE, ""));
            script.push(if failure == Some("schedule") {
                Invocation::failed("rbd", SCHEDULE)
            } else {
                Invocation::ok("rbd", SCHEDULE, "")
            });
        }
        if failure.is_some() {
            script.push(Invocation::ok("rbd", &["rm", "ws-vm"], ""));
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
    let runner = FakeCommandRunner::new([
        Invocation::ok(
            "rbd",
            STATUS,
            r#"{"watchers":[{"address":"192.0.2.3:0/20"},{"address":"v2:192.0.2.3:3300/10"},{"address":"192.0.2.30:0/20"}]}"#,
        ),
        Invocation::ok(
            "ceph",
            &["osd", "blocklist", "add", "192.0.2.3:0/20", "86400"],
            "",
        ),
        Invocation::ok(
            "ceph",
            &["osd", "blocklist", "add", "192.0.2.3:3300/10", "86400"],
            "",
        ),
        Invocation::ok(
            "ceph",
            BLOCKLIST,
            r#"{"blocklist":[{"addr":"192.0.2.3:0/20"},{"addr":"192.0.2.3:3300/10"}],"range_blocklist":[]}"#,
        ),
        Invocation::ok("rbd", MIRROR, SECONDARY),
        Invocation::ok(
            "rbd",
            &["mirror", "image", "promote", "ws-vm", "--force"],
            "",
        ),
        Invocation::ok("rbd", MAPPINGS, WRONG_MAPPINGS),
        Invocation::ok("rbd", &["map", "ws-vm"], "/dev/rbd0\n"),
    ]);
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
        ("192.0.2.3", "192.0.2.3/0", r#"[{"addr":"192.0.2.30:0/0"}]"#),
        (
            "2001:db8::3",
            "[2001:db8::3]/0",
            r#"{"blocklist":[],"range_blocklist":[{"addr":"[2001:db8::3]/0"}]}"#,
        ),
    ] {
        let runner = FakeCommandRunner::new([
            Invocation::ok("rbd", STATUS, r#"{"watchers":[]}"#),
            Invocation::ok("ceph", &["osd", "blocklist", "add", address, "86400"], ""),
            Invocation::ok("ceph", BLOCKLIST, absent),
            Invocation::ok("rbd", STATUS, r#"{"watchers":[]}"#),
            Invocation::ok("ceph", &["osd", "blocklist", "add", address, "86400"], ""),
            Invocation::ok("ceph", BLOCKLIST, &format!(r#"[{{"addr":"{address}"}}]"#)),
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
fn bootstrap_never_forces_and_bad_device_paths_consume_the_accepted_epoch() {
    let id = volume("vm");
    let lease = lease(&id, 1, 2, None);
    let runner = FakeCommandRunner::new([
        Invocation::ok("rbd", MIRROR, SECONDARY),
        Invocation::ok("rbd", &["mirror", "image", "promote", "ws-vm"], ""),
        Invocation::ok("rbd", MAPPINGS, MAPPED),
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
            Invocation::ok("rbd", MAPPINGS, "[]"),
            Invocation::ok("rbd", &["map", "ws-vm"], path),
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
fn demote_requires_verified_unmap_and_snapshot_names_are_checked() {
    let id = volume("vm");
    for still_mapped in [false, true] {
        let mut script = vec![
            Invocation::ok("rbd", MAPPINGS, MAPPED),
            Invocation::ok("rbd", &["unmap", "/dev/rbd7"], ""),
            Invocation::ok(
                "rbd",
                MAPPINGS,
                if still_mapped { MAPPED } else { WRONG_MAPPINGS },
            ),
        ];
        if !still_mapped {
            script.push(Invocation::ok(
                "rbd",
                &["mirror", "image", "demote", "ws-vm"],
                "",
            ));
        }
        script.push(Invocation::ok(
            "rbd",
            &["snap", "create", "ws-vm@Snap.1"],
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

#[test]
fn sync_status_parses_ceph_state_without_assuming_zero_snapshot_lag() {
    let id = volume("vm");
    let runner = FakeCommandRunner::new([
        Invocation::ok(
            "rbd",
            MIRROR,
            r#"{"state":"up+stopped","description":"local image is primary","peer_sites":[{"mirror_uuid":"uuid","state":"up+replaying","last_update":"2026-01-01 00:00:00","lag_bytes":0}]}"#,
        ),
        Invocation::ok("rbd", MIRROR, SECONDARY),
        Invocation::ok(
            "rbd",
            MIRROR,
            r#"{"state":"up+error","description":"split-brain detected"}"#,
        ),
        Invocation::ok("rbd", MIRROR, r#"{"state":"error","up":true}"#),
        Invocation::ok("rbd", MIRROR, r#"{"state":"down+unknown","up":false}"#),
        Invocation::ok(
            "rbd",
            MIRROR,
            r#"{"state":"up+stopped","peer_sites":["invalid"]}"#,
        ),
    ]);
    let mirror = backend(config(true), runner.clone());
    let primary = mirror.sync_status(&id).unwrap();
    assert_eq!(primary.role, VolumeRole::Primary);
    assert!(primary.in_sync);
    assert_eq!(primary.peers[0].peer_id, "uuid");
    assert_eq!(
        primary.peers[0].last_update.as_deref(),
        Some("2026-01-01 00:00:00")
    );
    let secondary = mirror.sync_status(&id).unwrap();
    assert_eq!(secondary.role, VolumeRole::Secondary);
    assert!(!secondary.in_sync);
    for problem in ["split-brain", "error", "down+unknown"] {
        let unhealthy = mirror.sync_status(&id).unwrap();
        assert_eq!(unhealthy.role, VolumeRole::Unknown);
        assert!(!unhealthy.quorum && !unhealthy.in_sync);
        assert!(unhealthy.degraded_reason.unwrap().contains(problem));
    }
    assert!(matches!(
        mirror.sync_status(&id),
        Err(StorageError::Json(_))
    ));
    runner.assert_complete();

    let runner = FakeCommandRunner::new([
        Invocation::ok(
            "rbd",
            &["info", "ws-vm", "--format", "json"],
            r#"{"name":"ws-vm","size":2097152}"#,
        ),
        Invocation::ok("rbd", MAPPINGS, MAPPED),
    ]);
    let standalone = backend(config(false), runner.clone())
        .sync_status(&id)
        .unwrap();
    assert_eq!(standalone.role, VolumeRole::Primary);
    assert_eq!(standalone.local_disk, DiskState::UpToDate);
    runner.assert_complete();
}
