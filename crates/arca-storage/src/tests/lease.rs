use std::{fs, os::unix::fs::PermissionsExt, sync::Barrier, thread};

use super::*;

#[test]
fn used_epochs_are_rejected_and_named_fences_require_exact_confirmation() {
    let id = volume("vm");
    let store = Arc::new(MemoryEpochStore::default());
    let authority = authority(2, Arc::new(FakeClock::new(NOW)), store.clone());
    let first = lease(&id, 1, 2, None);
    assert_eq!(authority.authorize_promote(&id, &first).unwrap(), 1);
    assert!(matches!(
        authority.authorize_promote(&id, &first),
        Err(StorageError::StaleEpoch {
            epoch: 1,
            last_observed_epoch: 1
        })
    ));
    let second = lease(&id, 2, 2, Some(3));
    assert!(matches!(
        authority.authorize_promote(&id, &second),
        Err(StorageError::FenceRequired { epoch: 2, .. })
    ));
    assert!(matches!(
        authority.verify_fence_lease(&id, &node(4), &second),
        Err(StorageError::WrongFenceTarget)
    ));
    for (epoch, peer) in [(2, 4), (3, 3)] {
        authority.record_fence(&id, epoch, &node(peer)).unwrap();
        assert!(matches!(
            authority.authorize_promote(&id, &second),
            Err(StorageError::FenceRequired { .. })
        ));
    }
    let epoch = authority
        .verify_fence_lease(&id, &node(3), &second)
        .unwrap();
    authority.record_fence(&id, epoch, &node(3)).unwrap();
    assert_eq!(authority.authorize_promote(&id, &second).unwrap(), 2);
    assert_eq!(
        store.read(&id).unwrap().fenced_peers,
        [(3, [node(3).to_string()].into())].into()
    );
    assert!(matches!(
        authority.record_fence(&id, 2, &node(3)),
        Err(StorageError::StaleEpoch { .. })
    ));
    assert!(matches!(
        authority.verify_fence_lease(&id, &node(3), &second),
        Err(StorageError::StaleEpoch { .. })
    ));
}

#[test]
fn only_consecutive_self_authorized_epochs_can_skip_fencing() {
    let id = volume("vm");
    let dir = TempDir::new();
    let clock = Arc::new(FakeClock::new(NOW));
    let store = Arc::new(FileEpochStore::open(dir.path()).unwrap());
    let first = authority(2, clock.clone(), store);
    assert_eq!(
        first
            .authorize_promote(&id, &lease(&id, 1, 2, None))
            .unwrap(),
        1
    );
    drop(first);

    let store = Arc::new(FileEpochStore::open(dir.path()).unwrap());
    let restarted = authority(2, clock.clone(), store);
    assert!(matches!(
        restarted.authorize_promote(&id, &lease(&id, 3, 2, None)),
        Err(StorageError::FenceTargetRequired)
    ));
    assert_eq!(
        restarted
            .authorize_promote(&id, &lease(&id, 2, 2, None))
            .unwrap(),
        2
    );

    // An older ledger records the epoch but has no evidence of who authorized it.
    fs::write(
        dir.path().join("epochs.json"),
        r#"{"vm":{"last_observed_epoch":2,"fenced_peers":{}}}"#,
    )
    .unwrap();
    let store = Arc::new(FileEpochStore::open(dir.path()).unwrap());
    let legacy = authority(2, clock, store);
    assert!(matches!(
        legacy.authorize_promote(&id, &lease(&id, 3, 2, None)),
        Err(StorageError::FenceTargetRequired)
    ));
}

#[test]
fn a_lost_epoch_one_requires_explicit_fenced_rebootstrap() {
    let id = volume("vm");
    let dir = TempDir::new();
    let clock = Arc::new(FakeClock::new(NOW));
    let open = || {
        authority(
            2,
            clock.clone(),
            Arc::new(FileEpochStore::open(dir.path()).unwrap()),
        )
    };
    let before = open();
    let current = lease(&id, 3, 2, None);
    assert!(matches!(
        before.authorize_promote(&id, &current),
        Err(StorageError::FenceTargetRequired)
    ));
    assert!(
        before
            .prepare_rebootstrap(&id, &current, 4, || panic!("stale lease"))
            .is_err()
    );
    let missing_fence = StorageError::FenceRequired {
        epoch: 3,
        target: node(3).to_string(),
    };
    assert!(matches!(
        before.prepare_rebootstrap(&id, &current, 3, || Err(missing_fence)),
        Err(StorageError::FenceRequired { .. })
    ));
    assert!(matches!(
        before.authorize_promote(&id, &current),
        Err(StorageError::FenceTargetRequired)
    ));
    before
        .prepare_rebootstrap(&id, &current, 3, || Ok(()))
        .unwrap();
    assert_eq!(before.epoch_state(&id).unwrap().last_observed_epoch, 0);
    drop(before);

    let after = open();
    assert!(matches!(
        after.authorize_promote(&id, &lease(&id, 1, 2, None)),
        Err(StorageError::StaleEpoch { .. })
    ));
    assert!(matches!(
        after.authorize_promote(&id, &lease(&id, 4, 2, None)),
        Err(StorageError::FenceTargetRequired)
    ));
    assert_eq!(after.authorize_promote(&id, &current).unwrap(), 3);
    assert!(
        after
            .prepare_rebootstrap(&id, &lease(&id, 4, 2, None), 4, || panic!(
                "already initialized"
            ))
            .is_err()
    );
    assert_eq!(
        after
            .authorize_promote(&id, &lease(&id, 4, 2, None))
            .unwrap(),
        4
    );
}

#[test]
fn signatures_identity_and_validity_window_are_checked_before_epoch_use() {
    let id = volume("vm");
    let clock = Arc::new(FakeClock::new(NOW));
    let store = Arc::new(MemoryEpochStore::default());
    let authority = authority(2, clock.clone(), store.clone());
    let valid = lease(&id, 1, 2, None);
    let mut tampered = valid.clone();
    tampered.epoch = 2;
    assert!(matches!(
        authority.authorize_promote(&id, &tampered),
        Err(StorageError::LeaseVerification(
            arca_witness::VerifyError::InvalidSignature
        ))
    ));

    let mut wrong_witness = valid.clone();
    wrong_witness.witness_node_id = node(4).to_string();
    sign(&mut wrong_witness, 4);
    assert!(matches!(
        authority.authorize_promote(&id, &wrong_witness),
        Err(StorageError::LeaseVerification(
            arca_witness::VerifyError::UnexpectedWitness
        ))
    ));

    let mut wrong_cluster = valid.clone();
    wrong_cluster.cluster_id = "other".into();
    sign(&mut wrong_cluster, 1);
    assert!(matches!(
        authority.authorize_promote(&id, &wrong_cluster),
        Err(StorageError::WrongCluster)
    ));
    assert!(matches!(
        authority.authorize_promote(&volume("other"), &valid),
        Err(StorageError::WrongResource)
    ));
    assert!(matches!(
        authority.authorize_promote(&id, &lease(&id, 1, 3, None)),
        Err(StorageError::WrongHolder)
    ));

    clock.set(NOW - 1);
    assert!(matches!(
        authority.authorize_promote(&id, &valid),
        Err(StorageError::LeaseNotYetValid)
    ));
    clock.set(NOW + TTL);
    assert!(matches!(
        authority.authorize_promote(&id, &valid),
        Err(StorageError::LeaseExpired)
    ));
    let mut overflow = valid.clone();
    overflow.issued_at_ms = u64::MAX - 1;
    sign(&mut overflow, 1);
    clock.set(u64::MAX - 1);
    assert!(matches!(
        authority.authorize_promote(&id, &overflow),
        Err(StorageError::LeaseTimeOverflow)
    ));
    assert_eq!(store.read(&id).unwrap(), EpochState::default());

    clock.set(NOW + TTL - 1);
    assert_eq!(authority.authorize_promote(&id, &valid).unwrap(), 1);
}

#[test]
fn file_store_survives_reopen_and_refuses_corrupt_or_missing_state() {
    let dir = TempDir::new();
    let path = dir.path().join("epochs.json");
    let id = volume("vm");
    let peer = node(3);
    let clock = Arc::new(FakeClock::new(NOW));
    {
        let store = Arc::new(FileEpochStore::open(dir.path()).unwrap());
        let authority = authority(2, clock.clone(), store);
        authority
            .authorize_promote(&id, &lease(&id, 1, 2, None))
            .unwrap();
        let next = lease(&id, 2, 2, Some(3));
        let epoch = authority.verify_fence_lease(&id, &peer, &next).unwrap();
        authority.record_fence(&id, epoch, &peer).unwrap();
    }
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let store = Arc::new(FileEpochStore::open(dir.path()).unwrap());
    let authority = authority(2, clock, store.clone());
    assert!(matches!(
        authority.authorize_promote(&id, &lease(&id, 1, 2, None)),
        Err(StorageError::StaleEpoch { .. })
    ));
    assert_eq!(
        authority
            .authorize_promote(&id, &lease(&id, 2, 2, Some(3)))
            .unwrap(),
        2
    );
    assert_eq!(store.read(&id).unwrap().last_observed_epoch, 2);
    assert!(store.read(&id).unwrap().fenced_peers.is_empty());
    fs::write(&path, b"{ broken").unwrap();
    assert!(matches!(store.read(&id), Err(StorageError::Json(_))));
    assert!(FileEpochStore::open(dir.path()).is_err());
    assert!(
        authority
            .authorize_promote(&id, &lease(&id, 3, 2, None))
            .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), b"{ broken");
    fs::remove_file(&path).unwrap();
    assert!(FileEpochStore::open(dir.path()).is_err());
}

#[test]
fn concurrent_attach_can_dispatch_only_once_across_store_instances() {
    use super::ceph::{IMAGE, INFO, MAPPINGS, METADATA, STAMPED, cluster, scoped};

    struct ConcurrentRunner(Arc<FakeCommandRunner>);

    impl CommandRunner for ConcurrentRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, StorageError> {
            assert_eq!(program, "rbd");
            let stdout = if args == scoped(INFO) {
                IMAGE
            } else if args == scoped(METADATA) {
                STAMPED
            } else if args == cluster(MAPPINGS) {
                "[]"
            } else {
                return self.0.run(program, args);
            };
            Ok(CommandOutput {
                status_code: 0,
                stdout: stdout.into(),
                stderr: String::new(),
            })
        }
    }

    let dir = TempDir::new();
    let id = volume("vm");
    let lease = lease(&id, 1, 2, None);
    let runner = Arc::new(ConcurrentRunner(FakeCommandRunner::new([Invocation::ok(
        "rbd",
        &scoped(&["map", "ws-vm"]),
        "/dev/rbd42\n",
    )])));
    let barrier = Barrier::new(8);
    let results = thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let backend = CephRbdBackend::new(
                    CephRbdConfig::default(),
                    authority(
                        2,
                        Arc::new(FakeClock::new(NOW)),
                        Arc::new(FileEpochStore::open(dir.path()).unwrap()),
                    ),
                    runner.clone(),
                )
                .unwrap();
                let (id, lease, barrier) = (&id, &lease, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    backend.attach_primary(id, lease)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(StorageError::StaleEpoch { .. })))
            .count(),
        7
    );
    runner.0.assert_complete();
    assert_eq!(runner.0.calls().len(), 1);
}
