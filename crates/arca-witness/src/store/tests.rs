use super::*;
use crate::test_support::{Temp, claim, granted, inspect, release};
use iroh_base::SecretKey;

fn node(byte: u8) -> EndpointId {
    SecretKey::from_bytes(&[byte; 32]).public()
}

fn clock(wall_ms: u64) -> impl FnOnce() -> Clock {
    move || Clock {
        monotonic: Instant::now(),
        wall_ms,
    }
}

fn refused(reason: Refusal) -> Response {
    Response::Refused { reason }
}

#[test]
fn status_releases_its_shared_lock_before_startup_can_try_the_exclusive_lock() {
    let tmp = Temp::new();
    let state = tmp.state();
    drop(LeaseStore::open(state.clone()).unwrap());

    std::thread::scope(|scope| {
        let (idle_locked, wait_for_idle) = std::sync::mpsc::channel();
        let (start_open, wait_for_open) = std::sync::mpsc::channel();
        let status_state = state.clone();
        let status = scope.spawn(move || {
            LeaseStatus::running_with(&status_state, || {
                let gate = File::open(status_state.dir().join(SERVE_GATE)).unwrap();
                idle_locked.send(gate.try_lock()).unwrap();
                wait_for_open.recv().unwrap();
            })
        });
        let gate = wait_for_idle.recv().unwrap();
        let start_state = state.clone();
        let startup = scope.spawn(move || {
            start_open.send(()).unwrap();
            LeaseStore::open(start_state)
        });
        assert!(matches!(gate, Err(std::fs::TryLockError::WouldBlock)));
        assert!(!status.join().unwrap().unwrap());
        assert!(startup.join().unwrap().is_ok());
    });
}

#[tokio::test(start_paused = true)]
async fn restart_preserves_cas_and_holds_full_ttl_despite_backward_wall_jump() {
    let tmp = Temp::new();
    let state = tmp.state();
    let a = node(21);
    let b = node(22);
    let store = LeaseStore::open_with_clock(state.clone(), clock(100_000)).unwrap();
    assert!(LeaseStore::open(state.clone()).is_err(), "exclusive writer");
    let first = granted(store.handle_with_clock(a, claim(0, None, 10_000), clock(100_000)));
    assert_eq!(first.epoch, 1);
    assert_eq!(
        fs::metadata(state.dir().join(LEASES))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(state.dir()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(!state.dir().join(TEMP).exists());

    let takeover = claim(1, Some(a.to_string()), 10_000);
    assert_eq!(
        store.handle_with_clock(b, takeover.clone(), clock(9_000_000)),
        Response::LeaseHeld {
            lease: first.clone(),
            retry_after_ms: 10_000
        },
    );
    drop(store);
    let restarted = LeaseStore::open_with_clock(state.clone(), clock(104_000)).unwrap();
    assert_eq!(
        restarted.handle(b, claim(0, None, 10_000)),
        Response::Conflict {
            current_epoch: 1,
            current_lease: Some(first.clone()),
            active: true,
            remaining_ms: 10_000,
            request_id: None,
        },
    );
    assert_eq!(
        restarted.handle(b, takeover.clone()),
        Response::LeaseHeld {
            lease: first.clone(),
            retry_after_ms: 10_000
        },
    );

    drop(restarted);
    let restarted = LeaseStore::open_with_clock(state.clone(), clock(80_000)).unwrap();
    assert_eq!(
        restarted.handle(b, takeover.clone()),
        Response::LeaseHeld {
            lease: first,
            retry_after_ms: 10_000
        },
    );
    tokio::time::advance(Duration::from_millis(9_999)).await;
    assert!(matches!(
        restarted.handle(b, takeover.clone()),
        Response::LeaseHeld {
            retry_after_ms: 1,
            ..
        }
    ));
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(
        restarted.handle(b, claim(1, None, 10_000)),
        refused(Refusal::FenceTargetRequired)
    );
    assert_eq!(
        restarted.handle(b, claim(1, Some(node(23).to_string()), 10_000)),
        refused(Refusal::FenceTargetRequired),
    );
    let second = granted(restarted.handle(b, takeover));
    assert_eq!(second.epoch, 2);
    verify_lease(&second.witness_node_id, &second).unwrap();
    assert_eq!(restarted.handle(a, release(2)), refused(Refusal::NotHolder));
    assert_eq!(restarted.handle(b, release(1)), refused(Refusal::NotHolder));
    assert_eq!(
        restarted.handle(b, release(2)),
        Response::Released { epoch: 2 }
    );
    assert_eq!(
        restarted.handle(b, release(2)),
        Response::Released { epoch: 2 }
    );
    drop(restarted);
    let reopened = LeaseStore::open(state).unwrap();
    assert_eq!(
        reopened.handle(a, inspect()),
        Response::Inspected {
            epoch: 2,
            lease: Some(second),
            active: false
        }
    );
    assert_eq!(
        granted(reopened.handle(a, claim(2, Some(b.to_string()), 10_000))).epoch,
        3
    );
}

#[tokio::test(start_paused = true)]
async fn forward_wall_clock_step_across_restart_keeps_live_lease() {
    let tmp = Temp::new();
    let state = tmp.state();
    let a = node(21);
    let b = node(22);
    let store = LeaseStore::open_with_clock(state.clone(), clock(100_000)).unwrap();
    let first = granted(store.handle_with_clock(a, claim(0, None, 10_000), clock(100_000)));
    assert_eq!(first.epoch, 1);
    drop(store);

    let restarted = LeaseStore::open_with_clock(state, clock(3_700_000)).unwrap();
    let takeover = claim(1, Some(a.to_string()), 10_000);
    assert_eq!(
        restarted.handle(b, takeover.clone()),
        Response::LeaseHeld {
            lease: first.clone(),
            retry_after_ms: 10_000,
        }
    );
    tokio::time::advance(Duration::from_millis(9_999)).await;
    assert_eq!(
        restarted.handle(b, takeover.clone()),
        Response::LeaseHeld {
            lease: first,
            retry_after_ms: 1,
        }
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(granted(restarted.handle(b, takeover)).epoch, 2);
}

#[test]
fn validates_self_ttl_resources_and_cas_without_creating_entries() {
    let tmp = Temp::new();
    let state = tmp.state();
    let store = LeaseStore::open(state.clone()).unwrap();
    let witness = state.existing_id().unwrap().unwrap();
    let caller = node(20);
    let ttl = 10_000;
    assert_eq!(
        store.handle(witness, claim(0, None, ttl)),
        refused(Refusal::WitnessCannotHold)
    );
    for target in [caller.to_string(), witness.to_string(), "invalid".into()] {
        assert_eq!(
            store.handle(caller, claim(0, Some(target), ttl)),
            refused(Refusal::InvalidFenceTarget)
        );
    }
    for invalid in [0, MIN_TTL_MS - 1, MAX_TTL_MS + 1, u64::MAX] {
        assert_eq!(
            store.handle(caller, claim(0, None, invalid)),
            refused(Refusal::InvalidTtl)
        );
    }
    for invalid in [
        "".into(),
        "x\0y".into(),
        "x y".into(),
        "ö".into(),
        "x".repeat(129),
    ] {
        let wrong_cluster = Request::Inspect {
            cluster_id: invalid.clone(),
            resource_id: "good".into(),
        };
        let wrong_resource = Request::Release {
            cluster_id: "good".into(),
            resource_id: invalid,
            epoch: 0,
        };
        assert_eq!(
            store.handle(caller, wrong_cluster),
            refused(Refusal::InvalidResource)
        );
        assert_eq!(
            store.handle(caller, wrong_resource),
            refused(Refusal::InvalidResource)
        );
    }
    assert!(matches!(
        store.handle(caller, Request::Ping),
        Response::Pong {
            resource_count: 0,
            ..
        }
    ));
    assert_eq!(
        store.handle(caller, inspect()),
        Response::Inspected {
            epoch: 0,
            lease: None,
            active: false
        }
    );
    assert!(!state.dir().join(LEASES).exists());
    assert_eq!(
        granted(store.handle(caller, claim(0, None, MAX_TTL_MS))).epoch,
        1
    );
    let renewed = granted(store.handle(caller, claim(1, None, MIN_TTL_MS)));
    assert_eq!(renewed.epoch, 2);
}

#[test]
fn pre_rename_failure_is_retryable_and_post_rename_failure_closes_the_judge() {
    let tmp = Temp::new();
    let state = tmp.state();
    let mut store = LeaseStore::open(state.clone()).unwrap();
    let caller = node(28);
    fs::create_dir(state.dir().join(LEASES)).unwrap();
    assert_eq!(
        store.handle(caller, claim(0, None, 10_000)),
        refused(Refusal::StorageUnavailable)
    );
    assert_eq!(
        store.handle(caller, inspect()),
        Response::Inspected {
            epoch: 0,
            lease: None,
            active: false
        }
    );
    fs::remove_dir(state.dir().join(LEASES)).unwrap();
    let first = granted(store.handle(caller, claim(0, None, 10_000)));

    // A socket is a valid file descriptor but cannot complete a filesystem fsync.
    let (socket, _other) = std::os::unix::net::UnixStream::pair().unwrap();
    store.directory = File::from(std::os::fd::OwnedFd::from(socket));
    assert_eq!(
        store.handle(caller, claim(1, None, 10_000)),
        refused(Refusal::StorageUnavailable)
    );
    assert_eq!(
        store.handle(caller, inspect()),
        refused(Refusal::StorageUnavailable)
    );
    assert_eq!(
        store
            .ledger
            .lock()
            .unwrap()
            .entries
            .values()
            .next()
            .unwrap()
            .record
            .lease,
        first
    );
    drop(store);
    let store = LeaseStore::open(state).unwrap();
    assert!(matches!(
        store.handle(caller, inspect()),
        Response::Inspected { epoch: 2, .. }
    ));
}

#[test]
fn refuses_a_full_ledger_and_epoch_overflow() {
    let tmp = Temp::new();
    let store = LeaseStore::open(tmp.state()).unwrap();
    let a = node(35);
    let first = granted(store.handle(a, claim(0, None, 10_000)));
    {
        let mut ledger = store.ledger.lock().unwrap();
        ledger
            .entries
            .values_mut()
            .next()
            .unwrap()
            .record
            .lease
            .epoch = u64::MAX;
        for i in 1..MAX_RESOURCES {
            let mut lease = first.clone();
            lease.resource_id = format!("other/{i}");
            let record = Record {
                lease,
                released: true,
                hold_over: None,
                request_id: None,
            };
            ledger
                .entries
                .insert(record.resource(), record.at_boot(Instant::now()));
        }
    }
    assert_eq!(
        store.handle(a, claim(u64::MAX, None, 10_000)),
        refused(Refusal::EpochExhausted)
    );
    let new = Request::Claim {
        cluster_id: "cluster".into(),
        resource_id: "new".into(),
        expected_epoch: 0,
        holder_node_id: None,
        fence_target_node_id: None,
        ttl_ms: 10_000,
        request_id: None,
    };
    assert_eq!(store.handle(a, new), refused(Refusal::Capacity));
    assert!(matches!(
        store.handle(a, Request::Ping),
        Response::Pong {
            resource_count: MAX_RESOURCES,
            ..
        }
    ));
}

#[tokio::test(start_paused = true)]
async fn forward_wall_clock_step_across_restart_keeps_longer_hold_over() {
    let tmp = Temp::new();
    let state = tmp.state();
    let a = node(36);
    let b = node(37);
    let store = LeaseStore::open_with_clock(state.clone(), clock(100_000)).unwrap();
    assert_eq!(
        granted(store.handle_with_clock(a, claim(0, None, 10_000), clock(100_000))).epoch,
        1
    );
    tokio::time::advance(Duration::from_millis(2_000)).await;
    let renewed = granted(store.handle_with_clock(a, claim(1, None, 1_000), clock(102_000)));
    assert_eq!(renewed.epoch, 2);
    drop(store);
    let reopened = LeaseStore::open_with_clock(state, clock(3_702_000)).unwrap();
    let takeover = claim(2, Some(a.to_string()), 10_000);
    assert_eq!(
        reopened.handle(b, takeover.clone()),
        Response::LeaseHeld {
            lease: renewed.clone(),
            retry_after_ms: 10_000
        },
    );
    assert_eq!(
        reopened.handle(b, inspect()),
        Response::Inspected {
            epoch: 2,
            lease: Some(renewed.clone()),
            active: true
        },
    );
    tokio::time::advance(Duration::from_millis(9_999)).await;
    assert_eq!(
        reopened.handle(b, inspect()),
        Response::Inspected {
            epoch: 2,
            lease: Some(renewed.clone()),
            active: false
        },
    );
    assert_eq!(
        reopened.handle(b, takeover.clone()),
        Response::LeaseHeld {
            lease: renewed,
            retry_after_ms: 1
        },
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(granted(reopened.handle(b, takeover)).epoch, 3);
}
