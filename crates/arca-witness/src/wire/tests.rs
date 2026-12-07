use super::*;
use crate::{
    FailoverPolicy,
    test_support::{Temp, claim, granted, inspect, release},
};
use iroh::SecretKey;
use std::{
    cell::{Cell, RefCell},
    future::pending,
};
use tokio::time::{Instant, advance};

struct Wan<'a> {
    witness: EndpointId,
    store: &'a LeaseStore,
    online: Cell<bool>,
    calls: Cell<usize>,
    packets: Cell<usize>,
    drops: Cell<usize>,
    grant_replies_lost: Cell<usize>,
    random: Cell<u64>,
    grants: RefCell<Vec<(Instant, SignedLease)>>,
}

impl Wan<'_> {
    fn drop_packet(&self) -> bool {
        let mut random = self.random.get();
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        self.random.set(random);
        self.packets.set(self.packets.get() + 1);
        let dropped = random % 10 < 3;
        self.drops.set(self.drops.get() + usize::from(dropped));
        dropped
    }

    async fn exchange(
        &self,
        caller: EndpointId,
        request: &[u8],
    ) -> Result<(EndpointId, Response), Error> {
        self.calls.set(self.calls.get() + 1);
        sleep(Duration::from_millis(100)).await;
        if !self.online.get() || self.drop_packet() {
            return pending().await;
        }
        let commit = Instant::now();
        let response = self
            .store
            .handle(caller, serde_json::from_slice(request).unwrap());
        if let Response::Granted { lease, .. } = &response {
            self.grants.borrow_mut().push((commit, lease.clone()));
        }
        sleep(Duration::from_millis(100)).await;
        if self.drop_packet() {
            if matches!(response, Response::Granted { .. }) {
                self.grant_replies_lost
                    .set(self.grant_replies_lost.get() + 1);
            }
            return pending().await;
        }
        Ok((self.witness, response))
    }
}

#[tokio::test(start_paused = true)]
async fn twenty_partitions_at_200ms_rtt_and_thirty_percent_loss() {
    let tmp = Temp::new();
    let state = tmp.state();
    let store = LeaseStore::open(state.clone()).unwrap();
    let witness = state.existing_id().unwrap().unwrap();
    let a = SecretKey::from_bytes(&[41; 32]).public();
    let b = SecretKey::from_bytes(&[42; 32]).public();
    let wan = Wan {
        witness,
        store: &store,
        online: Cell::new(false),
        calls: Cell::new(0),
        packets: Cell::new(0),
        drops: Cell::new(0),
        grant_replies_lost: Cell::new(0),
        random: Cell::new(0x8d2a_3124_f611_a090),
        grants: RefCell::new(Vec::new()),
    };

    let start = Instant::now();
    let mut dc_writes = [0, 0];
    for _ in 0..100 {
        advance(Duration::from_millis(10)).await;
        for (count, caller) in dc_writes.iter_mut().zip([a, b]) {
            match FailoverPolicy::decide(true) {
                FailoverPolicy::ContinueInDatacenter => *count += 1,
                FailoverPolicy::RequestWitness => {
                    request_with(caller, Request::Ping, async |bytes| {
                        wan.exchange(caller, bytes).await
                    })
                    .await
                    .unwrap();
                }
            }
        }
    }
    assert_eq!(dc_writes, [100, 100]);
    assert_eq!(wan.calls.get(), 0);
    assert_eq!(Instant::now() - start, Duration::from_secs(1));

    wan.online.set(true);
    let ttl = 30_000;
    let mut previous: Option<SignedLease> = None;
    let mut takeovers = 0;
    assert_eq!(
        FailoverPolicy::decide(false),
        FailoverPolicy::RequestWitness
    );
    for epoch in 0..20 {
        let request = |caller: EndpointId| {
            let fence = previous
                .as_ref()
                .filter(|lease| lease.holder_node_id != caller.to_string())
                .map(|lease| lease.holder_node_id.clone());
            claim(epoch, fence, ttl)
        };
        let (ra, rb) = (request(a), request(b));
        let (first, second) = tokio::join!(
            request_with(a, ra, async |bytes| wan.exchange(a, bytes).await),
            request_with(b, rb, async |bytes| wan.exchange(b, bytes).await),
        );
        let completed = |result: Result<Response, Error>| {
            result.unwrap_or_else(|error| {
                panic!(
                    "round {epoch} failed after {} calls: {error}",
                    wan.calls.get()
                )
            })
        };
        let winner = match (completed(first), completed(second)) {
            (Response::Granted { lease, .. }, Response::Conflict { current_epoch, .. })
            | (Response::Conflict { current_epoch, .. }, Response::Granted { lease, .. }) => {
                assert_eq!(current_epoch, epoch + 1);
                lease
            }
            result => panic!("expected one winner for round {epoch}, got {result:?}"),
        };
        assert_eq!(winner.epoch, epoch + 1);
        assert_eq!(wan.grants.borrow().len(), (epoch + 1) as usize);
        let expected_witness = witness.to_string();
        verify_lease(&expected_witness, &winner).unwrap();
        if let Some(prior) = &previous
            && prior.holder_node_id != winner.holder_node_id
        {
            takeovers += 1;
            assert_eq!(
                winner.fence_target_node_id.as_ref(),
                Some(&prior.holder_node_id)
            );
        }
        let contender = if winner.holder_node_id == a.to_string() {
            b
        } else {
            a
        };
        assert!(matches!(
            store.handle(contender, claim(winner.epoch, Some(winner.holder_node_id.clone()), ttl)),
            Response::LeaseHeld { lease, .. } if lease == winner
        ));
        assert!(matches!(
            store.handle(contender, inspect()),
            Response::Inspected { active: true, .. }
        ));
        previous = Some(winner);
        advance(Duration::from_millis(ttl)).await;
    }

    let grants = wan.grants.borrow();
    for pair in grants.windows(2) {
        let [(prior_at, prior), (next_at, next)] = pair else {
            unreachable!()
        };
        assert_eq!(prior.epoch + 1, next.epoch);
        if prior.holder_node_id != next.holder_node_id {
            assert!(*next_at >= *prior_at + Duration::from_millis(prior.ttl_ms));
        }
    }
    assert!(takeovers > 0);
    assert!(
        wan.grant_replies_lost.get() > 0,
        "cover commit followed by reply loss"
    );
    assert!(wan.drops.get() > 0);
    println!(
        "steady-state writes: 200/200; witness RPCs while offline: 0; packet drops: {}/{}; \
         epochs: 1..=20; distinct-holder takeovers: {}; overlapping grants: 0; recovered dropped grants: {}",
        wan.drops.get(),
        wan.packets.get(),
        takeovers,
        wan.grant_replies_lost.get(),
    );
}

#[tokio::test(start_paused = true)]
async fn recovery_requires_the_same_active_committed_claim() {
    let tmp = Temp::new();
    let state = tmp.state();
    let store = LeaseStore::open(state.clone()).unwrap();
    let remote = state.existing_id().unwrap().unwrap();
    let caller = SecretKey::from_bytes(&[50; 32]).public();
    let request = prepare_request(claim(0, None, 10_000));
    let lease = granted(store.handle(caller, request.clone()));
    let expired = claim(0, None, 11_000);
    let different = store.handle(caller, expired.clone());
    assert!(matches!(
        accept_reply(caller, remote, &expired, different, true, Duration::ZERO).unwrap(),
        Response::Conflict { .. }
    ));
    let conflict = store.handle(caller, request.clone());
    assert!(matches!(
        accept_reply(
            caller,
            remote,
            &request,
            conflict.clone(),
            false,
            Duration::ZERO
        )
        .unwrap(),
        Response::Conflict { .. }
    ));
    assert!(matches!(
        accept_reply(
            caller,
            remote,
            &request,
            conflict,
            true,
            Duration::from_secs(10)
        )
        .unwrap(),
        Response::Conflict { .. }
    ));
    assert_eq!(
        store.handle(caller, release(lease.epoch)),
        Response::Released { epoch: lease.epoch }
    );
    let conflict = store.handle(caller, request.clone());
    assert!(matches!(
        accept_reply(caller, remote, &request, conflict, true, Duration::ZERO).unwrap(),
        Response::Conflict { active: false, .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn a_new_call_cannot_recover_the_dropped_grant_from_two_minutes_earlier() {
    let tmp = Temp::new();
    let state = tmp.state();
    let store = LeaseStore::open(state.clone()).unwrap();
    let remote = state.existing_id().unwrap().unwrap();
    let caller = SecretKey::from_bytes(&[51; 32]).public();
    let claim = claim(0, None, 300_000);
    let start = Instant::now();
    let mut original_lease = None;
    let result = request_with(caller, claim.clone(), async |bytes| {
        let response = store.handle(caller, serde_json::from_slice(bytes).unwrap());
        if let Response::Granted { lease, .. } = response {
            assert!(original_lease.replace(lease).is_none());
        }
        Err(Error::Unreachable)
    })
    .await;
    assert!(matches!(result, Err(Error::Unreachable)));
    let original_lease = original_lease.unwrap();
    assert_eq!(original_lease.epoch, 1);
    advance(Duration::from_millis(120_000) - start.elapsed()).await;

    let mut attempts = 0;
    let result = request_with(caller, claim, async |bytes| {
        attempts += 1;
        let response = store.handle(caller, serde_json::from_slice(bytes).unwrap());
        if attempts == 1 {
            return Err(Error::Unreachable);
        }
        Ok((remote, response))
    })
    .await
    .unwrap();
    assert_eq!(attempts, 2);
    assert!(matches!(
        result,
        Response::Conflict {
            current_epoch: 1,
            current_lease: Some(lease),
            active: true,
            remaining_ms,
            request_id: None,
        } if lease == original_lease && (1..180_000).contains(&remaining_ms)
    ));
}

#[tokio::test(start_paused = true)]
async fn retry_of_the_same_call_recovers_a_grant_across_witness_restart() {
    let tmp = Temp::new();
    let state = tmp.state();
    let store = LeaseStore::open(state.clone()).unwrap();
    let remote = state.existing_id().unwrap().unwrap();
    let caller = SecretKey::from_bytes(&[52; 32]).public();
    let mut first_grant = None;
    let mut store = Some(store);
    let result = request_with(caller, claim(0, None, 300_000), async |bytes| {
        let response = store
            .as_ref()
            .unwrap()
            .handle(caller, serde_json::from_slice(bytes).unwrap());
        if let Response::Granted { lease, .. } = response {
            assert!(first_grant.replace(lease).is_none());
            drop(store.take());
            store = Some(LeaseStore::open(state.clone()).unwrap());
            return Err(Error::Unreachable);
        }
        Ok((remote, response))
    })
    .await
    .unwrap();
    assert_eq!(granted(result), first_grant.unwrap());
}

#[tokio::test(start_paused = true)]
async fn retry_of_the_same_call_uses_the_witness_remaining_lifetime() {
    let tmp = Temp::new();
    let state = tmp.state();
    let store = LeaseStore::open(state.clone()).unwrap();
    let remote = state.existing_id().unwrap().unwrap();
    let caller = SecretKey::generate().public();
    let started = Instant::now();
    let mut observed = None;
    let result = request_with(caller, claim(0, None, 10_000), async |bytes| {
        let request = serde_json::from_slice(bytes).unwrap();
        let response = store.handle(caller, request);
        if matches!(response, Response::Granted { .. }) {
            advance(Duration::from_secs(2)).await;
            return Err(Error::Unreachable);
        }
        if let Response::Conflict { remaining_ms, .. } = &response {
            observed = Some(*remaining_ms);
        }
        Ok((
            remote,
            serde_json::from_slice(&encode(&response).unwrap()).unwrap(),
        ))
    })
    .await
    .unwrap();
    let Response::Granted {
        lease,
        remaining_ms: Some(budget),
    } = result
    else {
        panic!("expected a bounded recovered grant");
    };
    assert_eq!(Some(budget), observed);
    assert!((1..8_000).contains(&budget));
    assert!(Instant::now() < started + Duration::from_millis(budget));
    verify_lease(&remote.to_string(), &lease).unwrap();
}
