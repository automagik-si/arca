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
        request: &Request,
    ) -> Result<(EndpointId, Response), Error> {
        self.calls.set(self.calls.get() + 1);
        sleep(Duration::from_millis(100)).await;
        if !self.online.get() || self.drop_packet() {
            return pending().await;
        }
        let commit = Instant::now();
        let response = self.store.handle(caller, request.clone());
        if let Response::Granted { lease } = &response {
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
                    retry(caller, &Request::Ping, || {
                        wan.exchange(caller, &Request::Ping)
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
            retry(a, &ra, || wan.exchange(a, &ra)),
            retry(b, &rb, || wan.exchange(b, &rb)),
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
            (Response::Granted { lease }, Response::Conflict { current_epoch, .. })
            | (Response::Conflict { current_epoch, .. }, Response::Granted { lease }) => {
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
    let request = claim(0, None, 10_000);
    let lease = granted(store.handle(caller, request.clone()));
    let expired = claim(0, None, 11_000);
    let different = store.handle(caller, expired.clone());
    assert!(matches!(
        accept_reply(caller, remote, &expired, different, true).unwrap(),
        Response::Conflict { .. }
    ));
    let conflict = store.handle(caller, request.clone());
    assert!(matches!(
        accept_reply(caller, remote, &request, conflict, false).unwrap(),
        Response::Conflict { .. }
    ));
    assert_eq!(
        store.handle(caller, release(lease.epoch)),
        Response::Released { epoch: lease.epoch }
    );
    let conflict = store.handle(caller, request.clone());
    assert!(matches!(
        accept_reply(caller, remote, &request, conflict, true).unwrap(),
        Response::Conflict { active: false, .. }
    ));
}
