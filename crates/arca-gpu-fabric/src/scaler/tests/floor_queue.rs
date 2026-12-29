//! A floor with a bounded queue never gets more streams than it has slots.
use super::*;
use arca_provider::compute_profile::ComputeProfileId;
use axum::Extension;
use tokio::task::JoinHandle;

const CHAT: &str = "/v1/chat/completions";

/// A floor whose streams stay open until the test finishes them.
#[derive(Default)]
struct Floor {
    open: AtomicUsize,
    peak: AtomicUsize,
    total: AtomicUsize,
}

struct Open(Arc<Floor>);
impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, SeqCst);
    }
}

struct Bench {
    _dir: Scratch,
    floor: Arc<Floor>,
    // Each permit finishes one stream.
    finish: Arc<Semaphore>,
    f: Arc<Fabric>,
    gateway: String,
}

/// Every case runs on the default listener and on a profile listener.
async fn bench(profiled: bool, policy: Value) -> Bench {
    let dir = Scratch::new();
    let (floor, finish) = (Arc::new(Floor::default()), Arc::new(Semaphore::new(0)));
    let (seen, gate) = (floor.clone(), finish.clone());
    let infer = move || {
        let open = seen.open.fetch_add(1, SeqCst) + 1;
        seen.peak.fetch_max(open, SeqCst);
        seen.total.fetch_add(1, SeqCst);
        let state = (0, Open(seen.clone()), gate.clone());
        let chunks = futures_util::stream::unfold(state, |(step, open, gate)| async move {
            let chunk = match step {
                0 => "data: floor\n\n",
                1 => {
                    gate.acquire().await.ok()?.forget();
                    "data: [DONE]\n\n"
                }
                _ => return None,
            };
            Some((Ok::<_, Infallible>(chunk), (step + 1, open, gate)))
        });
        async { Body::from_stream(chunks) }
    };
    let url = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route("/v1/models", models())
            .route(CHAT, post(infer)),
    )
    .await;
    // No tick runs, so a wake never becomes ready.
    let mut slot = mock(&url);
    slot["model"] = json!("floor");
    let f = fabric(&dir, &url, slot, policy, None).await;
    let mut router = inference_router(f.clone(), false);
    if profiled {
        let profile = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
        router = router.layer(Extension(Arc::new(profile)));
    }
    let gateway = server(router).await;
    Bench {
        _dir: dir,
        floor,
        finish,
        f,
        gateway,
    }
}

impl Bench {
    fn send(&self) -> JoinHandle<reqwest::Response> {
        let request = self.f.upstream.post(format!("{}{CHAT}", self.gateway));
        let request = request.json(&json!({"model":"floor","messages":[]}));
        tokio::spawn(async { request.send().await.unwrap() })
    }
    /// Open a stream on the floor. It keeps its slot after the response headers.
    async fn hold(&self) -> reqwest::Response {
        let mut response = self.send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.chunk().await.unwrap().unwrap(), "data: floor\n\n");
        response
    }
    /// Send a request that has to wait, once `streams` requests count on the floor.
    async fn queue(&self, streams: usize) -> JoinHandle<reqwest::Response> {
        let total = self.floor.total.load(SeqCst);
        let request = self.send();
        self.streams(streams).await;
        assert!(!request.is_finished());
        assert_eq!(self.floor.total.load(SeqCst), total);
        request
    }
    async fn streams(&self, wanted: usize) {
        let settled = async {
            while self.f.status()["tier0"]["active_streams"] != wanted {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let settled = tokio::time::timeout(Duration::from_secs(5), settled).await;
        assert!(settled.is_ok(), "{}", self.f.status()["tier0"]);
    }
    async fn finish(&self, response: reqwest::Response) {
        self.finish.add_permits(1);
        assert!(response.text().await.unwrap().ends_with("data: [DONE]\n\n"));
    }
}

async fn assert_busy(request: JoinHandle<reqwest::Response>, retry_after: &str) {
    let response = request.await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[header::RETRY_AFTER], retry_after);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body, json!({"error":"floor busy, try again shortly"}));
}

#[tokio::test]
async fn a_full_floor_refuses_a_request_after_its_queue_time() {
    // Without a budget nothing wakes. With one, the rental is still waking.
    for (slots, budget, state) in [(1, 0, "stopped"), (2, 10, "waking")] {
        for profiled in [false, true] {
            let policy = json!({"dailyBudgetUsd":budget,"tier0Slots":slots,"wakeQueueMs":1,
                "tier0QueueTimeoutS":1});
            let b = bench(profiled, policy).await;
            let mut held = Vec::new();
            for _ in 0..slots {
                held.push(b.hold().await);
            }
            let request = b.queue(slots + 1).await;
            assert_eq!(b.f.status()["tier1"]["state"], state);
            elapsed(1).await;
            assert_busy(request, "1").await;
            assert_eq!(b.f.status()["tier0"]["active_streams"], slots);
            assert_eq!(b.floor.total.load(SeqCst), slots);
            for response in held {
                b.finish(response).await;
            }
            b.streams(0).await;
            assert_eq!(b.f.slots.available_permits(), slots);
            // The refusal is no failure of the floor.
            let next = b.hold().await;
            b.finish(next).await;
            assert_eq!(b.floor.peak.load(SeqCst), slots);
        }
    }
}

#[tokio::test]
async fn queued_requests_get_the_next_free_slot_in_order() {
    for profiled in [false, true] {
        let policy = json!({"tier0Slots":1,"wakeQueueMs":1500,"tier0QueueTimeoutS":30});
        let b = bench(profiled, policy).await;
        let held = b.hold().await;
        let first = b.queue(2).await;
        elapsed(1).await;
        let second = b.queue(3).await;
        let gone = b.queue(4).await;
        // The end of its first wait does not cost a request its place.
        elapsed(1).await;
        // A caller that hangs up leaves the queue.
        gone.abort();
        b.streams(3).await;
        b.finish(held).await;
        let first = first.await.unwrap();
        assert!(!second.is_finished());
        b.finish(first).await;
        b.finish(second.await.unwrap()).await;
        b.streams(0).await;
        assert_eq!(b.f.slots.available_permits(), 1);
        assert_eq!(b.floor.total.load(SeqCst), 3);
        assert_eq!(b.floor.peak.load(SeqCst), 1);
    }
}

#[tokio::test]
async fn a_queued_request_wakes_the_rental_before_its_queue_time_is_over() {
    for profiled in [false, true] {
        // Two streams are too few to wake the rental at admission.
        let policy = json!({"dailyBudgetUsd":10,"tier0Slots":1,"wakeConcurrency":3,
            "wakeQueueMs":500,"tier0QueueTimeoutS":40});
        let b = bench(profiled, policy).await;
        let held = b.hold().await;
        let request = b.queue(2).await;
        assert_eq!(b.f.status()["generation"], 0);
        elapsed(1).await;
        let woken = async {
            while b.f.status()["generation"] == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), woken)
            .await
            .unwrap();
        assert_eq!(b.f.status()["tier1"]["state"], "waking");
        assert!(!request.is_finished());
        // The refusal does not count as activity on the rental.
        let activity = b.f.lock().rentals[0].activity;
        elapsed(39).await;
        assert_busy(request, "30").await;
        assert_eq!(b.f.lock().rentals[0].activity, activity);
        b.streams(1).await;
        b.finish(held).await;
        b.streams(0).await;
    }
}
