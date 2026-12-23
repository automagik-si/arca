//! A no-disk machine survives the gateway, and never gets a twin.
use super::floor_fallback::{
    LARGE, SMALL, Upstream, VOICE, assert_too_long, bench, burst_slot, floor_slot, images, open,
    send, speech, text,
};
use super::*;

const SPEECH: &str = "/v1/audio/speech";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Crash {
    Ready,
    Booting,
}

#[tokio::test]
async fn a_killed_gateway_adopts_its_machine_and_still_deletes_it_with_its_disk() {
    for crash in [Crash::Ready, Crash::Booting] {
        for (policy, event) in [
            (
                json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0}),
                "tier1_auto_stopped",
            ),
            (
                json!({"dailyBudgetUsd":0.1,"drainGraceS":0}),
                "budget_exhausted_destroyed",
            ),
        ] {
            let dir = Scratch::new();
            let (floor_url, _floor) = Upstream::start("floor", &[SMALL]).await;
            let (burst_url, burst) = Upstream::start("burst", &[]).await;
            let (url, api) = verda(vec![]).await;
            let tier1 = burst_slot(&dir, &burst_url, &url);
            let start = || open(&dir, floor_slot(&floor_url), tier1.clone(), policy.clone());

            let f = start().await;
            drop(f.route(Some(LARGE), false));
            step(&f, false).await;
            if crash == Crash::Ready {
                burst.list(&[LARGE, VOICE]);
                until(&f, "ready", 3).await;
            } else {
                assert_eq!(state(&f), "waking");
            }
            assert_eq!(events(&f.status(), "lease_started").len(), 1);
            // No shutdown: the gateway never flushes, stops or deletes anything.
            drop(f);
            wait_journal_closed(&dir.0.join("journal"));
            let machine = {
                let api = api.lock().unwrap();
                assert!(api.puts.is_empty());
                assert_eq!(api.live_volumes(), [Volume::Attached]);
                let running = api.active();
                assert_eq!(running.len(), 1);
                assert_eq!(running[0]["description"], format!("fabric-{FIRST}-1"));
                running[0]["id"].clone()
            };

            let f = start().await;
            let gateway = server(inference_router(f.clone(), false)).await;
            assert!(f.status()["tier1"]["lease_started_utc"].is_string());
            assert_eq!(f.status()["tier1"]["billable"], true);
            for _ in 0..3 {
                send(&f, &gateway, SPEECH, &speech()).await;
                let reply = send(&f, &gateway, CHAT, &text(LARGE)).await;
                assert_eq!(reply.0, StatusCode::OK);
                step(&f, true).await;
            }
            burst.list(&[LARGE, VOICE]);
            step(&f, true).await;
            assert_eq!(state(&f), "ready", "{crash:?}");
            let reply = send(&f, &gateway, SPEECH, &speech()).await;
            assert_eq!(reply, (StatusCode::OK, None, "burst".into()));
            assert_eq!(api.lock().unwrap().posts.len(), 1);
            // The lease of the first process goes on.
            assert_eq!(events(&f.status(), "lease_started").len(), 1);

            elapsed(100).await;
            until(&f, "stopped", 5).await;
            assert_not_billing(&f);
            let status = f.status();
            assert_eq!(events(&status, event)[0]["instance_id"], machine);
            let api = api.lock().unwrap();
            assert_eq!(api.posts.len(), 1, "{crash:?}");
            assert_eq!(
                api.puts,
                [json!({"action":"delete","id":machine,"delete_permanently":true})]
            );
            assert!(api.machines.is_empty());
            assert!(api.live_volumes().is_empty());
            api.assert_safe();
        }
    }
}

/// Nobody knows which machine a create without an answer made. The slot charges for it and
/// keeps out of the way, while the floor goes on with what it can answer.
#[tokio::test]
async fn a_create_without_an_answer_leaves_text_to_the_floor_across_a_restart() {
    let dir = Scratch::new();
    let (floor_url, _floor) = Upstream::start("floor", &[SMALL]).await;
    let (burst_url, burst) = Upstream::start("burst", &[LARGE, VOICE]).await;
    let (url, api) = verda(vec![]).await;
    api.lock().unwrap().create = Create::Lose { hidden: 0 };
    let tier1 = burst_slot(&dir, &burst_url, &url);
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
    let start = || open(&dir, floor_slot(&floor_url), tier1.clone(), policy.clone());
    let f = start().await;
    drop(f.route(Some(LARGE), false));
    step(&f, true).await;
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));

    let f = start().await;
    let gateway = server(inference_router(f.clone(), false)).await;
    for _ in 0..5 {
        let reply = send(&f, &gateway, CHAT, &text(LARGE)).await;
        assert_eq!(reply, (StatusCode::OK, None, "floor".into()));
        let reply = send(&f, &gateway, SPEECH, &speech()).await;
        assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
        for (path, body) in images() {
            let reply = send(&f, &gateway, path, &body).await;
            assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
        }
        let long = json!({"model":LARGE,"prompt":"a".repeat(8192 * 4 + 1)});
        let reply = send(&f, &gateway, "/v1/completions", &long).await;
        assert_too_long(&reply, 8192);
        elapsed(20).await;
        step(&f, true).await;
    }
    assert_eq!(alert(&f), verda::UNRESOLVED);
    assert_eq!(f.status()["tier1"]["billable"], true);
    assert!(burst.take().is_empty());
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
    api.assert_safe();
}

#[tokio::test]
async fn simultaneous_requests_start_one_machine() {
    for create in [Create::Accept, Create::Lose { hidden: 2 }] {
        for (path, body) in [(SPEECH, speech()), (CHAT, text(LARGE))] {
            // Two callers of one listener, or one on each.
            for (first, second) in [(0, 0), (1, 1), (0, 1)] {
                let b = bench(json!({"dailyBudgetUsd":50}), json!({})).await;
                b.api.lock().unwrap().create = create;
                let ask = |at: usize| send(&b.f, &b.gateways[at], path, &body);
                // The second pair arrives while the create is on its way.
                for round in 0..2 {
                    let replies = if round == 0 {
                        let (a, b) = tokio::join!(ask(first), ask(second));
                        [a, b]
                    } else {
                        let (a, _, b) = tokio::join!(ask(first), step(&b.f, false), ask(second));
                        [a, b]
                    };
                    for reply in &replies {
                        if path == CHAT {
                            assert_eq!(*reply, (StatusCode::OK, None, "floor".into()));
                        } else if round == 0 {
                            assert_starting(reply, 5);
                        } else {
                            // A lost create reply ends the promise.
                            assert_eq!(reply.0, StatusCode::SERVICE_UNAVAILABLE);
                        }
                    }
                }
                for _ in 0..10 {
                    step(&b.f, true).await;
                }
                let ready = create == Create::Accept;
                assert_eq!(state(&b.f), if ready { "ready" } else { "unready" });
                assert_eq!(b.f.status()["generation"], 1);
                let api = b.api.lock().unwrap();
                assert_eq!(api.posts.len(), 1, "{path} {create:?}");
                assert_eq!(api.machines.len(), 1);
                api.assert_safe();
            }
        }
    }
}

#[tokio::test]
async fn probes_neither_wake_a_machine_nor_keep_it() {
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0,
        "tier0Slots":1,"wakeConcurrency":1});
    let b = bench(policy, json!({})).await;
    let probe = async || {
        for gateway in &b.gateways {
            for (method, path) in [
                (Method::GET, "/health"),
                (Method::GET, "/ready"),
                (Method::GET, "/metrics"),
                (Method::GET, "/v1/models"),
                (Method::HEAD, "/"),
                (Method::OPTIONS, "/"),
                (Method::HEAD, CHAT),
                (Method::OPTIONS, SPEECH),
            ] {
                let request = b.f.upstream.request(method, format!("{gateway}{path}"));
                assert!(request.send().await.unwrap().status().is_success());
            }
            let reply = send(&b.f, gateway, CHAT, &text(SMALL)).await;
            assert_eq!(reply, (StatusCode::OK, None, "floor".into()));
        }
    };
    for _ in 0..3 {
        probe().await;
        step(&b.f, true).await;
    }
    assert_eq!(b.f.status()["generation"], 0);
    assert!(b.api.lock().unwrap().posts.is_empty());

    drop(b.f.route(Some(VOICE), false));
    until(&b.f, "ready", 5).await;
    for _ in 0..3 {
        elapsed(10).await;
        probe().await;
        for target in b.f.due_canaries() {
            b.f.canary(target).await;
        }
    }
    assert!(b.f.status()["idle_seconds"].as_f64().unwrap() >= 30.0);
    until(&b.f, "stopped", 3).await;
    let api = b.api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
    assert!(api.machines.is_empty() && api.live_volumes().is_empty());
    drop(b.dir);
}
