//! Drive the periodic reconciler through the public service entry point.
use arca_gpu_fabric::{Config, serve};
use axum::{Json, Router, routing::get};
use serde_json::{Value, json};
use std::{fs, time::Duration};
use tokio::net::TcpListener;

#[tokio::test]
async fn running_service_keeps_admin_local_and_reconciles_without_requests() {
    let scratch = std::env::temp_dir().join(format!("fabric-service-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    let floor = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", floor.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(
            floor,
            Router::new()
                .route("/health", get(|| async { "ok" }))
                .route(
                    "/v1/models",
                    get(|| async { Json(json!({"data":[{"id":"extra"}]})) }),
                ),
        )
        .await
        .unwrap()
    });
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (listen, admin_listen) = (public.local_addr().unwrap(), admin.local_addr().unwrap());
    let path = scratch.join("fabric.json");
    fs::write(&path,json!({
        "listen":listen,"adminListen":admin_listen,"receiptsPath":scratch.join("receipts"),
        "tier0":{"provider":"owned","endpoint":endpoint},
        "tier1":{"provider":"mock","mockRunning":true,"instanceId":"test","dphUsd":0.0,"endpoint":format!("{endpoint}/unhealthy")},
        "policy":{"reconcileIntervalS":1,"zombieGraceS":2,"bootGraceS":0}
    }).to_string()).unwrap();
    let cfg = Config::load(path.to_str().unwrap()).unwrap();
    drop((public, admin));
    let service = tokio::spawn(serve(cfg));
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{admin_listen}/_arca/fabric/status");
    let last = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            assert!(!service.is_finished(), "fabric stopped early");
            if let Ok(response) = client.get(&url).send().await {
                let status = response.json::<Value>().await.unwrap();
                if status["tier1"]["state"] == "stopped" {
                    break status;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(last["budget"]["daily_budget_micros"], 0);
    assert_eq!(last["budget"]["blocked"], true);
    assert_eq!(last["tier1"]["lease_ttl_s"], 7200);
    assert_eq!(last["tier1"]["stopped_disk_ttl_s"], 7200);
    assert_eq!(last["tier1"]["pinned"], false);
    assert_eq!(last["generation"], 0);
    assert_eq!(last["estimated_dph_usd"], 0.0);
    assert_eq!(last["recent_receipts"][0]["event"], "zombie_auto_stopped");
    assert_eq!(
        client
            .get(format!("http://{listen}/_arca/fabric/status"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    // The control listener registers a slot, and its canary makes the model public.
    let slot = json!({"slot_id":"gpu-a","endpoint":endpoint,"models":["extra"],"tier":"tier1",
        "lease_ttl_s":60,"canary":"models"});
    for (addr, expected) in [(listen, 404), (admin_listen, 201)] {
        let url = format!("http://{addr}/_arca/fabric/slots");
        let response = client.post(url).json(&slot).send().await.unwrap();
        assert_eq!(response.status(), expected);
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let url = format!("http://{listen}/v1/models");
            let models: Value = client.get(url).send().await.unwrap().json().await.unwrap();
            if models["data"] == json!([{"object":"model","id":"extra"}]) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    service.abort();
    assert!(service.await.unwrap_err().is_cancelled());
    fs::remove_dir_all(scratch).unwrap();
}
