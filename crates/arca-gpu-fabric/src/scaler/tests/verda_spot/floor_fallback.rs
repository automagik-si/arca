//! One rented machine that serves chat and voice, with the floor behind its chat model.
use super::*;

pub(super) const SMALL: &str = "org/small-chat";
pub(super) const LARGE: &str = "large-chat";
pub(super) const VOICE: &str = "voice";
const RESPONSES: &str = "/v1/responses";
const SPEECH: &str = "/v1/audio/speech";
const PIXEL: &str = "data:image/png;base64,AA==";

/// An inference server that records what it receives and names itself in each reply.
pub(super) struct Upstream {
    name: &'static str,
    listed: Mutex<Vec<&'static str>>,
    // The status of every inference reply.
    status: Mutex<StatusCode>,
    received: Mutex<Vec<(String, Value)>>,
}

impl Upstream {
    pub async fn start(name: &'static str, listed: &[&'static str]) -> (String, Arc<Self>) {
        let upstream = Arc::new(Self {
            name,
            listed: Mutex::new(listed.to_vec()),
            status: Mutex::new(StatusCode::OK),
            received: Mutex::default(),
        });
        let app = Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route("/v1/models", get(Self::models))
            .fallback(Self::infer)
            .with_state(upstream.clone());
        (server(app).await, upstream)
    }
    async fn models(Shared(u): Shared<Arc<Self>>) -> Json<Value> {
        let ids = u.listed.lock().unwrap();
        Json(json!({"data": ids.iter().map(|id| json!({"id":id})).collect::<Vec<_>>()}))
    }
    async fn infer(
        Shared(u): Shared<Arc<Self>>,
        uri: axum::http::Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> axum::response::Response {
        let length = headers[header::CONTENT_LENGTH].to_str().unwrap();
        assert_eq!(length.parse(), Ok(body.len()));
        let body: Value = serde_json::from_slice(&body).unwrap();
        let reply = if body["stream"] == true {
            let first = Bytes::from(format!("data: {}\n\n", u.name));
            let chunks = [first, Bytes::from_static(b"data: [DONE]\n\n")];
            let chunks = chunks.map(Ok::<_, Infallible>);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                Body::from_stream(futures_util::stream::iter(chunks)),
            )
                .into_response()
        } else {
            u.name.into_response()
        };
        u.received.lock().unwrap().push((uri.to_string(), body));
        (*u.status.lock().unwrap(), reply).into_response()
    }
    pub fn list(&self, models: &[&'static str]) {
        *self.listed.lock().unwrap() = models.to_vec();
    }
    fn answer(&self, status: u16) {
        *self.status.lock().unwrap() = StatusCode::from_u16(status).unwrap();
    }
    pub fn take(&self) -> Vec<(String, Value)> {
        std::mem::take(&mut *self.received.lock().unwrap())
    }
}

pub(super) struct Bench {
    pub dir: Scratch,
    pub floor: Arc<Upstream>,
    pub burst: Arc<Upstream>,
    pub api: Api,
    pub f: Arc<Fabric>,
    /// The default listener and a profile listener.
    pub gateways: [String; 2],
}

pub(super) fn floor_slot(endpoint: &str) -> Value {
    json!({"provider":"owned","endpoint":endpoint,"model":SMALL,
        "fallbackRewrites":{LARGE:SMALL},"textOnly":true})
}

pub(super) fn burst_slot(dir: &Scratch, endpoint: &str, url: &str) -> Value {
    let mut slot = spot(dir, endpoint, url);
    slot.as_object_mut().unwrap().remove("model");
    slot["models"] = json!([LARGE, VOICE]);
    slot
}

pub(super) async fn open(dir: &Scratch, tier0: Value, tier1: Value, policy: Value) -> Arc<Fabric> {
    let cfg = json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
        "tier0":tier0,"tier1":tier1,"policy":policy});
    let cfg: Config = serde_json::from_value(cfg).unwrap();
    cfg.validate().unwrap();
    let f = Fabric::new(cfg).unwrap();
    f.initialize().await;
    f
}

pub(super) async fn bench(policy: Value, floor_changes: Value) -> Bench {
    let dir = Scratch::new();
    let (floor_url, floor) = Upstream::start("floor", &[SMALL]).await;
    let (burst_url, burst) = Upstream::start("burst", &[LARGE, VOICE]).await;
    let (url, api) = verda(vec![]).await;
    let mut tier0 = floor_slot(&floor_url);
    for (key, value) in floor_changes.as_object().unwrap() {
        tier0[key] = value.clone();
    }
    let tier1 = burst_slot(&dir, &burst_url, &url);
    let f = open(&dir, tier0, tier1, policy).await;
    let profile = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let profiled = inference_router(f.clone(), false).layer(Extension(Arc::new(profile)));
    let gateways = [
        server(inference_router(f.clone(), false)).await,
        server(profiled).await,
    ];
    Bench {
        dir,
        floor,
        burst,
        api,
        f,
        gateways,
    }
}

type Reply = (StatusCode, Option<u64>, String);

pub(super) async fn send(f: &Fabric, url: &str, path: &str, body: &Value) -> Reply {
    let request = f.upstream.post(format!("{url}{path}")).json(body);
    // The profile listener drops this header, and the default one treats it as demand.
    let response = request.header("x-arca-tier", "1").send().await.unwrap();
    let after = response.headers().get(header::RETRY_AFTER);
    let after = after.map(|v| v.to_str().unwrap().parse().unwrap());
    (response.status(), after, response.text().await.unwrap())
}

fn chat(model: &str, stream: bool) -> Value {
    json!({"model":model,"stream":stream,"temperature":0.5,"seed":9007199254740993_u64,
        "messages":[{"role":"user","content":[{"type":"text","text":"an image_url é"}]}],
        "tools":[{"type":"function","function":{"name":"show","parameters":{"type":"object",
            "properties":{"image_url":{"type":"string"},"input_image":{"type":"string"}}}}}]})
}

pub(super) fn text(model: &str) -> Value {
    chat(model, false)
}

pub(super) fn speech() -> Value {
    json!({"model":VOICE,"input":"hello","voice":"one"})
}

fn images() -> Vec<(&'static str, Value)> {
    let chat = |part: Value| {
        let content = json!([{"type":"text","text":"what is this"}, part]);
        (
            CHAT,
            json!({"model":LARGE,"messages":[{"role":"user","content":content}]}),
        )
    };
    let respond = |input: Value| (RESPONSES, json!({"model":LARGE,"input":input}));
    let part = json!({"type":"input_image","image_url":PIXEL});
    vec![
        chat(json!({"type":"image_url","image_url":{"url":PIXEL}})),
        chat(json!({"type":"image","image":PIXEL})),
        chat(json!({"type":"input_image","file_id":"file"})),
        // Some servers accept a part without a type.
        chat(json!({"image_url":PIXEL})),
        respond(json!([{"role":"user","content":[{"type":"input_text","text":"?"},part]}])),
        respond(json!([part])),
        respond(json!([{"type":"function_call_output","call_id":"1","output":[part]}])),
    ]
}

fn served(by: &str) -> Reply {
    (StatusCode::OK, None, by.into())
}

fn assert_refused(reply: &Reply) {
    assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
    assert!(!reply.2.contains("starting"));
}

fn posts(api: &Api) -> usize {
    api.lock().unwrap().posts.len()
}

fn assert_nothing_left(api: &Api) {
    let api = api.lock().unwrap();
    assert!(api.machines.is_empty());
    assert!(api.live_volumes().is_empty());
    api.assert_safe();
}

#[tokio::test]
async fn one_machine_is_ready_with_all_its_models_and_shares_one_idle_timer() {
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
    let b = bench(policy, json!({})).await;
    for partial in [&[LARGE][..], &[VOICE], &["other"], &[]] {
        b.burst.list(partial);
        assert_starting(&send(&b.f, &b.gateways[0], SPEECH, &speech()).await, 5);
        for _ in 0..4 {
            step(&b.f, false).await;
        }
        assert_eq!(state(&b.f), "waking", "{partial:?}");
    }
    b.burst.list(&["other", VOICE, LARGE]);
    until(&b.f, "ready", 3).await;
    let listed = b.f.models();
    assert!([LARGE, VOICE, SMALL].iter().all(|m| listed.contains(*m)));
    assert_eq!(b.f.status()["slots"][1]["models"], json!([LARGE, VOICE]));

    // Either model alone keeps the machine for both.
    for gateway in &b.gateways {
        for (path, body) in [(SPEECH, speech()), (CHAT, text(LARGE))] {
            for _ in 0..3 {
                elapsed(20).await;
                step(&b.f, false).await;
                assert_eq!(send(&b.f, gateway, path, &body).await, served("burst"));
            }
            assert_eq!(state(&b.f), "ready");
        }
    }
    for model in [LARGE, VOICE] {
        let open = b.f.route(Some(model), false).unwrap();
        assert_eq!(open.burst, Some(0));
        elapsed(100).await;
        step(&b.f, false).await;
        assert_eq!(state(&b.f), "ready");
        drop(open);
        elapsed(20).await;
        step(&b.f, false).await;
        assert_eq!(state(&b.f), "ready");
    }
    elapsed(31).await;
    until(&b.f, "stopped", 5).await;
    assert_eq!((posts(&b.api), b.api.lock().unwrap().puts.len()), (1, 1));
    assert_nothing_left(&b.api);
    assert_not_billing(&b.f);
}

#[tokio::test]
async fn the_canary_asks_the_first_declared_model() {
    let (url, burst) = Upstream::start("burst", &[VOICE, LARGE]).await;
    let dir = Scratch::new();
    let (api_url, _api) = verda(vec![]).await;
    let mut slot = burst_slot(&dir, &url, &api_url);
    slot["canary"] = json!(true);
    let policy = json!({"dailyBudgetUsd":50});
    let f = open(&dir, floor_slot(&url), slot, policy).await;
    // This server answers no valid completion, so the canary fails.
    assert!(!f.inference_ready(f.slot(0)).await);
    assert_eq!(burst.take()[0].1["model"], LARGE);
}

#[tokio::test]
async fn a_model_of_the_floor_never_wakes_the_rental_or_keeps_it() {
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0,
        "tier0Slots":1,"wakeConcurrency":1,"wakeQueueMs":0,"tier0MaxContext":1});
    let b = bench(policy, json!({})).await;
    let mut picture = images()[0].1.clone();
    picture["model"] = json!(SMALL);
    for gateway in &b.gateways {
        let body = text(SMALL);
        let asked = (0..12).map(|_| send(&b.f, gateway, CHAT, &body));
        for reply in futures_util::future::join_all(asked).await {
            assert_eq!(reply, served("floor"));
        }
        // No rental shares this model, so only the floor can answer for it.
        assert_eq!(send(&b.f, gateway, CHAT, &picture).await, served("floor"));
        step(&b.f, true).await;
    }
    assert_eq!(b.f.status()["generation"], 0);
    assert_eq!(posts(&b.api), 0);

    send(&b.f, &b.gateways[0], SPEECH, &speech()).await;
    until(&b.f, "ready", 5).await;
    // An open floor stream and steady floor traffic leave the idle timer alone.
    let open = b.f.route(Some(SMALL), true).unwrap();
    assert!(open.floor() && !open.burst_eligible);
    for _ in 0..3 {
        elapsed(10).await;
        for gateway in &b.gateways {
            assert_eq!(
                send(&b.f, gateway, CHAT, &text(SMALL)).await,
                served("floor")
            );
        }
    }
    until(&b.f, "stopped", 5).await;
    drop(open);
    assert_eq!(posts(&b.api), 1);
    assert!(b.burst.take().is_empty());
    assert_nothing_left(&b.api);
}

#[tokio::test]
async fn the_floor_answers_text_for_the_rented_chat_model_until_it_is_ready() {
    // Send one plain and one streamed request to each listener.
    async fn ask_all(b: &Bench, by: &str, model: &str) {
        let (answers, idle) = if by == "floor" {
            (&b.floor, &b.burst)
        } else {
            (&b.burst, &b.floor)
        };
        for gateway in &b.gateways {
            for stream in [false, true] {
                let body = chat(LARGE, stream);
                let reply = send(&b.f, gateway, CHAT, &body).await;
                let expected = if stream {
                    served(&format!("data: {by}\n\ndata: [DONE]\n\n"))
                } else {
                    served(by)
                };
                assert_eq!(reply, expected);
                // Only the model name differs from what the caller sent.
                let mut forwarded = body;
                forwarded["model"] = json!(model);
                assert_eq!(answers.take(), [(CHAT.to_owned(), forwarded)]);
            }
        }
        assert!(idle.take().is_empty());
    }
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":300,"drainGraceS":0});
    let b = bench(policy, json!({})).await;
    // Stopped, then waking. The first request already wakes the rental.
    ask_all(&b, "floor", SMALL).await;
    assert_eq!(b.f.status()["generation"], 1);
    step(&b.f, false).await;
    assert_eq!((state(&b.f).as_str(), posts(&b.api)), ("waking", 1));
    ask_all(&b, "floor", SMALL).await;
    until(&b.f, "ready", 5).await;
    ask_all(&b, "burst", LARGE).await;

    // Preempted: before the gateway notices, then after it, then during the next boot.
    b.api.lock().unwrap().evict(Some("discontinued"));
    b.burst.answer(503);
    for gateway in &b.gateways {
        let reply = send(&b.f, gateway, CHAT, &text(LARGE)).await;
        assert_eq!(reply, served("floor"));
        assert_eq!(b.floor.take()[0].1["model"], SMALL);
    }
    b.burst.take();
    b.burst.answer(200);
    b.f.lock().breakers.clear();
    step(&b.f, true).await;
    assert_eq!(state(&b.f), "stopped");
    ask_all(&b, "floor", SMALL).await;
    assert_eq!(state(&b.f), "waking");
    until(&b.f, "ready", 5).await;
    ask_all(&b, "burst", LARGE).await;
    assert_eq!(posts(&b.api), 2);

    // An error of the model itself is an answer, not an outage.
    b.burst.answer(400);
    let reply = send(&b.f, &b.gateways[0], CHAT, &text(LARGE)).await;
    assert_eq!(reply.0, StatusCode::BAD_REQUEST);
    assert!(b.floor.take().is_empty());
    b.burst.answer(200);
    b.burst.take();

    // Over budget: the machine and its disk go, and the floor keeps answering.
    b.f.lock().budget.totals.daily.spent = u64::MAX;
    ask_all(&b, "floor", SMALL).await;
    until(&b.f, "stopped", 5).await;
    ask_all(&b, "floor", SMALL).await;
    step(&b.f, true).await;
    assert_eq!((state(&b.f).as_str(), posts(&b.api)), ("stopped", 2));
    {
        let mut api = b.api.lock().unwrap();
        api.machines.retain(|m| m["status"] != "discontinued");
    }
    assert_nothing_left(&b.api);

    // Without a healthy floor there is nothing to fall back to.
    b.f.lock().floor_healthy = false;
    for gateway in &b.gateways {
        assert_refused(&send(&b.f, gateway, CHAT, &text(LARGE)).await);
    }
    assert!(b.floor.take().is_empty());
}

#[tokio::test]
async fn a_rewritten_floor_stream_never_keeps_the_rental_warm() {
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
    let b = bench(policy, json!({})).await;
    let open = b.f.route(Some(LARGE), false).unwrap();
    assert!(open.floor());
    assert_eq!(open.rewrite_model.as_deref(), Some(SMALL));
    until(&b.f, "ready", 5).await;
    elapsed(31).await;
    until(&b.f, "stopped", 5).await;
    drop(open);
    assert_eq!(posts(&b.api), 1);
    assert_nothing_left(&b.api);
}

#[tokio::test]
async fn an_image_never_reaches_a_text_only_floor() {
    for (path, body) in images() {
        for first in [0, 1] {
            let policy = json!({"dailyBudgetUsd":50,"bootGraceS":600});
            let b = bench(policy, json!({})).await;
            // Stopped, then waking, on both listeners. The first request wakes the rental.
            let gateways = [&b.gateways[first], &b.gateways[1 - first]];
            b.burst.list(&[]);
            for _ in 0..2 {
                for gateway in gateways {
                    assert_starting(&send(&b.f, gateway, path, &body).await, 10);
                }
                assert_eq!(b.f.status()["generation"], 1);
                step(&b.f, false).await;
                assert_eq!(state(&b.f), "waking");
            }
            assert_eq!(posts(&b.api), 1);
            b.burst.list(&[LARGE, VOICE]);
            until(&b.f, "ready", 5).await;
            for gateway in gateways {
                assert_eq!(send(&b.f, gateway, path, &body).await, served("burst"));
                assert_eq!(b.burst.take(), [(path.to_owned(), body.clone())]);
            }
            // The machine fails before the gateway notices. Text could move, not this.
            b.burst.answer(503);
            for gateway in gateways {
                let reply = send(&b.f, gateway, path, &body).await;
                assert_eq!(reply.0, StatusCode::SERVICE_UNAVAILABLE);
            }
            // Over budget, nothing starts.
            b.f.lock().budget.totals.daily.spent = u64::MAX;
            b.f.lock().breakers.clear();
            for gateway in gateways {
                assert_refused(&send(&b.f, gateway, path, &body).await);
            }
            assert!(b.floor.take().is_empty(), "{body}");
        }
    }
}

#[tokio::test]
async fn an_image_without_a_floor_model_waits_for_the_rental_too() {
    let policy = json!({"dailyBudgetUsd":50});
    let b = bench(policy, json!({})).await;
    let (path, mut body) = images().swap_remove(0);
    body["model"] = json!("unknown");
    for gateway in &b.gateways {
        assert_refused(&send(&b.f, gateway, path, &body).await);
    }
    assert_eq!(b.f.status()["generation"], 0);
    body.as_object_mut().unwrap().remove("model");
    for gateway in &b.gateways {
        assert_starting(&send(&b.f, gateway, path, &body).await, 5);
    }
    assert!(b.floor.take().is_empty());

    // A model that both slots declare needs the rental only for images.
    let dir = Scratch::new();
    let (floor_url, floor) = Upstream::start("floor", &[SMALL]).await;
    let (url, _api) = verda(vec![]).await;
    let mut tier1 = burst_slot(&dir, &floor_url, &url);
    tier1["models"] = json!([SMALL, LARGE]);
    let policy = json!({"dailyBudgetUsd":50});
    let f = open(&dir, floor_slot(&floor_url), tier1, policy).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    body["model"] = json!(SMALL);
    assert_starting(&send(&f, &gateway, path, &body).await, 5);
    assert!(floor.take().is_empty());
    assert_eq!(
        send(&f, &gateway, CHAT, &text(SMALL)).await,
        served("floor")
    );
}

#[tokio::test]
async fn a_floor_that_sees_images_answers_them_too() {
    let policy = json!({"dailyBudgetUsd":50});
    let b = bench(policy, json!({"textOnly":false})).await;
    for (path, body) in images() {
        for gateway in &b.gateways {
            assert_eq!(send(&b.f, gateway, path, &body).await, served("floor"));
            assert_eq!(b.floor.take()[0].1["model"], SMALL);
        }
    }
    assert_eq!(b.f.status()["generation"], 1);
}

#[tokio::test]
async fn speech_waits_for_the_rental_and_never_reaches_the_floor() {
    // Even a mistaken rewrite must not hand speech to a chat model.
    for rewrites in [json!({LARGE:SMALL}), json!({LARGE:SMALL,VOICE:SMALL})] {
        for first in [0, 1] {
            let policy = json!({"dailyBudgetUsd":50,"bootGraceS":600});
            let b = bench(policy, json!({"fallbackRewrites":rewrites})).await;
            let gateways = [&b.gateways[first], &b.gateways[1 - first]];
            for gateway in gateways {
                assert_starting(&send(&b.f, gateway, SPEECH, &speech()).await, 10);
            }
            until(&b.f, "ready", 5).await;
            for gateway in gateways {
                assert_eq!(
                    send(&b.f, gateway, SPEECH, &speech()).await,
                    served("burst")
                );
                assert_eq!(b.burst.take(), [(SPEECH.to_owned(), speech())]);
            }
            b.f.lock().budget.totals.daily.spent = u64::MAX;
            for gateway in gateways {
                assert_refused(&send(&b.f, gateway, SPEECH, &speech()).await);
            }
            assert_eq!(posts(&b.api), 1);
            assert!(b.floor.take().is_empty());
        }
    }
}

#[test]
fn model_lists_and_rewrites_are_checked() {
    let dir = Scratch::new();
    let endpoint = "http://127.0.0.1:8080";
    let valid = |floor: Value, burst: Value| {
        let mut tier0 = json!({"provider":"owned","endpoint":endpoint});
        let mut tier1 = mock(endpoint);
        for (slot, changes) in [(&mut tier0, floor), (&mut tier1, burst)] {
            for (key, value) in changes.as_object().unwrap() {
                slot[key] = value.clone();
            }
        }
        let cfg = json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
            "tier0":tier0,"tier1":tier1});
        serde_json::from_value::<Config>(cfg).is_ok_and(|cfg| cfg.validate().is_ok())
    };
    let names = |n: usize| json!({"models":(0..n).map(|i| format!("m{i}")).collect::<Vec<_>>()});
    for (burst, ok) in [
        (json!({}), true),
        (json!({"model":"a"}), true),
        (json!({"model":"a","models":[]}), true),
        (json!({"models":["a","b"]}), true),
        (json!({"model":"a","models":["b"]}), false),
        (json!({"models":["a","a"]}), false),
        (json!({"models":["a",""]}), false),
        (json!({"models":[" "]}), false),
        (json!({"model":""}), false),
        (names(16), true),
        (names(17), false),
        // These two belong to the floor.
        (json!({"textOnly":true}), false),
        (json!({"model":"a","fallbackRewrites":{"b":"a"}}), false),
    ] {
        assert_eq!(valid(json!({}), burst.clone()), ok, "{burst}");
    }
    for (floor, ok) in [
        (json!({"textOnly":true}), true),
        (json!({"model":"a","fallbackRewrites":{"b":"a"}}), true),
        (
            json!({"models":["a","c"],"fallbackRewrites":{"b":"c"}}),
            true,
        ),
        (json!({"fallbackRewrites":{"b":"a"}}), false),
        (json!({"model":"a","fallbackRewrites":{"b":"x"}}), false),
        (json!({"model":"a","fallbackRewrites":{"a":"a"}}), false),
        (json!({"model":"a","fallbackRewrites":{"":"a"}}), false),
    ] {
        assert_eq!(valid(floor.clone(), json!({})), ok, "{floor}");
    }
}
