//! One rented machine that serves chat and voice, with the floor behind its chat model.
use super::*;

pub(super) const SMALL: &str = "org/small-chat";
pub(super) const LARGE: &str = "large-chat";
pub(super) const VOICE: &str = "voice";
const RESPONSES: &str = "/v1/responses";
const MESSAGES: &str = "/v1/messages";
const COMPLETIONS: &str = "/v1/completions";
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
    reply(request.header("x-arca-tier", "1")).await
}

/// Send a request that asks for a rental only by its size.
async fn send_plain(f: &Fabric, url: &str, path: &str, body: &Value) -> Reply {
    reply(f.upstream.post(format!("{url}{path}")).json(body)).await
}

async fn reply(request: reqwest::RequestBuilder) -> Reply {
    let response = request.send().await.unwrap();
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

pub(super) fn images() -> Vec<(&'static str, Value)> {
    let chat = |part: Value| {
        let content = json!([{"type":"text","text":"what is this"}, part]);
        (
            CHAT,
            json!({"model":LARGE,"messages":[{"role":"user","content":content}]}),
        )
    };
    let anthropic = json!([{"type":"image","source":{"type":"base64",
        "media_type":"image/png","data":"AA=="}}]);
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
        (
            MESSAGES,
            json!({"model":LARGE,"messages":[{"role":"user","content":anthropic}]}),
        ),
        (
            MESSAGES,
            json!({"model":LARGE,"messages":[{"role":"user","content":[
                {"type":"tool_result","tool_use_id":"1","content":anthropic}]}]}),
        ),
    ]
}

/// Images at the other places where a request can carry content.
fn nested_images() -> Vec<(&'static str, Value)> {
    let typed = json!({"type":"image_url","image_url":{"url":PIXEL}});
    let anthropic = json!([{"type":"image","source":{"type":"base64",
        "media_type":"image/png","data":"AA=="}}]);
    let message = |path, message: Value| (path, json!({"model":LARGE,"messages":[message]}));
    let respond = |body: Value| (RESPONSES, body);
    vec![
        message(CHAT, json!({"role":"user","content":typed})),
        message(
            CHAT,
            json!({"role":"user","content":"?","attachments":[typed]}),
        ),
        message(
            CHAT,
            json!({"role":"assistant","content":"!","images":[typed]}),
        ),
        message(
            MESSAGES,
            json!({"role":"user","content":[{"type":"document",
                "source":{"type":"content","content":anthropic}}]}),
        ),
        // The call names an image field too, but only its result is one.
        (
            MESSAGES,
            json!({"model":LARGE,"messages":[
                {"role":"assistant","content":[tool_use("tool_use")]},
                {"role":"user","content":[{"type":"tool_result","tool_use_id":"1",
                    "content":[{"type":"text","text":"done"}, anthropic[0]]}]}]}),
        ),
        respond(
            json!({"model":LARGE,"input":[{"type":"computer_call_output","call_id":"1",
            "output":{"type":"computer_screenshot","image_url":PIXEL}}]}),
        ),
        respond(json!({"model":LARGE,"input":"?","prompt":{"id":"1",
            "variables":{"picture":{"type":"input_image","image_url":PIXEL}}}})),
    ]
}

fn tool_use(kind: &str) -> Value {
    json!({"type":kind,"id":"1","name":"save","input":{
        "image_url":"https://example.com/a.png","input_image":"x","type":"image",
        "content":[{"type":"image","image_url":"https://example.com/b.png"}]}})
}

/// Requests without an image, whose tools name their fields like one.
fn tool_calls() -> Vec<(&'static str, Value)> {
    let arguments = tool_use("tool_use")["input"].clone();
    let schema = json!({"type":"object","properties":{"image_url":{"type":"string"},
        "input_image":{"type":"image"}}});
    let mut requests: Vec<_> = ["tool_use", "server_tool_use", "mcp_tool_use"]
        .map(|kind| {
            let messages = json!([{"role":"user","content":"save this link"},
                {"role":"assistant","content":[{"type":"text","text":"ok"}, tool_use(kind)]},
                {"role":"user","content":[{"type":"tool_result","tool_use_id":"1",
                    "content":[{"type":"text","text":"saved"}]}]}]);
            let tools = json!([{"name":"save","input_schema":schema}]);
            (MESSAGES, json!({"messages":messages,"tools":tools}))
        })
        .into();
    requests.push((
        CHAT,
        json!({"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"1",
            "type":"function","function":{"name":"save","arguments":arguments}}]},
            {"role":"tool","tool_call_id":"1","content":"saved"}]}),
    ));
    requests.push((
        RESPONSES,
        json!({"input":[{"type":"mcp_list_tools","tools":[{"input_schema":schema}]},
            {"type":"function_call","call_id":"1","name":"save","arguments":arguments},
            {"type":"function_call_output","call_id":"1","output":"saved"}]}),
    ));
    requests.push((
        RESPONSES,
        json!({"input":"hello","prompt":{"id":"1","variables":{"image_url":"a link"}}}),
    ));
    requests
}

fn served(by: &str) -> Reply {
    (StatusCode::OK, None, by.into())
}

fn assert_refused(reply: &Reply) {
    assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
    assert!(!reply.2.contains("starting"));
}

fn assert_unreadable(reply: &Reply) {
    assert_eq!(
        (reply.0, reply.1),
        (StatusCode::UNSUPPORTED_MEDIA_TYPE, None)
    );
    assert_eq!(
        serde_json::from_str::<Value>(&reply.2).unwrap(),
        json!({"error":"this model cannot read images"})
    );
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
        "tier0Slots":1,"wakeConcurrency":1,"wakeQueueMs":0});
    let b = bench(policy, json!({})).await;
    let mut picture = images()[0].1.clone();
    picture["model"] = json!(SMALL);
    for gateway in &b.gateways {
        let body = text(SMALL);
        let asked = (0..12).map(|_| send(&b.f, gateway, CHAT, &body));
        for reply in futures_util::future::join_all(asked).await {
            assert_eq!(reply, served("floor"));
        }
        // No rental shares this model, so nothing can read the image.
        assert_unreadable(&send(&b.f, gateway, CHAT, &picture).await);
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
async fn a_boot_hint_shortens_the_promise_but_never_the_boot() {
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":900,"bootHintS":240});
    let b = bench(policy, json!({})).await;
    // The machine boots, but never lists its models.
    b.burst.list(&[]);
    let (path, image) = images().swap_remove(0);
    send(&b.f, &b.gateways[0], SPEECH, &speech()).await;
    let demanded = b.f.lock().rentals[0].demand.unwrap();
    let at = async |seconds| {
        let due = demanded + Duration::from_secs(seconds);
        tokio::time::pause();
        tokio::time::advance(due.saturating_duration_since(Instant::now())).await;
        tokio::time::resume();
    };
    for (seconds, after, minutes) in [(0, 240, 4), (120, 120, 2), (300, 60, 1), (875, 25, 1)] {
        at(seconds).await;
        for gateway in &b.gateways {
            for (path, body) in [(SPEECH, &speech()), (path, &image)] {
                let reply = send(&b.f, gateway, path, body).await;
                assert_starting(&reply, minutes);
                assert_eq!(reply.1, Some(after), "{seconds}");
            }
        }
        step(&b.f, true).await;
        assert_eq!(state(&b.f), "waking", "{seconds}");
        let api = b.api.lock().unwrap();
        assert_eq!((api.posts.len(), api.puts.len()), (1, 0), "{seconds}");
    }
    at(900).await;
    assert_eq!(b.f.starting(None, Some(VOICE), &HashSet::new()), None);
    for gateway in &b.gateways {
        assert_refused(&send(&b.f, gateway, SPEECH, &speech()).await);
    }
    step(&b.f, false).await;
    assert_ne!(state(&b.f), "waking");
    assert!(b.floor.take().is_empty());
}

/// Occupy one slot of the floor with a stream that no rental could serve.
fn hold(f: &Arc<Fabric>) -> Lease {
    let mut held = f.route(Some(SMALL), false).unwrap();
    assert!(held.floor() && !held.burst_eligible);
    held.permit = Some(f.slots.clone().try_acquire_owned().unwrap());
    held
}

/// Wait until this many streams count on the floor.
async fn floor_streams(f: &Fabric, wanted: usize) {
    let settled = async {
        while f.lock().floor_streams != wanted {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let settled = tokio::time::timeout(Duration::from_secs(5), settled).await;
    assert!(settled.is_ok(), "{}", f.lock().floor_streams);
}

fn assert_floor_busy(reply: &Reply) {
    let body = json!({"error":"floor busy, try again shortly"}).to_string();
    let busy = (StatusCode::SERVICE_UNAVAILABLE, Some(1), body);
    assert_eq!(*reply, busy);
}

#[tokio::test]
async fn a_request_refused_before_the_wake_time_rents_nothing() {
    let (mut seen, mut expected) = (vec![], vec![]);
    // An explicit request for the rental still wakes it. A profile listener ignores that.
    for (wake_ms, explicit, wakes) in [
        (5000, false, [0, 0]),
        (5000, true, [1, 0]),
        (1000, false, [1, 1]),
        (500, false, [1, 1]),
    ] {
        for (listener, wakes) in wakes.into_iter().enumerate() {
            // Two streams are too few to wake the rental at admission.
            let policy = json!({"dailyBudgetUsd":50,"tier0Slots":1,"wakeConcurrency":3,
                "wakeQueueMs":wake_ms,"tier0QueueTimeoutS":1});
            let b = bench(policy, shared()).await;
            let held = hold(&b.f);
            let body = text(LARGE);
            let gateway = &b.gateways[listener];
            let queued = async {
                floor_streams(&b.f, 2).await;
                assert_eq!(b.f.status()["generation"], u64::from(explicit && wakes > 0));
                elapsed(1).await;
            };
            let request = async {
                if explicit {
                    send(&b.f, gateway, CHAT, &body).await
                } else {
                    send_plain(&b.f, gateway, CHAT, &body).await
                }
            };
            assert_floor_busy(&tokio::join!(request, queued).0);
            for _ in 0..2 {
                step(&b.f, false).await;
            }
            let case = (wake_ms, explicit, listener);
            let generation = b.f.lock().generation;
            seen.push((case, generation, posts(&b.api)));
            expected.push((case, wakes, wakes as usize));
            assert!(b.floor.take().is_empty());
            drop(held);
            floor_streams(&b.f, 0).await;
            assert_eq!(b.f.slots.available_permits(), 1);
        }
    }
    assert_eq!(seen, expected);
}

#[tokio::test]
async fn only_a_request_that_reaches_the_floor_keeps_the_rental() {
    let mut seen = vec![];
    for case in ["none", "refused", "disconnected", "served"] {
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":4,"idleStopS":10,"drainGraceS":0,
            "tier0Slots":1,"wakeQueueMs":50,"tier0QueueTimeoutS":1});
        let b = bench(policy, shared()).await;
        // The machine boots, but never lists its models.
        b.burst.list(&[]);
        send_plain(&b.f, &b.gateways[0], SPEECH, &speech()).await;
        until(&b.f, "unready", 10).await;
        assert_eq!(b.f.status()["tier1"]["billable"], true);
        elapsed(12).await;
        let mut held = hold(&b.f);
        let activity = b.f.lock().rentals[0].activity;
        let request = b.f.upstream.post(format!("{}{CHAT}", b.gateways[0]));
        let request = tokio::spawn(reply(request.json(&text(LARGE))));
        if case == "none" {
            request.abort();
            floor_streams(&b.f, 1).await;
        } else {
            floor_streams(&b.f, 2).await;
        }
        match case {
            "refused" => {
                elapsed(1).await;
                assert_floor_busy(&request.await.unwrap());
            }
            "disconnected" => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                request.abort();
            }
            "served" => {
                held.permit = None;
                assert_eq!(request.await.unwrap(), served("floor"));
            }
            _ => {}
        }
        floor_streams(&b.f, 1).await;
        assert_eq!(b.f.lock().rentals[0].floor_streams, 0);
        let kept = b.f.lock().rentals[0].activity == activity;
        step(&b.f, true).await;
        seen.push((case, kept, state(&b.f)));
        assert_eq!(posts(&b.api), 1);
    }
    let expected = [
        ("none", true, "draining"),
        ("refused", true, "draining"),
        ("disconnected", true, "draining"),
        ("served", false, "unready"),
    ];
    assert_eq!(
        seen,
        expected.map(|(case, kept, state)| (case, kept, state.to_owned()))
    );
}

#[tokio::test]
async fn only_a_request_that_reaches_the_floor_ends_the_drain_of_an_unready_rental() {
    for case in ["none", "refused", "disconnected", "served"] {
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":4,"idleStopS":10,"drainGraceS":5,
            "tier0Slots":1,"wakeConcurrency":3,"wakeQueueMs":5000,"tier0QueueTimeoutS":1});
        let b = bench(policy, shared()).await;
        // The machine boots, but never lists its models.
        b.burst.list(&[]);
        send_plain(&b.f, &b.gateways[0], SPEECH, &speech()).await;
        until(&b.f, "unready", 10).await;
        assert_eq!(b.f.status()["tier1"]["billable"], true, "{case}");
        elapsed(12).await;
        step(&b.f, true).await;
        assert_eq!(state(&b.f), "draining", "{case}");
        let mut held = hold(&b.f);
        let activity = b.f.lock().rentals[0].activity;
        elapsed(4).await;
        if case != "none" {
            let request = b.f.upstream.post(format!("{}{CHAT}", b.gateways[0]));
            let request = tokio::spawn(reply(request.json(&text(LARGE))));
            floor_streams(&b.f, 2).await;
            // The request waits, and the drain goes on.
            assert_eq!(state(&b.f), "draining", "{case}");
            match case {
                "refused" => {
                    elapsed(1).await;
                    assert_floor_busy(&request.await.unwrap());
                }
                "disconnected" => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    request.abort();
                }
                _ => {
                    held.permit = None;
                    assert_eq!(request.await.unwrap(), served("floor"));
                }
            }
        }
        floor_streams(&b.f, 1).await;
        let reached = case == "served";
        assert_eq!(b.floor.take().len(), usize::from(reached), "{case}");
        let kept = b.f.lock().rentals[0].activity == activity;
        assert_eq!(kept, !reached, "{case}");
        // The drain that started before the request is due now.
        elapsed(2).await;
        for _ in 0..2 {
            step(&b.f, true).await;
        }
        let expected = if reached { "unready" } else { "stopped" };
        assert_eq!(state(&b.f), expected, "{case}");
        assert_eq!(b.f.status()["tier1"]["billable"], reached, "{case}");
        assert_eq!(b.f.lock().rentals[0].floor_streams, 0, "{case}");
        {
            let api = b.api.lock().unwrap();
            let sent = (api.posts.len(), api.puts.len());
            assert_eq!(sent, (1, usize::from(!reached)), "{case}");
            api.assert_safe();
        }
        drop(held);
        floor_streams(&b.f, 0).await;
        assert_eq!(b.f.slots.available_permits(), 1, "{case}");
    }
}

#[tokio::test]
async fn a_request_that_the_rental_failed_also_waits_for_a_floor_slot() {
    let policy = json!({"dailyBudgetUsd":50,"tier0Slots":1,"tier0QueueTimeoutS":1});
    let b = bench(policy, json!({})).await;
    send(&b.f, &b.gateways[0], SPEECH, &speech()).await;
    until(&b.f, "ready", 5).await;
    b.burst.answer(503);
    let held = hold(&b.f);
    for gateway in &b.gateways {
        let body = text(LARGE);
        let queued = async {
            floor_streams(&b.f, 2).await;
            elapsed(1).await;
        };
        let reply = tokio::join!(send_plain(&b.f, gateway, CHAT, &body), queued).0;
        assert_floor_busy(&reply);
        assert_eq!(b.burst.take().len(), 1);
        assert!(b.floor.take().is_empty());
        floor_streams(&b.f, 1).await;
    }
    drop(held);
    assert_eq!(b.f.slots.available_permits(), 1);
}

#[tokio::test]
async fn the_arguments_of_a_tool_call_are_no_image() {
    for (path, body) in tool_calls() {
        let ask = |model: &str| {
            let mut body = body.clone();
            body["model"] = json!(model);
            body
        };
        let b = bench(json!({"dailyBudgetUsd":50}), json!({})).await;
        let assert_answered = async |model: &str| {
            for gateway in &b.gateways {
                let reply = send(&b.f, gateway, path, &ask(model)).await;
                assert_eq!(reply, served("floor"), "{body}");
                // The floor gets the arguments unchanged.
                assert_eq!(b.floor.take(), [(path.to_owned(), ask(SMALL))]);
            }
        };
        assert_answered(SMALL).await;
        step(&b.f, true).await;
        assert_eq!(
            (b.f.status()["generation"].as_u64(), posts(&b.api)),
            (Some(0), 0)
        );
        // The rental is stopped, then waking, then over budget.
        assert_answered(LARGE).await;
        step(&b.f, false).await;
        assert_eq!((state(&b.f).as_str(), posts(&b.api)), ("waking", 1));
        assert_answered(LARGE).await;
        b.f.lock().budget.totals.daily.spent = u64::MAX;
        assert_answered(LARGE).await;
    }
}

#[tokio::test]
async fn an_image_is_found_wherever_a_request_carries_content() {
    for (path, body) in nested_images() {
        let b = bench(json!({"dailyBudgetUsd":50}), json!({})).await;
        for gateway in &b.gateways {
            let mut small = body.clone();
            small["model"] = json!(SMALL);
            assert_unreadable(&send(&b.f, gateway, path, &small).await);
        }
        assert_eq!(b.f.status()["generation"], 0);
        for gateway in &b.gateways {
            assert_starting(&send(&b.f, gateway, path, &body).await, 5);
        }
        assert!(b.floor.take().is_empty(), "{body}");
    }
}

#[tokio::test]
async fn an_image_without_a_floor_model_waits_for_the_rental_too() {
    let policy = json!({"dailyBudgetUsd":50});
    let b = bench(policy, json!({})).await;
    let (path, mut body) = images().swap_remove(0);
    // Only the default listener sends the floor a name that no slot declares.
    body["model"] = json!("unknown");
    assert_unreadable(&send(&b.f, &b.gateways[0], path, &body).await);
    assert_refused(&send(&b.f, &b.gateways[1], path, &body).await);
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
async fn a_text_only_floor_refuses_images_for_its_own_models() {
    const OTHER: &str = "other-chat";
    const ALIAS: &str = "alias-chat";
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
    let floor = |text_only: bool| {
        json!({"model":null,"models":[SMALL,OTHER],"textOnly":text_only,
            "fallbackRewrites":{LARGE:SMALL,ALIAS:SMALL}})
    };
    let asks = || {
        images().into_iter().flat_map(|(path, body)| {
            [SMALL, OTHER, ALIAS].map(|model| {
                let mut body = body.clone();
                body["model"] = json!(model);
                (path, body)
            })
        })
    };
    let b = bench(policy.clone(), floor(true)).await;
    let refuse_all = async || {
        for (path, body) in asks() {
            for gateway in &b.gateways {
                assert_unreadable(&send(&b.f, gateway, path, &body).await);
            }
        }
        assert!(b.floor.take().is_empty());
        assert!(b.burst.take().is_empty());
    };
    refuse_all().await;
    // Waiting for a floor that is down would not help either.
    b.f.lock().floor_healthy = false;
    refuse_all().await;
    b.f.lock().floor_healthy = true;
    step(&b.f, true).await;
    assert_eq!(
        (b.f.status()["generation"].as_u64(), posts(&b.api)),
        (Some(0), 0)
    );

    // The rental's own model still wakes it, and refused images do not keep it.
    let (path, body) = images().swap_remove(0);
    for gateway in &b.gateways {
        assert_starting(&send(&b.f, gateway, path, &body).await, 5);
    }
    until(&b.f, "ready", 5).await;
    for _ in 0..3 {
        elapsed(10).await;
        refuse_all().await;
    }
    until(&b.f, "stopped", 5).await;
    assert_eq!(posts(&b.api), 1);
    assert_nothing_left(&b.api);

    // A floor that sees images gets them all, and the rental stays off.
    let b = bench(policy, floor(false)).await;
    for (path, mut body) in asks() {
        for gateway in &b.gateways {
            assert_eq!(send(&b.f, gateway, path, &body).await, served("floor"));
        }
        if body["model"] == ALIAS {
            body["model"] = json!(SMALL);
        }
        let taken = b.floor.take();
        assert_eq!(
            taken,
            [(path.to_owned(), body.clone()), (path.to_owned(), body)]
        );
    }
    step(&b.f, true).await;
    assert_eq!(
        (b.f.status()["generation"].as_u64(), posts(&b.api)),
        (Some(0), 0)
    );
}

#[tokio::test]
async fn a_registered_slot_reads_images_for_a_text_only_floor() {
    let policy = json!({"dailyBudgetUsd":50});
    let b = bench(policy, json!({})).await;
    let (url, registered) = Upstream::start("registered", &[SMALL]).await;
    let slot = json!({"slot_id":"local","endpoint":url,"models":[SMALL],"tier":"tier1",
        "lease_ttl_s":600,"canary":"models"});
    assert!(b.f.register(serde_json::from_value(slot).unwrap()).is_ok());
    let (path, mut body) = images().swap_remove(0);
    body["model"] = json!(SMALL);
    // It may read images once its first canary passes, so this one is worth a retry.
    for gateway in &b.gateways {
        assert_refused(&send(&b.f, gateway, path, &body).await);
    }
    for target in b.f.due_canaries() {
        b.f.canary(target).await;
    }
    for gateway in &b.gateways {
        assert_eq!(send(&b.f, gateway, path, &body).await, served("registered"));
        assert_eq!(registered.take(), [(path.to_owned(), body.clone())]);
    }
    assert!(b.floor.take().is_empty());
    assert_eq!(
        (b.f.status()["generation"].as_u64(), posts(&b.api)),
        (Some(0), 0)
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

// Both slots declare the large model, so only a heavy request needs the rental.
fn shared() -> Value {
    json!({"model":null,"models":[SMALL,LARGE],"fallbackRewrites":{},"textOnly":false})
}

const LIMIT: usize = 100;

#[tokio::test]
async fn only_the_prompt_text_counts_toward_the_context_of_the_floor() {
    let policy = json!({"dailyBudgetUsd":50,"tier0MaxContext":LIMIT});
    let b = bench(policy, shared()).await;
    let mut light = Vec::new();
    for (path, key) in [
        (CHAT, "max_tokens"),
        (CHAT, "max_completion_tokens"),
        (RESPONSES, "max_output_tokens"),
        (MESSAGES, "max_tokens"),
    ] {
        let mut body = json!({"model":LARGE,"input":"hello"});
        if path != RESPONSES {
            body = json!({"model":LARGE,"messages":[{"role":"user","content":"hello"}]});
        }
        body[key] = json!(LIMIT * 300);
        light.push((path, body));
    }
    // A picture is much larger than the limit, wherever the request carries it.
    let data = "A".repeat(LIMIT * 40);
    let url = format!("data:image/png;base64,{data}");
    for (path, body) in images().into_iter().chain(nested_images()) {
        let body = body.to_string().replace(PIXEL, &url).replace("AA==", &data);
        light.push((path, serde_json::from_str(&body).unwrap()));
    }
    light.push((
        RESPONSES,
        json!({"model":LARGE,"input":[{"type":"image_generation_call","result":data}]}),
    ));
    let largest = json!({"model":LARGE,"prompt":"a".repeat(LIMIT * 4)});
    light.push((COMPLETIONS, largest));
    for (path, body) in light {
        for gateway in &b.gateways {
            let reply = send_plain(&b.f, gateway, path, &body).await;
            assert_eq!(reply, served("floor"), "{path}");
            assert_eq!(b.floor.take(), [(path.to_owned(), body.clone())]);
        }
    }
    step(&b.f, true).await;
    assert_eq!(b.f.status()["generation"], 0);
    assert_eq!(posts(&b.api), 0);

    let over = json!({"model":LARGE,"prompt":"a".repeat(LIMIT * 4 + 1)});
    for gateway in &b.gateways {
        assert_starting(&send_plain(&b.f, gateway, COMPLETIONS, &over).await, 5);
    }
    assert!(b.floor.take().is_empty());
}

fn long_prompts() -> Vec<(&'static str, Value)> {
    let text = "word ".repeat(LIMIT);
    let ask = json!([{"role":"user","content":"hello"}]);
    let part = json!([{"role":"user","content":[{"type":"text","text":text},
        {"type":"image_url","image_url":{"url":PIXEL}}]}]);
    vec![
        (CHAT, json!({"messages":[{"role":"user","content":text}]})),
        (CHAT, json!({"messages":part})),
        (
            CHAT,
            json!({"messages":ask,"tools":[{"type":"function",
            "function":{"name":"show","description":text}}]}),
        ),
        // The names inside a tool are text, also when an image part has the same.
        (
            CHAT,
            json!({"messages":ask,"tools":[{"type":"function","function":{"name":"show",
                "parameters":{"type":"object","properties":{"image_url":{"type":"string",
                    "description":text}}}}}]}),
        ),
        (
            MESSAGES,
            json!({"messages":ask,"tools":[{"name":"show","input_schema":{"type":"object",
                "properties":{"input_image":{"type":"image","description":text}}}}]}),
        ),
        (
            RESPONSES,
            json!({"input":"hello","tools":[{"type":"image_search","description":text}]}),
        ),
        (
            MESSAGES,
            json!({"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"1",
                "name":"show","input":{"image_url":text}}]}]}),
        ),
        (
            MESSAGES,
            json!({"messages":[{"role":"assistant","content":[{"type":"server_tool_use",
                "id":"1","name":"show","input":{"type":"image","note":text}}]}]}),
        ),
        (RESPONSES, json!({"input":text})),
        (RESPONSES, json!({"input":"hello","instructions":text})),
        (MESSAGES, json!({"messages":ask,"system":text})),
        (COMPLETIONS, json!({"prompt":text})),
        // One number is one token.
        (COMPLETIONS, json!({"prompt":vec![7; LIMIT + 1]})),
    ]
}

pub(super) fn assert_too_long(reply: &Reply, limit: usize) {
    assert_eq!((reply.0, reply.1), (StatusCode::BAD_REQUEST, None));
    let error = &serde_json::from_str::<Value>(&reply.2).unwrap()["error"];
    assert_eq!(error["code"], "context_length_exceeded");
    assert_eq!(error["type"], "invalid_request_error");
    // Clients compact the chat only when they find these exact words.
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("maximum context length"), "{message}");
    assert!(message.contains(&format!(" {limit} tokens")), "{message}");
}

#[tokio::test]
async fn a_prompt_beyond_the_context_of_the_floor_needs_the_rental() {
    let policy = |budget: u64| json!({"dailyBudgetUsd":budget,"tier0MaxContext":LIMIT});
    // The floor could answer a short prompt for this model, by rewrite or by itself.
    for floor in [json!({"textOnly":false}), shared()] {
        for (path, mut body) in long_prompts() {
            body["model"] = json!(LARGE);
            for first in [0, 1] {
                let b = bench(policy(50), floor.clone()).await;
                let gateways = [&b.gateways[first], &b.gateways[1 - first]];
                for gateway in gateways {
                    assert_starting(&send_plain(&b.f, gateway, path, &body).await, 5);
                }
                assert_eq!(b.f.status()["generation"], 1);
                until(&b.f, "ready", 5).await;
                for gateway in gateways {
                    let reply = send_plain(&b.f, gateway, path, &body).await;
                    assert_eq!(reply, served("burst"));
                }
                // The machine fails before the gateway notices. A short prompt could move.
                b.burst.answer(503);
                for gateway in gateways {
                    let reply = send_plain(&b.f, gateway, path, &body).await;
                    assert_eq!(reply.0, StatusCode::SERVICE_UNAVAILABLE);
                }
                b.f.lock().budget.totals.daily.spent = u64::MAX;
                b.f.lock().breakers.clear();
                for gateway in gateways {
                    assert_too_long(&send_plain(&b.f, gateway, path, &body).await, LIMIT);
                }
                assert_eq!(posts(&b.api), 1);
                assert!(b.floor.take().is_empty(), "{path}");
            }
        }

        // Without a budget, nothing can wake.
        let b = bench(policy(0), floor).await;
        for (path, mut body) in long_prompts() {
            body["model"] = json!(LARGE);
            for gateway in &b.gateways {
                assert_too_long(&send_plain(&b.f, gateway, path, &body).await, LIMIT);
            }
        }
        assert!(b.floor.take().is_empty());
        // The header alone does not make a prompt long.
        let short = json!({"model":LARGE,"messages":[{"role":"user","content":"hello"}]});
        for gateway in &b.gateways {
            assert_eq!(send(&b.f, gateway, CHAT, &short).await, served("floor"));
        }
        step(&b.f, true).await;
        assert_eq!(b.f.status()["generation"], 0);
        assert_eq!(posts(&b.api), 0);
    }

    // No rental serves this model, so not even a budget helps.
    let b = bench(policy(50), json!({"textOnly":false})).await;
    for (path, mut body) in long_prompts() {
        body["model"] = json!(SMALL);
        for gateway in &b.gateways {
            assert_too_long(&send_plain(&b.f, gateway, path, &body).await, LIMIT);
        }
    }
    step(&b.f, true).await;
    assert_eq!(b.f.status()["generation"], 0);
    assert_eq!(posts(&b.api), 0);
    assert!(b.floor.take().is_empty());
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
