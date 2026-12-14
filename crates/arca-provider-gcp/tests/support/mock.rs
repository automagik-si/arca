use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

pub const CANARY: &str = "redaction-probe";

#[derive(Default)]
pub struct Mock {
    pub jwk: Value,
    pub jwt: String,
    pub fault: &'static str,
    pub exchanges: usize,
    pub reads: usize,
    pub cached: usize,
}

pub type Server = Arc<Mutex<Mock>>;

pub async fn start() -> (Server, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Server::default();
    let router = Router::new().fallback(handle).with_state(state.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (state, addr.to_string())
}

pub fn issue(server: &Server, kid: &str, alg: &str, claims: Value, publish: bool) -> String {
    let mut bytes = [0u8; 32];
    let random = SystemRandom::new();
    let key = loop {
        random.fill(&mut bytes).unwrap();
        if let Ok(k) = SigningKey::from_slice(&bytes) {
            break k;
        }
    };
    let point = key.verifying_key().to_encoded_point(false);
    let header = json!({"kid":kid,"alg":alg,"typ":"JWT"});
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let message = format!("{}.{}", encode(header), encode(claims));
    let sig: Signature = key.sign(message.as_bytes());
    let jwt = format!("{message}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
    let mut state = server.lock().unwrap();
    if publish {
        state.jwk = json!({"kid":kid,"alg":"ES256","kty":"EC","crv":"P-256","use":"sig",
            "x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),"y":URL_SAFE_NO_PAD.encode(point.y().unwrap())});
    }
    state.jwt = jwt.clone();
    jwt
}

async fn handle(
    State(server): State<Server>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut state = server.lock().unwrap();
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    let path = uri.path();
    let denied = || (StatusCode::FORBIDDEN, CANARY).into_response();
    if path == "/oidc" {
        return state.jwt.clone().into_response();
    }
    if path == "/jwks" && method == Method::GET && auth.is_none() {
        let tag = format!("\"{}\"", state.jwk["kid"].as_str().unwrap());
        if headers
            .get("if-none-match")
            .is_some_and(|h| h == tag.as_str())
        {
            state.cached += 1;
            return StatusCode::NOT_MODIFIED.into_response();
        }
        return ([("etag", tag)], Json(json!({"keys":[state.jwk]}))).into_response();
    }
    if method == Method::POST {
        let Ok(data) = serde_json::from_slice::<Value>(&body) else {
            return denied();
        };
        if path == "/v1/token" {
            state.exchanges += 1;
            if state.fault == "sts"
                || auth.is_some()
                || data["subjectToken"] != state.jwt
                || data["audience"] != "control"
                || data["grantType"] != "urn:ietf:params:oauth:grant-type:token-exchange"
                || data["subjectTokenType"] != "urn:ietf:params:oauth:token-type:jwt"
            {
                return denied();
            }
            return Json(json!({"access_token":format!("sts-{CANARY}"),"token_type":"Bearer",
                "issued_token_type":"urn:ietf:params:oauth:token-type:access_token","expires_in":600})).into_response();
        }
        if path.starts_with("/v1/projects/-/serviceAccounts/reader@sample.")
            && path.ends_with(":generateAccessToken")
            && auth == Some(format!("Bearer sts-{CANARY}").as_str())
            && data["scope"][0]
                .as_str()
                .is_some_and(|s| s.ends_with(".read-only"))
            && state.fault != "iam"
        {
            return Json(json!({"accessToken":format!("read-{CANARY}")})).into_response();
        }
        return denied();
    }
    if method != Method::GET || auth != Some(format!("Bearer read-{CANARY}").as_str()) {
        return denied();
    }
    state.reads += 1;
    let next = uri
        .query()
        .is_some_and(|q| q.contains("pageToken=second%2Bpage"));
    let n = if next { "b" } else { "a" };
    let facet = path.rsplit('/').next().unwrap();
    if facet == "disks" && next {
        match state.fault {
            "deny" => return denied(),
            "broken" => return "{".into_response(),
            "duplicate" => {
                return r#"{"items":{},"nextPageToken":"more","nextPageToken":""}"#.into_response();
            }
            "unreachable" => {
                return Json(json!({"items":{},"unreachables":["zone"]})).into_response();
            }
            "limit" => {
                return Json(
                    json!({"items":{},"nextPageToken":format!("second+page{}",state.reads)}),
                )
                .into_response();
            }
            "truncated" => return Json(json!({"items":{},"truncated":true})).into_response(),
            "missing" => return Json(json!({})).into_response(),
            "missing-scope" => return Json(json!({"items":{"zone":{}}})).into_response(),
            "oversize" => return " ".repeat((2 << 20) + 1).into_response(),
            "repeat" => {
                return Json(json!({"items":{},"nextPageToken":"second+page"})).into_response();
            }
            _ => {}
        }
    }
    let override_page = match (state.fault, facet) {
        ("empty" | "empty-sql", "services") => json!({}),
        ("empty", "firewalls") => json!({"kind":"compute#firewallList"}),
        ("empty-sql", "firewalls") => {
            json!({"kind":"compute#firewallList","id":"list","selfLink":"firewalls"})
        }
        ("empty", "b") => json!({"kind":"storage#buckets"}),
        ("empty", "instances") if path.starts_with("/sql/") => json!({"kind":"sql#instancesList"}),
        ("empty-sql", "instances") if path.starts_with("/sql/") => json!({}),
        ("empty-children", "databases") => json!({"kind":"sql#databasesList"}),
        ("empty-children", "users") => json!({"kind":"sql#usersList"}),
        ("empty-children", "services") if path.contains("test-a") => json!({}),
        ("null", "services") => json!({"services":null}),
        ("non-array", "b") => json!({"kind":"storage#buckets","items":{}}),
        ("unexpected", "services") => json!({"unknown":[]}),
        ("run-warning", "services") => json!({"warning":{"code":"NO_RESULTS_ON_PAGE"}}),
        ("wrong-kind", "b") => json!({"kind":"sql#instancesList"}),
        ("extra", "firewalls") => json!({"kind":"compute#firewallList","unknown":true}),
        ("continued", "b") if !next => {
            json!({"kind":"storage#buckets","nextPageToken":"second+page"})
        }
        _ => Value::Null,
    };
    if !override_page.is_null() {
        return Json(override_page).into_response();
    }
    if state.fault == "large" && facet == "b" && next {
        let buckets: Vec<_> = (0..128)
            .map(|i| {
                json!({"name":format!("bucket-{i}"),
            "location":"test-a","storageClass":"STANDARD"})
            })
            .collect();
        return Json(json!({"items":buckets})).into_response();
    }
    let zone = "zones/test-1-a";
    let region = format!("test-{n}");
    let row = match facet {
        "instances" if path.contains("aggregated") => {
            json!({"name":n,"zone":zone,"status":"RUNNING",
            "machineType":"e2-small","tags":{"items":[n]},"networkInterfaces":[{"name":CANARY}],
            "advancedMachineFeatures":{"enableNestedVirtualization":next},
            "disks":[{"source":format!("{zone}/disks/{n}")}],
            "guestAccelerators":[{"acceleratorType":n,"acceleratorCount":1}]})
        }
        "disks" => json!({"name":n,"zone":zone,"type":"pd-standard","sizeGb":"80","users":[n],
            "diskEncryptionKey":{"kmsKeyName":CANARY}}),
        "firewalls" => {
            json!({"name":n,"network":"vpc","targetTags":[n],"denied":[{"IPProtocol":"all"}]})
        }
        "regions" => json!({"name":region,"quotas":[{"metric":"CPUS","limit":4,"usage":1},
            {"metric":"GPUS","limit":2,"usage":0},{"metric":"IN_USE_ADDRESSES","limit":1,"usage":1},
            {"metric":"DISKS_TOTAL_GB","limit":100,"usage":80}]}),
        "acceleratorTypes" => json!({"name":n,"zone":zone,"maximumCardsPerInstance":2}),
        "reservations" => json!({"name":n,"zone":zone,"status":"READY","specificReservation":{
            "count":"2","instanceProperties":{"guestAccelerators":[{"acceleratorType":n,"acceleratorCount":1}]}}}),
        "b" if uri.query().is_some_and(|q| q.contains("project=sample")) => {
            json!({"name":n,"location":region,"storageClass":"STANDARD","versioning":{"enabled":true}})
        }
        "instances" => {
            json!({"name":n,"region":region,"databaseVersion":"POSTGRES_16","settings":{"availabilityType":"REGIONAL"}})
        }
        "databases" | "users" => json!({"name":format!("{CANARY}-{n}")}),
        "locations" => json!({"locationId":region}),
        "services" => {
            let r = if path.contains("test-a") { "a" } else { "b" };
            json!({"name":format!("projects/sample/locations/test-{r}/services/{n}"),"ingress":"internal",
                "template":{"scaling":{"minInstanceCount":0,"maxInstanceCount":2},
                    "containers":[{"resources":{"limits":{"cpu":"1","memory":"2Gi","nvidia.com/gpu":"1"}}}],
                    "volumes":[{"cloudSqlInstance":{"instances":[format!("sample:test-{r}:{r}")]}}]}})
        }
        _ => return denied(),
    };
    let mut page = if path.contains("aggregated") {
        json!({"items":{zone:{facet:[row]},"unused":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}})
    } else if matches!(facet, "services" | "locations") {
        json!({facet:[row]})
    } else {
        json!({"items":[row]})
    };
    if !next {
        page["nextPageToken"] = json!("second+page");
    }
    Json(page).into_response()
}
