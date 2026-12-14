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
    pub sql_reads: usize,
    pub run_paths: Vec<String>,
    pub cached: usize,
    pub requests: usize,
    pub lifecycle: bool,
    pub leaked: bool,
    pub writes: Vec<(Method, Uri, Value)>,
    pub resources: std::collections::BTreeMap<String, Value>,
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
    let delay = server.lock().unwrap().fault == "timeout"
        && method == Method::POST
        && uri.path().ends_with("/services");
    let response = route(&server, method, uri, headers, body);
    if delay {
        tokio::time::sleep(std::time::Duration::from_secs(12)).await;
    }
    response
}

fn route(server: &Server, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let mut state = server.lock().unwrap();
    state.requests += 1;
    state.leaked |= headers.iter().any(|(name, value)| {
        name != "authorization" && value.to_str().unwrap_or("").contains(CANARY)
    });
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    let path = uri.path();
    if path.starts_with("/sql/") {
        state.sql_reads += 1;
    }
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
    if state.lifecycle && (path.starts_with("/compute/") || path.starts_with("/v2/")) {
        if auth != Some("Bearer lifecycle-fixture")
            && !(method == Method::GET && auth == Some(format!("Bearer read-{CANARY}").as_str()))
        {
            return denied();
        }
        return compute(&mut state, method, uri, body);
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
            && state.fault != "iam"
        {
            if state.lifecycle
                && data["scope"] == json!(["https://www.googleapis.com/auth/cloud-platform"])
            {
                return Json(json!({"accessToken":"lifecycle-fixture"})).into_response();
            }
            if !data["scope"][0]
                .as_str()
                .is_some_and(|s| s.ends_with(".read-only"))
            {
                return denied();
            }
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
    if facet == "services" {
        state.run_paths.push(path.to_owned());
    }
    let denial = match (state.fault, facet) {
        ("run-disabled" | "both-disabled" | "wrong-status", "services")
        | ("disabled-child", "users")
        | ("disabled-required", "firewalls") => Some("SERVICE_DISABLED"),
        (
            "sql-disabled" | "both-disabled" | "disabled-with-dependency" | "mixed-disabled",
            "instances",
        ) if path.starts_with("/sql/") => Some("SERVICE_DISABLED"),
        ("disabled-later", "services") if next => Some("SERVICE_DISABLED"),
        ("run-iam", "services") => Some("IAM_PERMISSION_DENIED"),
        ("sql-iam", "instances") if path.starts_with("/sql/") => Some("IAM_PERMISSION_DENIED"),
        _ => None,
    };
    if let Some(reason) = denial {
        let status = if state.fault == "wrong-status" {
            "UNKNOWN"
        } else {
            "PERMISSION_DENIED"
        };
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":{"status":status,"message":CANARY,
                "details":[{"reason":reason}]}})),
        )
            .into_response();
    }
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
        ("uppercase", "b") => json!({"items":[{"name":"demo-bucket",
            "location":"SOUTHAMERICA-EAST1","storageClass":"STANDARD"}]}),
        ("many-quotas", "regions") => {
            let quotas: Vec<_> = (0..113)
                .map(|i| json!({"metric":format!("QUOTA_{i}"),"limit":4,"usage":1}))
                .collect();
            let regions: Vec<_> = (0..74)
                .map(|i| json!({"name":format!("test-{i}"),"quotas":quotas}))
                .collect();
            json!({"items":regions})
        }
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
    let project = if state.fault == "foreign-disk" {
        "other"
    } else {
        "sample"
    };
    let zone = "zones/test-1-a";
    let region = format!("test-{n}");
    let row = match facet {
        "instances" if path.contains("aggregated") => {
            json!({"name":n,"zone":zone,"status":"RUNNING",
            "machineType":"e2-small","tags":{"items":[n]},"networkInterfaces":[{"name":CANARY}],
            "advancedMachineFeatures":{"enableNestedVirtualization":next},
            "disks":[{"source":format!("projects/{project}/{zone}/disks/{n}")}],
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
        "services" => {
            let regions: &[&str] = match path {
                "/v2/projects/sample/locations/-/services" => &["a", "b"],
                "/v2/projects/sample/locations/test-a/services" => &["a"],
                "/v2/projects/sample/locations/test-b/services" => &["b"],
                _ => return denied(),
            };
            let services: Vec<_> = regions
                .iter()
                .filter(|&&r| state.fault != "empty-children" || r != "a")
                .map(|r| run_service(state.fault, r, n))
                .collect();
            json!(services)
        }
        _ => return denied(),
    };
    let mut page = if path.contains("aggregated") {
        json!({"items":{zone:{facet:[row]},"unused":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}})
    } else if facet == "services" {
        json!({"services":row})
    } else {
        json!({"items":[row]})
    };
    if !next {
        page["nextPageToken"] = json!("second+page");
    }
    Json(page).into_response()
}

fn run_service(fault: &str, region: &str, name: &str) -> Value {
    let region = if fault == "wrong-region" && name == "b" {
        "a"
    } else {
        region
    };
    let name = match fault {
        "empty-name" => "",
        "child-name" => "a/b",
        _ => name,
    };
    let project = match fault {
        "foreign-run" => "other",
        "long-number" => &"1".repeat(33),
        _ if region == "b" => "123456789012",
        _ => "sample",
    };
    let sql = if fault == "foreign-sql" {
        "other"
    } else {
        "sample"
    };
    let mut row = json!({"name":format!("projects/{project}/locations/test-{region}/services/{name}"),
        "ingress":"internal","template":{"scaling":{"minInstanceCount":0,"maxInstanceCount":2},
        "containers":[{"resources":{"limits":{"cpu":"1","memory":"2Gi","nvidia.com/gpu":"1"}}}]}});
    if fault == "mixed-disabled" && name == "b" {
        row["template"]["volumes"] = json!([{"emptyDir":{}}]);
    } else if fault != "sql-disabled" {
        row["template"]["volumes"] = json!([{"cloudSqlInstance":{
            "instances":[format!("{sql}:test-{region}:{region}")]}}]);
    }
    if fault == "malformed-sibling" && name == "b" {
        row["template"]["containers"] = json!([]);
    }
    row
}

pub fn issue_rsa(server: &Server, claims: Value) -> String {
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
    use rsa::{RsaPrivateKey, pkcs8::EncodePrivateKey, rand_core::OsRng, traits::PublicKeyParts};

    let key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let signer = RsaKeyPair::from_pkcs8(key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let message = format!(
        "{}.{}",
        encode(json!({"kid":"rsa","alg":"RS256"})),
        encode(claims)
    );
    let mut signature = vec![0; key.size()];
    signer
        .sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            message.as_bytes(),
            &mut signature,
        )
        .unwrap();
    let mut state = server.lock().unwrap();
    state.jwk = json!({"kid":"rsa","alg":"RS256","kty":"RSA","use":"sig",
        "n":URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()), "e":URL_SAFE_NO_PAD.encode(key.e().to_bytes_be())});
    state.jwt = format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature));
    state.jwt.clone()
}

fn built_in_gpu(machine: &str) -> Option<(&'static str, u32)> {
    Some(match machine {
        "g4-standard-48" => ("nvidia-rtx-pro-6000", 1),
        "g2-standard-4" | "g2-standard-8" | "g2-standard-12" | "g2-standard-16"
        | "g2-standard-32" => ("nvidia-l4", 1),
        "g2-standard-24" => ("nvidia-l4", 2),
        "g2-standard-48" => ("nvidia-l4", 4),
        "g2-standard-96" => ("nvidia-l4", 8),
        "a2-highgpu-1g" => ("nvidia-tesla-a100", 1),
        "a2-highgpu-2g" => ("nvidia-tesla-a100", 2),
        "a2-highgpu-4g" => ("nvidia-tesla-a100", 4),
        "a2-highgpu-8g" => ("nvidia-tesla-a100", 8),
        "a3-highgpu-8g" => ("nvidia-h100-80gb", 8),
        _ => return None,
    })
}

fn compute(state: &mut Mock, method: Method, uri: Uri, body: Bytes) -> Response {
    let path = uri.path();
    if method == Method::GET {
        if state.fault == "unavailable" {
            return (StatusCode::SERVICE_UNAVAILABLE, CANARY).into_response();
        }
        return match state.resources.get(path) {
            Some(row) => Json(row.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let mut data = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    state
        .writes
        .push((method.clone(), uri.clone(), data.clone()));
    if method == Method::DELETE {
        if state.fault != "linger" || !path.contains("/disks/") {
            state.resources.remove(path);
        }
        return Json(json!({"status":"PENDING"})).into_response();
    }
    if state.fault == "stock" && !path.ends_with("/reservations") {
        return (StatusCode::SERVICE_UNAVAILABLE,Json(json!({"error":{"message":CANARY,"errors":[{"reason":"ZONE_RESOURCE_POOL_EXHAUSTED"}]}}))).into_response();
    }
    if state.fault == "conflict" {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error":{"message":CANARY,"status":"ALREADY_EXISTS"}})),
        )
            .into_response();
    }
    let resource = if path.starts_with("/v2/") {
        let full = if method == Method::PATCH {
            if data["etag"] != "current" || !state.resources.contains_key(path) {
                return StatusCode::CONFLICT.into_response();
            }
            path.to_owned()
        } else {
            let name = uri.query().unwrap().strip_prefix("serviceId=").unwrap();
            format!("{path}/{name}")
        };
        data["etag"] = json!("current");
        data["name"] = json!(full.trim_start_matches("/v2/"));
        data["terminalCondition"] = json!({"state":"CONDITION_SUCCEEDED"});
        full
    } else {
        let name = data["name"].as_str().unwrap().to_owned();
        let properties = if path.ends_with("/reservations") {
            &data["specificReservation"]["instanceProperties"]
        } else {
            &data
        };
        let machine = properties["machineType"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap();
        let family = machine.split('-').next().unwrap();
        if matches!(family, "g4" | "g2" | "a2" | "a3")
            && properties.get("guestAccelerators").is_some()
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        if let Some(zone) = path.strip_suffix("/instances") {
            let init = &data["disks"][0]["initializeParams"];
            let disk_type = match family {
                "c4a" | "g4" | "a3" => "hyperdisk-balanced",
                "g2" | "a2" | "e2" => "pd-balanced",
                _ => return StatusCode::BAD_REQUEST.into_response(),
            };
            let location = zone.rsplit('/').next().unwrap();
            if init["diskType"] != format!("zones/{location}/diskTypes/{disk_type}") {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let gpu = built_in_gpu(machine);
            let disk = init["diskName"].as_str().unwrap();
            let disk_path = format!("{zone}/disks/{disk}");
            state.resources.insert(
                disk_path.clone(),
                json!({"name":disk,"labels":init["labels"],"sourceImage":init["sourceImage"]}),
            );
            data["disks"] = json!([{"source":disk_path,"boot":true}]);
            if let Some((gpu, count)) = gpu {
                data["guestAccelerators"] = json!([{"acceleratorType":format!("{zone}/acceleratorTypes/{gpu}"),"acceleratorCount":count}]);
            }
            let subnet = &mut data["networkInterfaces"][0]["subnetwork"];
            *subnet = json!(format!("/compute/v1/{}", subnet.as_str().unwrap()));
            data["status"] = json!("RUNNING");
        } else {
            data["status"] = json!("READY");
        }
        format!("{path}/{name}")
    };
    state.resources.insert(resource, data);
    Json(json!({"status":"PENDING"})).into_response()
}
