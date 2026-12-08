//! The MCP door, fake Incus and a loopback Tailscale API.
mod common;

use std::{
    fs,
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use arca::{
    config::NodeConfig,
    handlers::{service_handlers_with_tailscale_api, tailscale_oauth_handlers, tenant_handlers},
    kernel::Kernel,
    service::{self, Service},
};
use arca_api::Scope;
use arca_incus::{FakeIncus, FakeState};
use arca_kernel::{
    canon::{canonical_json, params_digest},
    identity::NodeKey,
};
use arca_mcp::{Caller, Server, TokenStore, version::Mirrors};
use arca_netproject::PROJECT;
use arca_providers::incus::{Family, IncusProvider, TenantProjects};
use arca_reconcile::PluginSet;
use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

const TAG: &str = "tag:arca-workspace";
const CLIENT_ID: &str = "fixture+client";
const CLIENT_SECRET: &str = "fixture secret&value=+";
const ACCESS: &str = "fixture-oauth-access-value";
const KEY: &str = "tskey-auth-fixture-value";
const EXPIRY: &str = "2026-10-30T12:15:00Z";
const SECRET_NAME: &str = "TAILSCALE_AUTHKEY";

struct Request {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

#[derive(Default)]
struct Replies {
    token_error: Option<StatusCode>,
    mint_error: Option<StatusCode>,
    list_error: Option<StatusCode>,
    expires: Option<String>,
    devices: Vec<Value>,
    requests: Vec<Request>,
}

struct Mock {
    url: String,
    state: Arc<Mutex<Replies>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Mock {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(Replies::default()));
        let app = Router::new()
            .fallback(mock_request)
            .with_state(state.clone());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            runtime().block_on(async {
                axum::serve(tokio::net::TcpListener::from_std(listener).unwrap(), app)
                    .with_graceful_shutdown(async {
                        let _ = stopped.await;
                    })
                    .await
                    .unwrap();
            });
        });
        Self {
            url,
            state,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn requests(&self) -> Vec<Request> {
        std::mem::take(&mut self.state.lock().unwrap().requests)
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.thread.take().unwrap().join().unwrap();
    }
}

async fn mock_request(
    State(state): State<Arc<Mutex<Replies>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut state = state.lock().unwrap();
    let path = uri.path();
    state.requests.push(Request {
        method: method.clone(),
        path: path.into(),
        headers,
        body,
    });
    let reply = |error: Option<StatusCode>, data: Value| match error {
        Some(status) => (
            status,
            Json(json!({"message": [CLIENT_SECRET, ACCESS, KEY]})),
        )
            .into_response(),
        None => Json(data).into_response(),
    };
    match (method, path) {
        (Method::POST, "/oauth/token") => reply(state.token_error, json!({"access_token": ACCESS})),
        (Method::POST, "/tailnet/-/keys") => {
            let valid = serde_json::from_slice::<Value>(&state.requests.last().unwrap().body)
                .ok()
                .and_then(|body| body["description"].as_str().map(str::to_owned))
                .is_some_and(|description| {
                    description.len() <= 50
                        && description
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-'))
                });
            if !valid {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let expires = state.expires.as_deref().unwrap_or(EXPIRY);
            reply(
                state.mint_error,
                json!({"id":"fixture-key-id", "key":KEY, "expires":expires}),
            )
        }
        (Method::GET, "/tailnet/-/devices") => {
            reply(state.list_error, json!({"devices":state.devices}))
        }
        (Method::DELETE, path) if path.starts_with("/device/") => {
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

struct Rig {
    server: Arc<Server>,
    kernel: Arc<Mutex<Kernel>>,
    runtime: tokio::runtime::Runtime,
    key: common::SkKey,
    _incus: FakeIncus,
    scratch: common::Scratch,
    now: Arc<AtomicU64>,
}

impl Rig {
    fn new(mock: &Mock) -> Self {
        let scratch = common::Scratch::new("tailscale");
        let incus = FakeIncus::start(
            &scratch.dir,
            FakeState {
                server: json!({}),
                projects: vec![],
                instances: vec![],
                networks: vec![],
                pools: vec![("pool1".into(), json!({}))],
            },
        )
        .unwrap();
        incus.add_profile("default", json!({
            "name":"default", "config":{}, "devices":{"root":{"type":"disk","pool":"pool1","path":"/"}}
        }));
        let cfg: Arc<NodeConfig> = Arc::new(serde_json::from_value(json!({
            "stateDir": scratch.dir, "incus": {"socket": incus.socket()},
            "listen": {"unix": scratch.dir.join("arca.sock")},
            "tokens": {"hashDir": scratch.dir.join("tokens")},
            "kernel": {
                "projects": [PROJECT], "droiddProjects": ["other"], "serviceCidr": "192.0.2.0/24",
                "vmLimits": {"virtualMachines": 4, "cpu": 16, "memory": "64GiB", "disk": "1TiB"},
                "tenants": {
                    "capacity": {"instances": 12, "cpu": 16, "memory": "32GiB", "disk": "200GiB"},
                    "maxTenants": 2,
                    "defaultCaps": {"instances": 2, "containers": 2, "virtualMachines": 1, "cpu": 4, "memory": "8GiB", "disk": "40GiB"},
                    "createRate": {"count": 4, "perSeconds": 3600}
                },
            }
        })).unwrap());
        let key = common::SkKey::from_seed(9);
        let verifier = common::verifier_for(&scratch, &[&key], "tailscale");
        let mut plugins = PluginSet::new();
        plugins.add::<arca_netproject::NetProject>().unwrap();
        plugins.add::<arca_netproject::tenant::Tenant>().unwrap();
        plugins.add::<Service>().unwrap();
        let projects = TenantProjects::new(false);
        let provider_projects = projects.clone();
        let socket = incus.socket().to_owned();
        let secrets = scratch.dir.join("secrets");
        let kernel = Arc::new(Mutex::new(
            Kernel::open_with_tenants(
                &scratch.dir,
                NodeKey::load_or_create(&scratch.dir.join("node.key")).unwrap(),
                plugins,
                verifier,
                common::HOST.into(),
                None,
                move |retained| {
                    let family = Family {
                        projects: vec![PROJECT.into()],
                        scratch: false,
                        droidd_projects: vec!["other".into()],
                        reserved_cidrs: Vec::new(),
                    };
                    Ok(Box::new(
                        IncusProvider::new(socket, family, secrets, retained)
                            .unwrap()
                            .with_tenants(provider_projects),
                    ))
                },
                projects,
                common::NOW,
            )
            .unwrap(),
        ));
        let now = Arc::new(AtomicU64::new(common::NOW));
        let clock: arca::handlers::Clock = {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::Relaxed))
        };
        let dir = scratch.dir.join("tokens");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut server = Server::new(arca_api::verbs(), TokenStore::load(&dir).unwrap())
            .log_to(Arc::new(assert_safe));
        for (verb, handler) in service_handlers_with_tailscale_api(
            kernel.clone(),
            clock.clone(),
            cfg.clone(),
            &mock.url,
        )
        .into_iter()
        .chain(tailscale_oauth_handlers(&kernel, cfg.clone()))
        .chain(tenant_handlers(kernel.clone(), clock, cfg))
        {
            server = server.handle(verb, handler);
        }
        let rig = Self {
            server: Arc::new(server),
            kernel,
            runtime: runtime(),
            key,
            _incus: incus,
            scratch,
            now,
        };
        rig.write_template(
            "vm",
            json!({
                "name":"vm", "kind":"virtual-machine", "image":"images:debian/13",
                "limits":{"cpu":"2", "memory":"4GiB"}, "rootSize":"20GiB", "ports":[22],
                "secrets":[SECRET_NAME]
            }),
        );
        rig.write_template(
            "app",
            json!({
                "name":"app", "kind":"oci", "image":"docker.io/library/app",
                "digest": format!("sha256:{}", "a".repeat(64)), "ports":[8080],
                "secrets":[SECRET_NAME]
            }),
        );
        rig
    }

    fn write_template(&self, name: &str, template: Value) {
        let dir = self.scratch.dir.join("templates");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("{name}.json")), template.to_string()).unwrap();
    }

    fn rpc(&self, caller: &Caller, name: &str, args: Value) -> Value {
        self.try_rpc(caller, name, args).unwrap()
    }

    fn try_rpc(
        &self,
        caller: &Caller,
        name: &str,
        args: Value,
    ) -> Result<Value, arca_mcp::CallError> {
        let request = json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":name,"arguments":args}});
        self.dispatch(caller, request)
    }

    fn dispatch(&self, caller: &Caller, request: Value) -> Result<Value, arca_mcp::CallError> {
        let reply = self
            .runtime
            .block_on(arca_mcp::jsonrpc::dispatch(
                &self.server,
                caller,
                &Mirrors::default(),
                request.to_string().as_bytes(),
            ))?
            .unwrap()
            .body;
        assert_safe(&reply.to_string());
        Ok(reply)
    }

    fn call(&self, name: &str, args: Value) -> Value {
        self.rpc(&caller(Scope::Doctor), name, args)
    }

    fn create(&self, name: &str, tenant: Option<&str>) -> Value {
        let mut args = json!({"name":name, "template":if tenant.is_some() { "vm" } else { "app" }, "start":false});
        if let Some(tenant) = tenant {
            args["tenant"] = json!(tenant);
        }
        answer(self.call("service_create", args))
    }

    fn set_oauth(&self) -> Value {
        answer(self.call(
            "tailscale_oauth_set",
            json!({"clientId":CLIENT_ID,"clientSecret":CLIENT_SECRET}),
        ))
    }

    fn remove(&self, name: &str, tenant: Option<&str>, nonce: char) -> Value {
        let mut args = json!({"name":name});
        let target = match tenant {
            Some(tenant) => {
                args["tenant"] = json!(tenant);
                format!("tenant.{tenant}.{name}")
            }
            None => name.to_owned(),
        };
        let now = self.now.load(Ordering::Relaxed);
        let statement = canonical_json(&json!({
            "host": common::HOST, "action":"delete", "target":target, "paramsDigest":params_digest(&args).unwrap(),
            "issuedAt":arca_runners::time::format_rfc3339(now),
            "expiresAt":arca_runners::time::format_rfc3339(now + 300_000),
            "nonce":nonce.to_string().repeat(64)
        })).unwrap();
        args["approval"] = json!(common::approve_statement(&self.key, &statement));
        answer(self.call("service_remove", args))
    }

    fn secrets(&self, tenant: Option<&str>, name: &str) -> PathBuf {
        self.scratch
            .dir
            .join("secrets")
            .join(service::entry_id(tenant, name))
    }
}

fn caller(scope: Scope) -> Caller {
    Caller {
        token_id: "tester".into(),
        scope,
        tools: None,
        limits: Default::default(),
    }
}

fn answer(reply: Value) -> Value {
    assert_eq!(reply["result"]["isError"], false, "{reply}");
    reply["result"]["structuredContent"].clone()
}

fn refused(reply: Value, code: &str) {
    assert_eq!(reply["error"]["data"]["refusal"], code, "{reply}");
}

fn assert_safe(text: &str) {
    for credential in [CLIENT_SECRET, ACCESS, KEY] {
        assert!(
            !text.contains(credential),
            "a credential escaped its private store"
        );
    }
}

fn assert_private_tree(dir: &Path, expected_key_files: &[PathBuf]) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            assert_private_tree(&entry.path(), expected_key_files);
        } else if kind.is_file() && !expected_key_files.contains(&entry.path()) {
            let bytes = fs::read(entry.path()).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            if entry.path() == dir.join("client.json") && dir.ends_with("_tailscale-oauth") {
                assert!(text.contains(CLIENT_SECRET));
                assert!(!text.contains(KEY) && !text.contains(ACCESS));
            } else {
                assert_safe(&text);
            }
        }
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

fn read_key(dir: &Path) -> PathBuf {
    assert_eq!(mode(dir), 0o700);
    let mut files = fs::read_dir(dir).unwrap();
    let path = files.next().unwrap().unwrap().path();
    assert!(files.next().is_none());
    assert_eq!(mode(&path), 0o600);
    assert!(fs::read_to_string(&path).unwrap() == KEY);
    path
}

fn assert_mint_requests(requests: &[Request], instance: &str) {
    assert_eq!(requests.len(), 2);
    let form = &requests[0];
    assert_eq!(
        (form.method.clone(), form.path.as_str()),
        (Method::POST, "/oauth/token")
    );
    assert_eq!(
        form.headers["content-type"],
        "application/x-www-form-urlencoded"
    );
    assert!(form.body.as_ref() == b"grant_type=client_credentials&client_id=fixture%2Bclient&client_secret=fixture+secret%26value%3D%2B");
    let mint = &requests[1];
    assert_eq!(
        (mint.method.clone(), mint.path.as_str()),
        (Method::POST, "/tailnet/-/keys")
    );
    assert!(mint.headers["authorization"].to_str().unwrap() == format!("Bearer {ACCESS}"));
    assert_eq!(mint.headers["content-type"], "application/json");
    assert_eq!(
        serde_json::from_slice::<Value>(&mint.body).unwrap(),
        json!({
            "capabilities":{"devices":{"create":{
                "reusable":false, "ephemeral":false, "preauthorized":true, "tags":[TAG]
            }}},
            "expirySeconds":900, "description":instance
        })
    );
}

#[test]
fn oauth_is_write_only_private_and_refuses_unsafe_input_or_files() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    let viewer = caller(Scope::Viewer);
    assert_eq!(
        answer(rig.rpc(&viewer, "tailscale_oauth_status", json!({}))),
        json!({"configured":false})
    );
    for (field, invalid) in [
        ("tag", json!("tag:Upper")),
        ("tag", json!("tag:-dash")),
        ("tag", json!(format!("tag:{}", "a".repeat(64)))),
        ("tailnet", json!("a/b")),
        ("tailnet", json!("a?b")),
        ("tailnet", json!("a#b")),
        ("tailnet", json!("a..b")),
        ("tailnet", json!("a b")),
        ("clientId", json!("id with spaces")),
        ("clientSecret", json!("")),
    ] {
        let mut args = json!({"clientId":CLIENT_ID,"clientSecret":CLIENT_SECRET});
        args[field] = invalid;
        let reply = rig.call("tailscale_oauth_set", args);
        assert_eq!(reply["result"]["isError"], true, "{reply}");
    }
    for (verb, args) in [
        (
            "tailscale_oauth_set",
            json!({"clientId":CLIENT_ID,"clientSecret":CLIENT_SECRET}),
        ),
        ("tailscale_oauth_remove", json!({})),
    ] {
        assert!(matches!(rig.try_rpc(&viewer, verb, args),
            Err(arca_mcp::CallError::Forbidden { verb: denied }) if denied == verb));
    }
    assert_eq!(
        rig.set_oauth(),
        json!({"ok":true,"clientIdPrefix":"fixtur...","tag":TAG,"tailnet":"-"})
    );
    let root = rig.scratch.dir.join("secrets");
    let owner = root.join("_tailscale-oauth");
    let file = owner.join("client.json");
    let metadata = rig.scratch.dir.join("tailscale-oauth.json");
    assert_eq!(
        (mode(&root), mode(&owner), mode(&file), mode(&metadata)),
        (0o700, 0o700, 0o600, 0o600)
    );
    let status = json!({"configured":true,"clientIdPrefix":"fixtur...","tag":TAG,"tailnet":"-"});
    assert_eq!(
        answer(rig.rpc(&viewer, "tailscale_oauth_status", json!({}))),
        status
    );
    assert_private_tree(&rig.scratch.dir, &[]);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    refused(
        rig.call("tailscale_oauth_status", json!({})),
        "tailscale_store",
    );
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        answer(rig.call("tailscale_oauth_remove", json!({}))),
        json!({"ok":true,"removed":true})
    );
    assert_eq!(
        answer(rig.call("tailscale_oauth_remove", json!({}))),
        json!({"ok":true,"removed":false})
    );
    assert!(!file.exists() && !metadata.exists());
    let sentinel = rig.scratch.dir.join("sentinel");
    fs::write(&sentinel, "untouched").unwrap();
    fs::remove_dir(&owner).unwrap();
    symlink(&rig.scratch.dir, &owner).unwrap();
    assert_ne!(
        rig.call(
            "tailscale_oauth_set",
            json!({"clientId":CLIENT_ID,"clientSecret":CLIENT_SECRET})
        )["result"]["isError"],
        false
    );
    assert!(!metadata.exists());
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "untouched");
    assert!(mock.requests().is_empty());
}

#[test]
fn node_doctor_mints_into_node_and_tenant_vm_private_stores() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    let tenant = "a".repeat(8);
    let name = "a".repeat(40);
    let mut creator = caller(Scope::Doctor);
    creator.tools = Some(vec!["tenant_create".into()]);
    answer(rig.rpc(&creator, "tenant_create", json!({"id":tenant})));
    rig.create("demo", None);
    rig.create(&name, Some(&tenant));
    refused(
        rig.call("tailscale_key_mint", json!({"name":"demo"})),
        "tailscale_unconfigured",
    );
    refused(
        rig.call("tailscale_key_mint", json!({"name":"absent"})),
        "not_found",
    );
    refused(
        rig.call(
            "tailscale_key_mint",
            json!({"name":"demo","key":"UNDECLARED"}),
        ),
        "refused",
    );
    rig.set_oauth();
    assert!(mock.requests().is_empty());
    let expected = json!({
        "ok":true, "service":"demo", "instance":"demo", "secretKey":SECRET_NAME,
        "keyId":"fixture-key-id", "tag":TAG, "expiresAt":EXPIRY
    });
    assert_eq!(
        answer(rig.call(
            "tailscale_key_mint",
            json!({"name":"demo","key":SECRET_NAME})
        )),
        expected
    );
    assert_mint_requests(&mock.requests(), "demo");

    let mut expected = expected;
    let instance = service::instance_name(Some(&tenant), &name);
    expected["service"] = json!(name);
    expected["instance"] = json!(instance);
    expected["tenant"] = json!(tenant);
    assert_eq!(
        answer(rig.call("tailscale_key_mint", json!({"name":name,"tenant":tenant}))),
        expected
    );
    assert_mint_requests(&mock.requests(), &instance);

    let paths = [
        read_key(&rig.secrets(None, "demo")),
        read_key(&rig.secrets(Some(&tenant), &name)),
    ];
    assert_eq!(mode(&rig.scratch.dir.join("tailscale-minted.json")), 0o600);
    assert_private_tree(&rig.scratch.dir, &paths);
}

#[test]
fn tenant_doctor_cannot_list_or_call_tailscale_key_mint() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    let tenant = "aaaaaaaa";
    let mut creator = caller(Scope::Doctor);
    creator.tools = Some(vec!["tenant_create".into()]);
    answer(rig.rpc(&creator, "tenant_create", json!({"id":tenant})));
    rig.create("demo", Some(tenant));
    rig.set_oauth();

    let mut customer = caller(Scope::Doctor);
    customer.limits.tenant = Some(tenant.into());
    customer.tools = Some(vec!["service_list".into(), "tailscale_key_mint".into()]);
    let reply = rig
        .dispatch(
            &customer,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        )
        .unwrap();
    let names: Vec<_> = reply["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["service_list"]);
    for args in [
        json!({"name":"demo"}),
        json!({"name":"demo","tenant":tenant}),
    ] {
        refused(
            rig.rpc(&customer, "tailscale_key_mint", args),
            "OutsideTokenTenant",
        );
    }
    assert!(mock.requests().is_empty());
    assert!(!rig.secrets(Some(tenant), "demo").exists());
}

#[test]
fn container_mint_accepts_a_direct_env_reference_but_refuses_combined_values_and_exports() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    rig.set_oauth();
    let pattern = format!("{{{{secret:{SECRET_NAME}}}}}");
    for (name, env, exported, refusal) in [
        ("direct", pattern.clone(), false, None),
        (
            "combined",
            format!("prefix-{pattern}"),
            false,
            Some("the template must use the Tailscale key by itself"),
        ),
        (
            "exported",
            pattern.clone(),
            true,
            Some("the template must keep the Tailscale key in this service"),
        ),
    ] {
        let mut template = json!({
            "name":name, "kind":"oci", "image":"docker.io/library/app",
            "digest":format!("sha256:{}", "a".repeat(64)), "ports":[8080],
            "secrets":[SECRET_NAME], "env":{"TS_AUTHKEY":env}
        });
        if exported {
            template["provides"] = json!({"env":{"TS_AUTHKEY":pattern}});
        }
        rig.write_template(name, template);
        answer(rig.call(
            "service_create",
            json!({"name":name,"template":name,"start":false}),
        ));
        let reply = rig.call("tailscale_key_mint", json!({"name":name}));
        if let Some(message) = refusal {
            assert!(reply.to_string().contains(message), "{reply}");
            assert!(mock.requests().is_empty());
            assert!(!rig.secrets(None, name).exists());
        } else {
            assert_eq!(answer(reply)["secretKey"], SECRET_NAME);
            assert_mint_requests(&mock.requests(), name);
            let path = read_key(&rig.secrets(None, name));
            let reference = format!(
                "arca-secret:service-{name}/{}",
                path.file_name().unwrap().to_str().unwrap()
            );
            let kernel = rig.kernel.lock().unwrap();
            let id = service::entry_id(None, name);
            let entry = kernel
                .entries()
                .iter()
                .find(|entry| entry.id.0 == id)
                .unwrap();
            let config: service::ServiceConfig =
                serde_json::from_value(entry.config.clone()).unwrap();
            assert_eq!(config.environment["TS_AUTHKEY"], reference);
            assert_eq!(config.secret_refs[SECRET_NAME], reference);
        }
    }
}

#[test]
fn api_failures_do_not_expose_credentials_or_store_a_key() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    rig.create("demo", None);
    rig.set_oauth();
    for (token, mint) in [
        (Some(StatusCode::UNAUTHORIZED), None),
        (None, Some(StatusCode::FORBIDDEN)),
        (None, Some(StatusCode::INTERNAL_SERVER_ERROR)),
    ] {
        {
            let mut replies = mock.state.lock().unwrap();
            replies.token_error = token;
            replies.mint_error = mint;
        }
        refused(
            rig.call("tailscale_key_mint", json!({"name":"demo"})),
            "tailscale_api",
        );
        assert_eq!(mock.requests().len(), if token.is_some() { 1 } else { 2 });
        assert!(!rig.scratch.dir.join("tailscale-minted.json").exists());
        assert_private_tree(&rig.scratch.dir, &[]);
    }
}

#[test]
fn removal_requires_the_tag_hostname_and_creation_time_in_the_mint_window() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    rig.set_oauth();
    rig.create("demo", None);
    answer(rig.call("tailscale_key_mint", json!({"name":"demo"})));
    mock.requests();
    let inside = "2026-10-30T12:01:00.123456789Z";
    mock.state.lock().unwrap().devices = vec![
        json!({"id":"matching", "hostname":"DEMO", "tags":[TAG], "created":inside}),
        json!({"id":"early-skew", "hostname":"demo", "tags":[TAG], "created":"2026-10-30T12:58:00+01:00"}),
        json!({"id":"late-skew", "hostname":"demo", "tags":[TAG], "created":"2026-10-30T12:17:00Z"}),
        json!({"id":"other-node-early", "hostname":"demo", "tags":[TAG], "created":"2026-10-30T11:57:59.999Z"}),
        json!({"id":"other-node-late", "hostname":"demo", "tags":[TAG], "created":"2026-10-30T12:17:00.001Z"}),
        json!({"id":"missing-time", "hostname":"demo", "tags":[TAG]}),
        json!({"id":"bad-time", "hostname":"demo", "tags":[TAG], "created":"2026-10-32T12:01:00Z"}),
        json!({"id":"wrong-type", "hostname":"demo", "tags":[TAG], "created":common::NOW}),
        json!({"id":"untagged", "hostname":"demo", "tags":null, "created":inside}),
        json!({"id":"other-tag", "hostname":"demo", "tags":[format!("{TAG}-other")], "created":inside}),
        json!({"id":"other-host", "hostname":"other", "name":"demo.invalid", "tags":[TAG], "created":inside}),
        json!({"id":"missing-host", "name":"demo.invalid", "tags":[TAG], "created":inside}),
    ];
    let reply = rig.remove("demo", None, 'a');
    let paths = mock
        .requests()
        .into_iter()
        .map(|request| (request.method, request.path))
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            (Method::POST, "/oauth/token".into()),
            (Method::GET, "/tailnet/-/devices".into()),
            (Method::DELETE, "/device/matching".into()),
            (Method::DELETE, "/device/early-skew".into()),
            (Method::DELETE, "/device/late-skew".into()),
        ]
    );
    assert_eq!(
        reply,
        json!({"removed":true, "tailscaleCleanup":{"deleted":3, "complete":true}})
    );
    assert!(!rig.secrets(None, "demo").exists());
    assert_ledger_empty(&rig);
}

#[test]
fn removal_uses_the_last_sixteen_mint_windows_for_the_same_service() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    rig.set_oauth();
    rig.create("demo", None);
    rig.create("other", None);
    let window_start = |mint: u64| common::NOW + mint * 3_600_000;
    for mint in 0..18 {
        let now = window_start(mint);
        rig.now.store(now, Ordering::Relaxed);
        mock.state.lock().unwrap().expires =
            Some(arca_runners::time::format_rfc3339(now + 900_000));
        let name = if mint < 17 { "demo" } else { "other" };
        answer(rig.call("tailscale_key_mint", json!({"name":name})));
    }
    mock.requests();
    let records = ledger(&rig);
    let windows = records["service-demo"]["windows"].as_array().unwrap();
    assert_eq!(windows.len(), 16);
    assert_eq!(
        windows[0],
        json!({"mintedAt":window_start(1), "expiresAt":window_start(1) + 900_000})
    );
    assert_eq!(windows[15]["mintedAt"], window_start(16));
    mock.state.lock().unwrap().devices = [
        ("evicted", 0),
        ("earlier", 1),
        ("latest", 16),
        ("other-service", 17),
    ]
    .into_iter()
    .map(|(id, mint)| {
        json!({"id":id,"hostname":"demo","tags":[TAG],
            "created":arca_runners::time::format_rfc3339(window_start(mint) + 60_000)
        })
    })
    .collect();
    assert_eq!(
        rig.remove("demo", None, 'a'),
        json!({"removed":true,"tailscaleCleanup":{"deleted":2,"complete":true}})
    );
    let deleted: Vec<_> = mock
        .requests()
        .into_iter()
        .filter(|request| request.method == Method::DELETE)
        .map(|request| request.path)
        .collect();
    assert_eq!(deleted, ["/device/earlier", "/device/latest"]);
    assert_eq!(
        ledger(&rig),
        json!({"service-other":records["service-other"]})
    );
}

#[test]
fn removal_skips_cleanup_when_the_default_tailnet_client_changes() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    rig.set_oauth();
    rig.create("demo", None);
    answer(rig.call("tailscale_key_mint", json!({"name":"demo"})));
    mock.requests();
    answer(rig.call(
        "tailscale_oauth_set",
        json!({"clientId":"fixture-client-b","clientSecret":CLIENT_SECRET,"tailnet":"-"}),
    ));
    let result = rig.remove("demo", None, 'a');
    assert!(mock.requests().is_empty());
    assert_eq!(
        result,
        json!({"removed":true,"tailscaleCleanup":{"deleted":0,"complete":false}})
    );
    assert_ledger_empty(&rig);
}

#[test]
fn removal_skips_legacy_records_without_mint_windows() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    rig.set_oauth();
    rig.create("demo", None);
    answer(rig.call("tailscale_key_mint", json!({"name":"demo"})));
    mock.requests();
    let mut records = ledger(&rig);
    records["service-demo"]
        .as_object_mut()
        .unwrap()
        .remove("windows");
    fs::write(
        rig.scratch.dir.join("tailscale-minted.json"),
        records.to_string(),
    )
    .unwrap();
    assert_eq!(
        rig.remove("demo", None, 'a'),
        json!({"removed":true, "tailscaleCleanup":{"deleted":0,"complete":false}})
    );
    assert!(mock.requests().is_empty());
    assert_ledger_empty(&rig);
}

#[test]
fn a_tailscale_api_error_does_not_fail_removal_and_the_record_is_forgotten() {
    let mock = Mock::start();
    let rig = Rig::new(&mock);
    rig.set_oauth();
    rig.create("demo", None);
    answer(rig.call("tailscale_key_mint", json!({"name":"demo"})));
    mock.requests();
    mock.state.lock().unwrap().list_error = Some(StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        rig.remove("demo", None, 'a'),
        json!({"removed":true, "tailscaleCleanup":{"deleted":0, "complete":false}})
    );
    assert_eq!(mock.requests().len(), 2);
    assert_ledger_empty(&rig);
    rig.create("demo", None);
    assert_eq!(rig.remove("demo", None, 'b'), json!({"removed":true}));
    assert!(mock.requests().is_empty());
}

fn assert_ledger_empty(rig: &Rig) {
    assert_eq!(ledger(rig), json!({}));
}

fn ledger(rig: &Rig) -> Value {
    serde_json::from_slice(&fs::read(rig.scratch.dir.join("tailscale-minted.json")).unwrap())
        .unwrap()
}
