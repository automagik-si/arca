//! Two served kernels with separate desired stores and fake Incus instances, linked through real MCP sockets.

mod common;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use arca::config::LinkedHost;
use arca::handlers::{action_statement, now_ms};
use arca::linked::{self, RelayError};
use arca_incus::{FakeIncus, FakeState};
use common::{NAMESPACE, Scratch, SkKey, approval_of};
use serde_json::{Value, json};
use webauthn::{Assert, SoftPasskey, passkey_approval};

struct Node {
    scratch: Scratch,
    fake: Arc<FakeIncus>,
    admin: LinkedHost,
    viewer: LinkedHost,
    child: Option<Child>,
}

impl Node {
    fn new(name: &str) -> Self {
        let scratch = Scratch::new(name);
        let fake = FakeIncus::start(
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
        let gateway = format!("{}/24", Ipv4Addr::new(192, 0, 2, 1));
        fake.add_network(
            "default",
            json!({
                "name": arca_netproject::BRIDGE, "type": "bridge", "managed": true,
                "config": {"ipv4.address": gateway, (common::MARK): "net-arcak-svc"},
            }),
        );
        fake.add_profile(
            "default",
            json!({
                "name": "default", "config": {},
                "devices": {"root": {"type": "disk", "pool": "pool1", "path": "/"}},
            }),
        );
        fs::create_dir(scratch.path("tokens")).unwrap();
        fs::set_permissions(scratch.path("tokens"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(scratch.path("templates")).unwrap();

        let host = |token: &str| LinkedHost {
            name: name.into(),
            socket: scratch.path("arca.sock"),
            token_file: scratch.path(token),
            incus_socket: None,
            ceph: None,
        };
        let admin = host("operator.secret");
        let viewer = host("reader.secret");
        let node = Self {
            scratch,
            fake: Arc::new(fake),
            admin,
            viewer,
            child: None,
        };
        node.mint("operator", "operator", &node.admin.token_file, None);
        node.mint("reader", "viewer", &node.viewer.token_file, None);
        node.mint(
            "relay",
            "doctor",
            &node.relay_token(),
            Some("arca_status,service_status,group_status,service_update,action_propose"),
        );
        node
    }

    fn mint(&self, id: &str, scope: &str, token: &Path, tools: Option<&str>) {
        self.mint_with(id, scope, token, tools, &[]);
    }

    fn mint_with(&self, id: &str, scope: &str, token: &Path, tools: Option<&str>, extra: &[&str]) {
        let mut cmd = arca();
        cmd.args(["token", "mint", "--scope", scope, "--id", id, "--hash-dir"])
            .arg(self.scratch.path("tokens"))
            .arg("--out")
            .arg(token);
        if let Some(tools) = tools {
            cmd.args(["--tools", tools]);
        }
        let output = cmd.args(extra).output().unwrap();
        assert!(
            output.status.success(),
            "token mint: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn relay_token(&self) -> PathBuf {
        self.scratch.path("relay.secret")
    }

    fn template_on_port(&self, name: &str, health: bool, port: u16) {
        let mut template = json!({
            "name": name, "kind": "system", "image": "images:debian/13",
            "ports": [port], "autostart": true,
        });
        if health {
            template["health"] = json!({"port": port});
        }
        fs::write(
            self.scratch.path(&format!("templates/{name}.json")),
            template.to_string(),
        )
        .unwrap();
    }

    fn configure(&self, peer: &Self, ssh: &SkKey, passkey: &SoftPasskey) {
        let cidr = format!("{}/24", Ipv4Addr::new(192, 0, 2, 0));
        let cfg = json!({
            "stateDir": self.scratch.dir,
            "approvalHost": self.admin.name,
            "incus": {"socket": self.fake.socket()},
            "listen": {"unix": self.admin.socket},
            "tokens": {"hashDir": self.scratch.path("tokens")},
            "kernel": {
                "projects": [common::PROJECT], "scratch": true, "droiddProjects": ["droid"], "serviceCidr": cidr,
                "tenants": {
                    "capacity": {"instances": 40, "cpu": 64, "memory": "128GiB", "disk": "2TiB"},
                    "maxTenants": 6,
                    "defaultCaps": {"instances": 4, "containers": 4, "virtualMachines": 0, "cpu": 8, "memory": "16GiB", "disk": "100GiB"},
                    "createRate": {"count": 20, "perSeconds": 3600}
                }
            },
            "approval": {
                "peerKeys": {"from": "page.example.com", "origins": [&passkey.origin]},
                "linkedHosts": [{
                "name": format!("relay-{}", peer.admin.name),
                "socket": peer.admin.socket, "tokenFile": peer.relay_token(),
            }]},
        });
        self.write_private("node.json", &cfg.to_string());
        self.write_private("owner-signers", &format!("{}\n", ssh.line(NAMESPACE)));
        self.write_private(
            "fixture-passkeys",
            &format!("{}\n", passkey.line(NAMESPACE)),
        );
    }

    fn write_private(&self, name: &str, value: &str) {
        let path = self.scratch.path(name);
        fs::write(&path, value).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn loopback_services(&self) {
        let mut cfg: Value =
            serde_json::from_slice(&fs::read(self.scratch.path("node.json")).unwrap()).unwrap();
        cfg["kernel"]["serviceCidr"] = json!(format!("{}/24", Ipv4Addr::new(127, 0, 0, 0)));
        self.write_private("node.json", &cfg.to_string());
    }

    fn add_link(&self, host: &LinkedHost) {
        let mut cfg: Value =
            serde_json::from_slice(&fs::read(self.scratch.path("node.json")).unwrap()).unwrap();
        cfg["approval"]["linkedHosts"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": host.name, "socket": host.socket, "tokenFile": host.token_file}));
        self.write_private("node.json", &cfg.to_string());
    }

    fn start(&mut self) {
        let stderr = fs::File::create(self.scratch.path("stderr")).unwrap();
        let child = arca()
            .args(["serve", "--config"])
            .arg(self.scratch.path("node.json"))
            .env(
                "ARCA_TEST_OWNER_SIGNERS",
                self.scratch.path("owner-signers"),
            )
            .env(
                "ARCA_TEST_OWNER_PASSKEYS",
                self.scratch.path("fixture-passkeys"),
            )
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let child = self.child.insert(child);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if UnixStream::connect(&self.admin.socket).is_ok() {
                break;
            }
            assert!(
                child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "kernel did not start: {}",
                fs::read_to_string(self.scratch.path("stderr")).unwrap(),
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            child.kill().unwrap();
            child.wait().unwrap();
            let _ = fs::remove_file(&self.admin.socket);
        }
    }

    fn propose(&self, action: &str, args: Value) -> Value {
        linked::call(
            &self.admin,
            "action_propose",
            json!({"action": action, "args": args}),
        )
        .unwrap()
    }

    fn approve(&self, card: &Value, key: &SoftPasskey) -> Result<Value, RelayError> {
        let statement = statement(&self.admin.name, card);
        let proof = key.assert(&Assert::over(NAMESPACE, statement.as_bytes()));
        linked::call(
            &self.admin,
            "action_approve",
            json!({
                "plan": card["id"], "approval": passkey_approval(&statement, &proof),
            }),
        )
    }

    fn read(&self, verb: &str, args: Value) -> Value {
        linked::call(&self.viewer, verb, args).unwrap()
    }

    fn create_service(&self, name: &str, template: &str, tenant: &Value) -> Value {
        linked::call(
            &self.admin,
            "service_create",
            json!({"name": name, "template": template, "tenant": tenant}),
        )
        .unwrap()
    }

    fn desired(&self) -> Value {
        serde_json::from_slice(&fs::read(self.scratch.path("desired.json")).unwrap()).unwrap()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

fn arca() -> Command {
    Command::new(env!("CARGO_BIN_EXE_arca"))
}

fn statement(host: &str, card: &Value) -> String {
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).unwrap();
    action_statement(
        host,
        card["id"].as_str().unwrap(),
        card["action"].as_str().unwrap(),
        card["argsDigest"].as_str().unwrap(),
        now_ms(),
        &format!("{:032x}", u128::from_be_bytes(nonce)),
    )
    .unwrap()
}

fn refused(result: Result<Value, RelayError>, code: &str, why: &str) {
    match result.unwrap_err() {
        RelayError::Refused { code: got, message } => {
            assert_eq!(got, code, "{message}");
            assert!(message.contains(why), "{message}");
        }
        other => panic!("expected {code}, got {other:?}"),
    }
}

fn assert_group_entry(node: &Node, tenant: &Value, present: bool) {
    let id = format!("t-{}-group-web", tenant.as_str().unwrap());
    let desired = node.desired();
    let entries = desired["current"]["document"]["entries"]
        .as_array()
        .unwrap();
    assert_eq!(
        entries
            .iter()
            .any(|entry| entry["id"] == id && entry["plugin"] == "arca.group"),
        present
    );
}

#[test]
fn two_kernels_form_only_with_matching_records_and_keep_membership_local() {
    let ssh = SkKey::from_seed(1);
    let passkey = SoftPasskey::from_seed(2);
    let mut a = Node::new("node-a");
    let mut b = Node::new("node-b");
    a.configure(&b, &ssh, &passkey);
    b.configure(&a, &ssh, &passkey);
    // Use loopback services with a closed ephemeral port so the declared health probe returns
    // immediate ECONNREFUSED (`healthy: false`) instead of waiting 2s per call against TEST-NET-1.
    a.loopback_services();
    b.loopback_services();
    let closed_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    a.template_on_port("app", true, closed_port);
    a.template_on_port("plain", false, closed_port);
    b.template_on_port("app", true, closed_port);
    b.template_on_port("other", true, closed_port);
    a.start();
    b.start();

    let node_a = a.read("arca_status", json!({}))["node"].clone();
    let node_b = b.read("arca_status", json!({}))["node"].clone();
    let tenant_a = a
        .approve(&a.propose("tenant_create", json!({})), &passkey)
        .unwrap()["result"]["id"]
        .clone();
    let tenant_b = b
        .approve(&b.propose("tenant_create", json!({})), &passkey)
        .unwrap()["result"]["id"]
        .clone();
    assert_ne!(tenant_a, tenant_b);
    let mut args = json!({
        "name": "web", "mode": "active", "coordinator": node_a, "tenant": tenant_a,
        "members": [
            {"node": node_a, "service": "web", "tenant": tenant_a},
            {"node": node_b, "service": "web", "tenant": tenant_b},
        ],
    });
    let propose = |args: &Value| {
        linked::call(
            &a.admin,
            "action_propose",
            json!({"action": "group_create", "args": args}),
        )
    };
    refused(propose(&args), "GroupDegraded", "does not exist");
    refused(
        linked::call(&a.admin, "group_create", args.clone()),
        "NotApproved",
        "approved proposal",
    );

    a.create_service("plain", "plain", &tenant_a);
    let mut no_health = args.clone();
    no_health["members"][0]["service"] = json!("plain");
    refused(propose(&no_health), "GroupDegraded", "no declared health");

    a.create_service("web", "app", &tenant_a);
    b.create_service("other", "other", &tenant_b);
    b.create_service("web", "app", &tenant_b);
    let mut mismatched_template = args.clone();
    mismatched_template["members"][1]["service"] = json!("other");
    let card = propose(&mismatched_template).unwrap();
    refused(
        a.approve(&card, &passkey),
        "GroupDegraded",
        "different template",
    );
    assert_group_entry(&a, &tenant_a, false);

    let a_service = a.read("service_status", json!({"name": "web", "tenant": tenant_a}));
    assert!(a_service["uuid"].is_string());
    let tenant = tenant_a.as_str().unwrap();
    let project = arca_kernel::ownership::tenant_project(tenant, true);
    let instance = format!("web-{tenant}");
    a.fake.add_snapshot(&project, &instance, "backup");
    refused(
        propose(&args),
        "GroupDegraded",
        "holds an instance snapshot",
    );
    a.fake.lose_snapshot(&project, &instance, "backup");

    let card = propose(&args).unwrap();
    let statement = statement(&a.admin.name, &card);
    let ssh_approval = approval_of(&statement, &ssh.sign(NAMESPACE, statement.as_bytes()));
    refused(
        linked::call(
            &a.admin,
            "action_approve",
            json!({"plan": card["id"], "approval": ssh_approval}),
        ),
        "Malformed",
        "passkey proof",
    );
    let created_a = a.approve(&card, &passkey).unwrap();
    let id = card["args"]["id"].clone();
    assert_eq!(created_a["result"]["id"], id);
    assert_group_entry(&a, &tenant_a, true);
    assert_group_entry(&b, &tenant_b, false);
    let before = a.desired();
    refused(
        linked::call(
            &a.admin,
            "action_propose",
            json!({
                "action": "tenant_remove", "args": {"id": tenant_a},
            }),
        ),
        "refused",
        "group_remove first",
    );
    assert_eq!(a.desired(), before);
    let status_args_a = json!({"name": "web", "tenant": tenant_a});
    let status_args_b = json!({"name": "web", "tenant": tenant_b});
    let initial = a.read("group_status", status_args_a.clone());
    assert_eq!(initial["formed"], false);
    assert!(
        initial["members"]
            .as_array()
            .unwrap()
            .iter()
            .all(|member| member["reachable"] == true)
    );
    let local = a.read(
        "group_status",
        json!({"name": "web", "tenant": tenant_a, "local": true}),
    );
    assert!(local.get("formed").is_none());
    assert_eq!(local["members"].as_array().unwrap().len(), 1);
    assert_eq!(local["members"][0]["node"], node_a);
    assert_eq!(local["members"][0]["state"], "running");
    assert_eq!(local["members"][0]["healthy"], false);

    args["id"] = id;
    args["tenant"] = tenant_b.clone();
    args["coordinator"] = node_b.clone();
    let relay_proposal = |args: &Value| {
        linked::call(
            &a.admin,
            "action_propose",
            json!({"node": "relay-node-b", "action": "group_create", "args": args}),
        )
        .unwrap()
    };
    let card_b = relay_proposal(&args);
    assert_eq!(card_b["linkedNode"], "relay-node-b");
    b.approve(&card_b, &passkey).unwrap();
    let mismatched = b.read("group_status", status_args_b.clone());
    assert_eq!(mismatched["formed"], false);
    assert_ne!(mismatched["digest"], initial["digest"]);

    args["coordinator"] = node_a;
    args["members"].as_array_mut().unwrap().reverse();
    b.approve(&relay_proposal(&args), &passkey).unwrap();
    let formed = a.read("group_status", status_args_a.clone());
    assert_eq!(formed["formed"], true);
    assert_eq!(
        formed["digest"],
        b.read("group_status", status_args_b.clone())["digest"]
    );
    assert_group_entry(&b, &tenant_b, true);
    let record = b.desired()["current"]["document"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["plugin"] == "arca.group")
        .unwrap()
        .clone();
    assert_eq!(record["config"]["generation"], 2);

    let secret = fs::read_to_string(b.relay_token()).unwrap();
    fs::set_permissions(b.relay_token(), fs::Permissions::from_mode(0o600)).unwrap();
    b.write_private("relay.secret", "unrecognized");
    refused(
        linked::call(&a.viewer, "group_status", status_args_a.clone()),
        "LinkToken",
        "does not accept",
    );
    a.read(
        "group_status",
        json!({"name": "web", "tenant": tenant_a, "local": true}),
    );
    b.write_private("relay.secret", &secret);
    assert_eq!(
        a.read("group_status", status_args_a.clone())["formed"],
        true
    );

    for (id, token_args, code) in [
        (
            "tenant",
            vec!["--tenant", tenant_a.as_str().unwrap()],
            "OutsideTokenTenant",
        ),
        ("limited", vec!["--services", "web"], "OutsideTokenServices"),
    ] {
        let token = b.scratch.path(&format!("{id}.secret"));
        b.mint_with(id, "doctor", &token, None, &token_args);
        b.stop();
        b.start();
        b.write_private("relay.secret", &fs::read_to_string(token).unwrap());
        let relay = LinkedHost {
            token_file: b.relay_token(),
            ..b.admin.clone()
        };
        refused(
            linked::call(
                &relay,
                "group_status",
                json!({
                    "name": "web", "tenant": tenant_b, "local": true,
                }),
            ),
            code,
            "",
        );
        refused(
            linked::call(&a.viewer, "group_status", status_args_a.clone()),
            "LinkToken",
            "does not accept",
        );
        b.write_private("relay.secret", &secret);
        assert_eq!(
            a.read("group_status", status_args_a.clone())["formed"],
            true
        );
    }

    b.stop();
    let offline = a.read("group_status", status_args_a.clone());
    assert_eq!(offline["formed"], false);
    let peer = offline["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|member| member["node"] == node_b)
        .unwrap();
    assert_eq!(peer["reachable"], false);
    assert!(peer["healthy"].is_null());
    b.start();
    assert_eq!(
        a.read("group_status", status_args_a.clone())["formed"],
        true
    );

    let remove = a.propose("group_remove", status_args_a.clone());
    let before_requests = a.fake.requests().len();
    a.approve(&remove, &passkey).unwrap();
    assert_group_entry(&a, &tenant_a, false);
    assert_group_entry(&b, &tenant_b, true);
    assert!(
        a.fake.requests()[before_requests..]
            .iter()
            .all(|request| request.method == "GET")
    );
    let after = a.read("service_status", json!({"name": "web", "tenant": tenant_a}));
    assert_eq!(a_service["uuid"], after["uuid"]);
    assert_eq!(after["state"], "running");
    refused(
        linked::call(&a.viewer, "group_status", status_args_a),
        "GroupNotFormed",
        "no group record",
    );
    assert_eq!(b.read("group_status", status_args_b)["formed"], false);
}

#[test]
fn approvals_only_link_does_not_hide_an_offline_group_peer() {
    let ssh = SkKey::from_seed(1);
    let passkey = SoftPasskey::from_seed(2);
    let mut a = Node::new("node-a");
    let mut b = Node::new("node-b");
    a.configure(&b, &ssh, &passkey);
    b.configure(&a, &ssh, &passkey);
    let approvals_only = LinkedHost {
        name: "approvals-only".into(),
        token_file: a.scratch.path("approvals-only.secret"),
        ..a.viewer.clone()
    };
    a.mint(
        "approvals-only",
        "viewer",
        &approvals_only.token_file,
        Some("owner_approval_list"),
    );
    a.add_link(&approvals_only);
    a.loopback_services();
    b.loopback_services();
    let closed_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    a.template_on_port("app", true, closed_port);
    b.template_on_port("app", true, closed_port);
    a.start();
    b.start();
    assert_eq!(
        linked::admits(&approvals_only, "owner_approval_list"),
        Some(true)
    );
    assert_eq!(
        linked::call(&approvals_only, "arca_status", json!({})),
        Err(RelayError::Scope)
    );

    let node_a = a.read("arca_status", json!({}))["node"].clone();
    let node_b = b.read("arca_status", json!({}))["node"].clone();
    let create_tenant = |node: &Node| {
        node.approve(&node.propose("tenant_create", json!({})), &passkey)
            .unwrap()["result"]["id"]
            .clone()
    };
    let tenant_a = create_tenant(&a);
    let tenant_b = create_tenant(&b);
    a.create_service("web", "app", &tenant_a);
    b.create_service("web", "app", &tenant_b);
    let mut args = json!({
        "name": "web", "mode": "active", "coordinator": node_a, "tenant": tenant_a,
        "members": [
            {"node": node_a, "service": "web", "tenant": tenant_a},
            {"node": node_b, "service": "web", "tenant": tenant_b},
        ],
    });
    let card = a.propose("group_create", args.clone());
    a.approve(&card, &passkey).unwrap();
    args["id"] = card["args"]["id"].clone();
    args["tenant"] = tenant_b;
    b.approve(&b.propose("group_create", args), &passkey)
        .unwrap();
    let status_args = json!({"name": "web", "tenant": tenant_a});
    assert_eq!(a.read("group_status", status_args.clone())["formed"], true);

    let assert_peer_offline = |node: &Node| {
        let offline = node.read("group_status", status_args.clone());
        assert_eq!(offline["formed"], false);
        let peer = offline["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|member| member["node"] == node_b)
            .unwrap();
        assert_eq!(peer["reachable"], false);
        assert_eq!(peer.get("healthy"), Some(&Value::Null));
    };
    b.stop();
    for _ in 0..3 {
        assert_peer_offline(&a);
    }
    a.stop();
    a.start();
    assert_peer_offline(&a);

    a.stop();
    let raw_config = fs::read_to_string(a.scratch.path("node.json")).unwrap();
    let mut config: Value = serde_json::from_str(&raw_config).unwrap();
    config["approval"]["linkedHosts"]
        .as_array_mut()
        .unwrap()
        .retain(|link| link["name"] == "approvals-only");
    a.write_private("node.json", &config.to_string());
    a.start();
    assert_peer_offline(&a);
    a.stop();
    a.write_private("node.json", &raw_config);
    a.start();

    let valid_token = fs::read_to_string(b.relay_token()).unwrap();
    let rejected_token = fs::read_to_string(&a.viewer.token_file).unwrap();
    fs::set_permissions(b.relay_token(), fs::Permissions::from_mode(0o600)).unwrap();
    let assert_peer_token_rejected = |node: &Node| {
        refused(
            linked::call(&node.viewer, "group_status", status_args.clone()),
            "LinkToken",
            "does not accept",
        );
    };
    b.start();
    b.write_private("relay.secret", &rejected_token);
    assert_peer_token_rejected(&a);
    b.write_private("relay.secret", &valid_token);

    a.stop();
    a.add_link(&LinkedHost {
        name: "offline".into(),
        socket: a.scratch.path("offline.sock"),
        ..approvals_only
    });
    a.start();
    assert_eq!(a.read("group_status", status_args.clone())["formed"], true);
    b.write_private("relay.secret", &rejected_token);
    for _ in 0..2 {
        assert_peer_token_rejected(&a);
    }
}

const OLD: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEW: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

type ProbeHook = Box<dyn FnMut(usize) -> bool + Send>;

/// A member's health endpoint. Its port is held on 127.0.0.1 until the service exists; it then answers on the service's
/// own loopback address, where the kernel's probe looks, and counts the rebuilds of that tenant's instance.
struct Health {
    fake: Arc<FakeIncus>,
    port: u16,
    _reserved: TcpListener,
    hook: Arc<std::sync::Mutex<ProbeHook>>,
    stop: Arc<AtomicBool>,
    worker: Option<(Ipv4Addr, thread::JoinHandle<()>)>,
}

impl Health {
    fn start(fake: Arc<FakeIncus>) -> Self {
        let reserved = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        Self {
            fake,
            port: reserved.local_addr().unwrap().port(),
            _reserved: reserved,
            hook: Arc::new(std::sync::Mutex::new(Box::new(|_| true))),
            stop: Arc::new(AtomicBool::new(false)),
            worker: None,
        }
    }

    /// Answers for the service `created` in `tenant`; returns the project and instance whose rebuilds it counts.
    fn watch(&mut self, tenant: &Value, created: &Value) -> (String, String) {
        let tenant = tenant.as_str().unwrap();
        let (project, instance) = (
            arca_kernel::ownership::tenant_project(tenant, true),
            format!("web-{tenant}"),
        );
        let address: Ipv4Addr = created["ipv4"].as_str().unwrap().parse().unwrap();
        assert!(address.is_loopback(), "{created}");
        let listener = TcpListener::bind((address, self.port)).unwrap();
        let worker = thread::spawn({
            let (fake, stop, hook) = (self.fake.clone(), self.stop.clone(), self.hook.clone());
            let (project, instance) = (project.clone(), instance.clone());
            move || {
                for socket in listener.incoming() {
                    let mut socket = socket.unwrap();
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut header = BufReader::new(&mut socket);
                    let mut line = String::new();
                    while header.read_line(&mut line).is_ok_and(|n| n > 2) {
                        line.clear();
                    }
                    let rebuilds = fake.rebuilds(&project, &instance).len();
                    let status = if hook.lock().unwrap()(rebuilds) {
                        "200 OK"
                    } else {
                        "503 Unavailable"
                    };
                    let _ = write!(socket, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });
        self.worker = Some((address, worker));
        (project, instance)
    }

    fn react(&self, hook: impl FnMut(usize) -> bool + Send + 'static) {
        *self.hook.lock().unwrap() = Box::new(hook);
    }

    fn pause_on_rebuild(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered, seen) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let mut entered = Some(entered);
        self.react(move |rebuilds| {
            if rebuilds == 1
                && let Some(entered) = entered.take()
            {
                let _ = entered.send(());
                let _ = resume.recv_timeout(Duration::from_secs(20));
            }
            true
        });
        (seen, release)
    }
}

impl Drop for Health {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some((address, worker)) = self.worker.take() {
            let _ = TcpStream::connect((address, self.port));
            worker.join().unwrap();
        }
    }
}

struct RolloutRig {
    a: Node,
    b: Node,
    node_a: Value,
    node_b: Value,
    tenant_a: Value,
    tenant_b: Value,
    target_a: (String, String),
    target_b: (String, String),
    health_a: Health,
    health_b: Health,
}

impl RolloutRig {
    fn start() -> Self {
        let ssh = SkKey::from_seed(1);
        let passkey = SoftPasskey::from_seed(2);
        let mut a = Node::new("node-a");
        let mut b = Node::new("node-b");
        let mut health_a = Health::start(a.fake.clone());
        let mut health_b = Health::start(b.fake.clone());
        a.configure(&b, &ssh, &passkey);
        b.configure(&a, &ssh, &passkey);
        let mut tenants = Vec::new();
        let mut targets = Vec::new();
        for (node, health) in [(&mut a, &mut health_a), (&mut b, &mut health_b)] {
            // Tenant services take addresses from the service CIDR. A loopback one lets the kernel's probe reach the rig.
            node.loopback_services();
            fs::write(
                node.scratch.path("templates/app.json"),
                json!({
                    "name": "app", "kind": "oci", "image": "registry.example.com/app",
                    "digest": OLD, "ports": [health.port], "autostart": true,
                    "health": {"port": health.port, "httpPath": "/health"},
                })
                .to_string(),
            )
            .unwrap();
            node.start();
            let tenant = node
                .approve(&node.propose("tenant_create", json!({})), &passkey)
                .unwrap()["result"]["id"]
                .clone();
            let created = node.create_service("web", "app", &tenant);
            targets.push(health.watch(&tenant, &created));
            tenants.push(tenant);
        }
        let [tenant_a, tenant_b] = <[Value; 2]>::try_from(tenants).unwrap();
        let [target_a, target_b] = <[(String, String); 2]>::try_from(targets).unwrap();
        let node_a = a.read("arca_status", json!({}))["node"].clone();
        let node_b = b.read("arca_status", json!({}))["node"].clone();
        let mut args = json!({
            "name": "web", "mode": "active", "coordinator": node_a, "tenant": tenant_a,
            "members": [
                {"node": node_a, "service": "web", "tenant": tenant_a},
                {"node": node_b, "service": "web", "tenant": tenant_b},
            ],
            "rollout": {"order": [node_a, node_b], "settleSeconds": 0},
        });
        let card = a.propose("group_create", args.clone());
        a.approve(&card, &passkey).unwrap();
        args["id"] = card["args"]["id"].clone();
        args["tenant"] = tenant_b.clone();
        b.approve(&b.propose("group_create", args), &passkey)
            .unwrap();
        assert!(
            a.read("group_status", json!({"name": "web", "tenant": tenant_a}))["members"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["healthy"] == true)
        );
        Self {
            a,
            b,
            node_a,
            node_b,
            tenant_a,
            tenant_b,
            target_a,
            target_b,
            health_a,
            health_b,
        }
    }

    fn update(&self) -> Result<Value, RelayError> {
        update_group(&self.a.admin, &self.tenant_a, 1)
    }

    /// The coordinator's own view of the group: its local member and its rollout.
    fn local_status(&self) -> Value {
        self.a.read(
            "group_status",
            json!({"name": "web", "tenant": self.tenant_a, "local": true}),
        )
    }

    fn outcomes(&self, state: &str, first: &str, second: &str) {
        let status = self.local_status();
        let rollout = &status["rollout"];
        assert_eq!(rollout["state"], state, "{rollout}");
        assert_eq!(rollout["members"][0]["node"], self.node_a);
        assert_eq!(rollout["members"][1]["node"], self.node_b);
        assert_eq!(rollout["members"][0]["outcome"], first);
        assert_eq!(rollout["members"][1]["outcome"], second);
        if state == "halt" {
            assert_eq!(rollout["alert"], "GroupUpdateHalted");
        }
    }

    fn journal(&self) -> Vec<Value> {
        fs::read_to_string(self.a.scratch.path("group-rollouts.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn assert_builds(&self, a: usize, b: usize) {
        let (project, instance) = &self.target_a;
        assert_eq!(self.a.fake.rebuilds(project, instance).len(), a);
        let (project, instance) = &self.target_b;
        assert_eq!(self.b.fake.rebuilds(project, instance).len(), b);
    }
}

fn update_group(host: &LinkedHost, tenant: &Value, timeout: u64) -> Result<Value, RelayError> {
    linked::call_within(
        host,
        "group_update",
        json!({
            "name": "web", "digest": NEW, "timeoutSeconds": timeout, "tenant": tenant,
        }),
        Duration::from_secs(30),
    )
}

#[test]
fn first_member_health_failure_rolls_it_back_and_halts() {
    let rig = RolloutRig::start();
    rig.health_a.react(|rebuilds| rebuilds != 1);
    refused(rig.update(), "GroupUpdateHalted", "failed");
    rig.assert_builds(2, 0);
    rig.outcomes("halt", "rolledBack", "untouched");
    assert_eq!(
        rig.journal()
            .iter()
            .map(|row| row["state"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["begin", "halt"]
    );
}

#[test]
fn second_member_health_failure_rolls_it_back_and_reverts_the_first() {
    let rig = RolloutRig::start();
    rig.health_b.react(|rebuilds| rebuilds != 1);
    let reply = linked::reply(
        &rig.a.admin,
        "group_update",
        json!({
            "name": "web", "digest": NEW, "timeoutSeconds": 1, "tenant": rig.tenant_a,
        }),
    )
    .unwrap();
    assert_eq!(reply["error"]["data"]["refusal"], "GroupUpdateHalted");
    assert_eq!(reply["error"]["data"]["members"][0]["outcome"], "reverted");
    rig.assert_builds(2, 2);
    rig.outcomes("halt", "reverted", "rolledBack");
    assert_eq!(
        rig.a.read(
            "group_status",
            json!({"name": "web", "tenant": rig.tenant_a})
        )["members"][0]["imageDigest"],
        OLD
    );
}

#[test]
fn a_peer_offline_at_preflight_leaves_no_journal_or_writes() {
    let mut rig = RolloutRig::start();
    rig.b.stop();
    let writes = rig.a.fake.requests().len();
    refused(rig.update(), "GroupDegraded", "could not be verified");
    assert!(!rig.a.scratch.path("group-rollouts.jsonl").exists());
    assert!(
        rig.a.fake.requests()[writes..]
            .iter()
            .all(|request| request.method == "GET")
    );
    rig.assert_builds(0, 0);
}

#[test]
fn a_peer_lost_after_the_first_rebuild_vetoes_revert() {
    let rig = RolloutRig::start();
    let socket = rig.b.admin.socket.clone();
    let away = rig.b.scratch.path("away.sock");
    let mut hide = Some((socket, away));
    rig.health_a.react(move |rebuilds| {
        if rebuilds == 1
            && let Some((socket, away)) = hide.take()
        {
            fs::rename(socket, away).unwrap();
        }
        true
    });
    // The second member cannot be read before its move: its state is unknown, and an unknown member vetoes the revert.
    refused(rig.update(), "GroupUpdateHalted", "failed");
    rig.assert_builds(1, 0);
    rig.outcomes("halt", "updated", "unknown");
    assert_eq!(rig.journal()[1]["members"][1]["code"], "MemberUnknown");
    assert_eq!(rig.local_status()["members"][0]["imageDigest"], NEW);
}

#[test]
fn a_concurrent_call_is_busy_and_a_non_coordinator_names_the_coordinator() {
    let rig = RolloutRig::start();
    let (paused, resume) = rig.health_a.pause_on_rebuild();
    let host = rig.a.admin.clone();
    let tenant = rig.tenant_a.clone();
    let first = thread::spawn(move || update_group(&host, &tenant, 15));
    paused.recv_timeout(Duration::from_secs(10)).unwrap();
    refused(rig.update(), "GroupBusy", "holds");
    refused(
        update_group(&rig.b.admin, &rig.tenant_b, 1),
        "NotCoordinator",
        rig.node_a.as_str().unwrap(),
    );
    resume.send(()).unwrap();
    first.join().unwrap().unwrap();
    rig.outcomes("end", "updated", "updated");
    rig.assert_builds(1, 1);
}

#[test]
fn restart_records_interrupted_once_and_does_not_continue_members() {
    let mut rig = RolloutRig::start();
    let (paused, resume) = rig.health_a.pause_on_rebuild();
    let host = rig.a.admin.clone();
    let tenant = rig.tenant_a.clone();
    let first = thread::spawn(move || update_group(&host, &tenant, 15));
    paused.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(rig.journal()[0]["state"], "begin");
    rig.a.stop();
    resume.send(()).unwrap();
    assert!(first.join().unwrap().is_err());
    for _ in 0..2 {
        rig.a.start();
        let group = rig.local_status();
        assert_eq!(group["rollout"]["state"], "interrupted");
        assert_eq!(group["rollout"]["alert"], "GroupUpdateInterrupted");
        assert_eq!(rig.journal().len(), 2);
        rig.assert_builds(1, 0);
        rig.a.stop();
    }
}
