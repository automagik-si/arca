use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::os::unix::fs::DirBuilderExt;

use arca_api::Scope;
use arca_kernel::canon::Digest;
use arca_kernel::desired::{EntryId, PluginId};
use arca_mcp::auth::Limits;

use super::*;

const AT: u64 = 1_767_225_600_000;
const PRESSURE: &str = "some avg10=2.50 avg60=1.00 avg300=0.50 total=99\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
const CPU_STAT: &str = "usage_usec 5000\nuser_usec 4000\nsystem_usec 1000\nnr_periods 100\nnr_throttled 10\nthrottled_usec 900\n";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arca-replica-signals-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join("templates")).unwrap();
        fs::create_dir_all(dir.join("cgroup")).unwrap();
        Self(dir)
    }

    fn template(&self, name: &str, inference: bool) {
        let mut template = json!({
            "name": name, "kind": "oci", "image": "docker.io/library/example",
            "digest": format!("sha256:{}", "a".repeat(64)), "env": {}
        });
        if inference {
            template["inference"] = json!(true);
        }
        fs::write(
            self.0.join("templates").join(format!("{name}.json")),
            template.to_string(),
        )
        .unwrap();
    }

    fn cgroup(&self, relative: &str) -> PathBuf {
        let dir = self.0.join("cgroup").join(relative);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("memory.pressure"), PRESSURE).unwrap();
        fs::write(dir.join("memory.current"), "600\n").unwrap();
        fs::write(dir.join("memory.stat"), "anon 400\ninactive_file 200\n").unwrap();
        fs::write(dir.join("memory.max"), "1000\n").unwrap();
        fs::write(dir.join("cpu.stat"), CPU_STAT).unwrap();
        fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct FakeHost(BTreeMap<(String, String), Value>);

impl FakeHost {
    fn with(mut self, project: &str, name: &str, row: Value) -> Self {
        self.0.insert((project.into(), name.into()), row);
        self
    }
}

impl HostInstances for FakeHost {
    fn instance(&self, project: &str, name: &str) -> Option<HostInstance> {
        HostInstance::from_row(self.0.get(&(project.to_string(), name.to_string()))?)
    }
}

fn running(devices: Value) -> Value {
    json!({"status": "Running", "expanded_devices": devices})
}

fn plain_devices() -> Value {
    json!({
        "root": {"type": "disk", "path": "/", "pool": "default"},
        "eth0": {"type": "nic", "network": "arcabr0"},
        "port-8080": {"type": "proxy", "listen": "tcp:0.0.0.0:8080", "connect": "tcp:127.0.0.1:8080"}
    })
}

fn node(byte: u8) -> NodeId {
    NodeId([byte; 32])
}

fn entry(id: &str, plugin: &str, config: Value) -> Entry {
    Entry {
        id: EntryId(id.into()),
        plugin: PluginId(plugin.into()),
        version: "0.1.0".into(),
        digest: Digest::of(config.to_string().as_bytes()),
        signer: String::new(),
        config,
        disabled: false,
    }
}

fn service(name: &str, template: &str, tenant: Option<&str>, extra: Value) -> Entry {
    let project = tenant.map_or("arcak-svc".to_string(), |t| format!("arcak-t-{t}"));
    let mut config = json!({
        "name": name, "template": template,
        "instance": crate::service::instance_name(tenant, name),
        "ipv4": "192.0.2.10", "ports": [8080], "created": 1, "source": {},
        "pool": "default", "project": project, "bridge": "arcabr0", "gateway": "192.0.2.1"
    });
    if let Some(tenant) = tenant {
        config["tenant"] = json!({"id": tenant, "block": "192.0.2.16/29"});
    }
    for (key, value) in extra.as_object().cloned().unwrap_or_default() {
        config[key] = value;
    }
    serde_json::from_value::<ServiceConfig>(config.clone()).expect("a service record");
    entry(
        &crate::service::entry_id(tenant, name),
        "arca.service",
        config,
    )
}

/// A clock that answers each value in turn and then keeps answering the last.
fn clock(values: &[u64]) -> Clock {
    let queue = Mutex::new(values.iter().copied().collect::<VecDeque<u64>>());
    Arc::new(move || {
        let mut queue = queue.lock().unwrap();
        if queue.len() > 1 {
            queue.pop_front().unwrap()
        } else {
            *queue.front().unwrap()
        }
    })
}

fn handler(scratch: &Scratch, entries: Vec<Entry>, host: FakeHost, clock: Clock) -> ReplicaSignals {
    let records: Records = Arc::new(move || Ok((entries.clone(), node(1))));
    ReplicaSignals::with_parts(
        records,
        scratch.0.join("templates"),
        scratch.0.join("cgroup"),
        Arc::new(host),
        clock,
    )
}

fn caller(scope: Scope, limits: Limits) -> Caller {
    Caller {
        token_id: "t".into(),
        scope,
        tools: None,
        limits,
    }
}

fn viewer() -> Caller {
    caller(Scope::Viewer, Limits::default())
}

fn conforming(answer: &Value) {
    let verb = arca_api::verb(VERB).unwrap();
    arca_api::conforms(&(verb.result)(), answer).unwrap_or_else(|why| panic!("{why}: {answer}"));
}

/// A node with one plain container `web` in its own project, running, with a fresh cgroup.
fn plain_web(name: &str) -> (Scratch, ReplicaSignals) {
    let scratch = Scratch::new(name);
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let host = FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let signals = handler(
        &scratch,
        vec![service("web", "web", None, json!({}))],
        host,
        clock(&[AT, AT + 5]),
    );
    (scratch, signals)
}

#[test]
fn a_fresh_cgroup_reports_node_cross_checked_signals_with_replica_and_time() {
    let (_scratch, signals) = plain_web("fresh");
    let answer = signals.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    assert_eq!(answer["maxAgeSeconds"], 15);
    let row = &answer["replicas"][0];
    let at = iso_utc(AT);
    assert_eq!(row["replica"], "web");
    assert_eq!(row["service"], "web");
    assert_eq!(row["project"], "arcak-svc");
    assert_eq!(row["backend"], "container");
    assert_eq!(row["source"], "node_cross_checked");
    assert_eq!(row["measuredAt"], at);
    assert!(row.get("tenant").is_none());
    let signals = &row["signals"];
    for (name, value) in [
        ("cgroup_memory_psi_some_avg10", json!(2.5)),
        // (600 - 200) / 1000
        ("replica_rss_watermark_ratio", json!(0.4)),
        // 10 throttled of 100 periods
        ("cgroup_cpu_throttled_ratio", json!(0.1)),
        ("replica_drain_state", json!("serving")),
    ] {
        assert_eq!(
            signals[name],
            json!({"status": "present", "value": value, "source": "node_cross_checked", "measuredAt": at}),
            "{name}"
        );
    }
    assert_eq!(
        signals["kv_cache_usage_pct"],
        json!({"status": "not_applicable", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "not_kv_capable"})
    );
    assert_eq!(
        signals["prefix_cache_hit_ratio"],
        json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "no_trusted_source"})
    );
}

#[test]
fn a_reading_older_than_the_bound_reports_missing_stale() {
    let scratch = Scratch::new("stale");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let host = FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let entries = vec![service("web", "web", None, json!({}))];
    // Read at AT, answered 15.001 s later: one past the default bound.
    let stale = handler(&scratch, entries.clone(), host, clock(&[AT, AT + 15_001]));
    let answer = stale.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    let signals = &answer["replicas"][0]["signals"];
    for name in [
        "cgroup_memory_psi_some_avg10",
        "replica_rss_watermark_ratio",
        "cgroup_cpu_throttled_ratio",
        "replica_drain_state",
    ] {
        assert_eq!(signals[name]["status"], "missing", "{name}");
        assert_eq!(signals[name]["value"], Value::Null, "{name}");
        assert_eq!(signals[name]["reason"], "stale", "{name}");
        assert_eq!(signals[name]["measuredAt"], iso_utc(AT), "{name}");
    }
    // A bound of its own: 2 s, read and answered 2.5 s apart.
    let host = FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let tight =
        handler(&scratch, entries.clone(), host, clock(&[AT, AT + 2_500])).with_max_age_ms(2_000);
    let answer = tight.call(json!({}), &viewer()).unwrap();
    assert_eq!(answer["maxAgeSeconds"], 2);
    assert_eq!(
        answer["replicas"][0]["signals"]["cgroup_memory_psi_some_avg10"]["reason"],
        "stale"
    );
    // Exactly at the bound it is still fresh.
    let host = FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let edge = handler(&scratch, entries, host, clock(&[AT, AT + 15_000]));
    let answer = edge.call(json!({}), &viewer()).unwrap();
    assert_eq!(
        answer["replicas"][0]["signals"]["cgroup_memory_psi_some_avg10"]["value"],
        2.5
    );
}

#[test]
fn kv_is_not_applicable_only_on_a_host_verified_plain_replica() {
    let scratch = Scratch::new("kv");
    scratch.template("web", false);
    scratch.template("llm", true);
    for name in [
        "plain",
        "gpu",
        "pci",
        "char",
        "devdisk",
        "typeless",
        "engine",
        "unread",
        "notemplate",
    ] {
        scratch.cgroup(&format!("lxc.payload.arcak-svc_{name}"));
    }
    let with = |extra: Value| {
        let mut devices = plain_devices();
        for (key, value) in extra.as_object().cloned().unwrap() {
            devices[key] = value;
        }
        running(devices)
    };
    let host = FakeHost::default()
        .with("arcak-svc", "plain", running(plain_devices()))
        .with(
            "arcak-svc",
            "gpu",
            with(json!({"gpu-0000:01:00.0": {"type": "gpu", "pci": "0000:01:00.0"}})),
        )
        .with(
            "arcak-svc",
            "pci",
            with(json!({"pass": {"type": "pci", "address": "0000:02:00.0"}})),
        )
        .with(
            "arcak-svc",
            "char",
            with(json!({"nv": {"type": "unix-char", "source": "/dev/nvidia0"}})),
        )
        .with(
            "arcak-svc",
            "devdisk",
            with(json!({"dri": {"type": "disk", "source": "/dev/dri", "path": "/dev/dri"}})),
        )
        .with(
            "arcak-svc",
            "typeless",
            with(json!({"odd": {"source": "x"}})),
        )
        .with("arcak-svc", "engine", running(plain_devices()))
        .with("arcak-svc", "notemplate", running(plain_devices()))
        // `unread` has no host record: the host verifies nothing about it.
        .with("arcak-svc", "nodevices", json!({"status": "Running"}));
    let entries = vec![
        service("plain", "web", None, json!({})),
        service("gpu", "web", None, json!({})),
        service("pci", "web", None, json!({})),
        service("char", "web", None, json!({})),
        service("devdisk", "web", None, json!({})),
        service("typeless", "web", None, json!({})),
        service("engine", "llm", None, json!({})),
        service("unread", "web", None, json!({})),
        service("notemplate", "gone", None, json!({})),
        service("nodevices", "web", None, json!({})),
    ];
    let answer = handler(&scratch, entries, host, clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    let rows = answer["replicas"].as_array().unwrap();
    assert_eq!(rows.len(), 10);
    for row in rows {
        let kv = &row["signals"]["kv_cache_usage_pct"];
        // Never a figure: the host has no source that could check one, VRAM bytes included.
        assert_eq!(kv["value"], Value::Null, "{row}");
        if row["service"] == "plain" {
            assert_eq!(kv["status"], "not_applicable");
            assert_eq!(kv["reason"], "not_kv_capable");
        } else {
            assert_eq!(kv["status"], "missing", "{}", row["service"]);
            assert_eq!(kv["reason"], "no_trusted_source", "{}", row["service"]);
        }
    }
}

#[test]
fn prefix_cache_hits_are_always_missing() {
    let scratch = Scratch::new("prefix");
    scratch.template("web", false);
    scratch.template("llm", true);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    scratch.cgroup("lxc.payload.arcak-svc_llm");
    let host = FakeHost::default()
        .with("arcak-svc", "web", running(plain_devices()))
        .with("arcak-svc", "llm", running(json!({"gpu": {"type": "gpu"}})))
        .with(
            "arcak-svc",
            "down",
            json!({"status": "Stopped", "expanded_devices": {}}),
        );
    let entries = vec![
        service("web", "web", None, json!({})),
        service("llm", "llm", None, json!({})),
        service("down", "web", None, json!({})),
    ];
    let answer = handler(&scratch, entries, host, clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    for row in answer["replicas"].as_array().unwrap() {
        assert_eq!(
            row["signals"]["prefix_cache_hit_ratio"],
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": iso_utc(AT), "reason": "no_trusted_source"})
        );
    }
}

#[test]
fn a_stopped_or_unreadable_instance_is_not_serving() {
    let scratch = Scratch::new("stopped");
    scratch.template("web", false);
    // A cgroup left behind does not make a stopped replica's figures current.
    scratch.cgroup("lxc.payload.arcak-svc_down");
    let host = FakeHost::default().with(
        "arcak-svc",
        "down",
        json!({"status": "Stopped", "expanded_devices": {}}),
    );
    let entries = vec![
        service("down", "web", None, json!({})),
        service("lost", "web", None, json!({})),
    ];
    let answer = handler(&scratch, entries, host, clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    let down = &answer["replicas"][0]["signals"];
    assert_eq!(answer["replicas"][0]["service"], "down");
    assert_eq!(down["replica_drain_state"]["status"], "missing");
    assert_eq!(down["replica_drain_state"]["reason"], "not_running");
    assert_eq!(
        down["cgroup_memory_psi_some_avg10"]["reason"],
        "not_running"
    );
    let lost = &answer["replicas"][1]["signals"];
    assert_eq!(lost["replica_drain_state"]["reason"], "unreadable");
    assert_eq!(lost["replica_rss_watermark_ratio"]["reason"], "unreadable");
}

#[test]
fn a_firecracker_replica_reads_its_jail_cgroup() {
    let scratch = Scratch::new("firecracker");
    scratch.template("workspace", false);
    let jail = scratch.cgroup("arca-fc/ws-0123abcd");
    let backend = json!({"backend": {"type": "firecracker", "rootfs": "workspace.ext4"}, "id": "svc_0123abcd"});
    let entries = vec![service(
        "ws",
        "workspace",
        Some("abcdefgh"),
        backend.clone(),
    )];
    let signals = handler(&scratch, entries.clone(), FakeHost::default(), clock(&[AT]));
    let answer = signals
        .call(json!({"tenant": "abcdefgh"}), &viewer())
        .unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0];
    assert_eq!(row["replica"], "ws-0123abcd");
    assert_eq!(row["backend"], "firecracker");
    assert_eq!(row["tenant"], "abcdefgh");
    assert_eq!(row["signals"]["replica_drain_state"]["value"], "serving");
    assert_eq!(row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    assert_eq!(
        row["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );

    fs::write(jail.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
    let answer = signals
        .call(json!({"tenant": "abcdefgh"}), &viewer())
        .unwrap();
    let row = &answer["replicas"][0]["signals"];
    assert_eq!(row["replica_drain_state"]["reason"], "not_running");
    assert_eq!(row["cgroup_cpu_throttled_ratio"]["reason"], "not_running");

    fs::remove_dir_all(&jail).unwrap();
    let answer = signals
        .call(json!({"tenant": "abcdefgh"}), &viewer())
        .unwrap();
    assert_eq!(
        answer["replicas"][0]["signals"]["replica_drain_state"]["reason"],
        "not_running"
    );
}

#[test]
fn a_virtual_machine_has_no_resolved_cgroup() {
    let scratch = Scratch::new("vm");
    scratch.template("web", false);
    let host = FakeHost::default().with("arcak-svc", "vm", running(plain_devices()));
    let entries = vec![service(
        "vm",
        "web",
        None,
        json!({"vm": {"rootSize": "20GiB"}}),
    )];
    let answer = handler(&scratch, entries, host, clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0];
    assert_eq!(row["backend"], "virtual-machine");
    assert_eq!(row["signals"]["replica_drain_state"]["value"], "serving");
    assert_eq!(
        row["signals"]["cgroup_memory_psi_some_avg10"]["reason"],
        "no_trusted_source"
    );
}

#[test]
fn a_guest_or_engine_figure_cannot_be_passed_in() {
    let (_scratch, signals) = plain_web("guest");
    for args in [
        json!({"kv_cache_usage_pct": 5}),
        json!({"prefix_cache_hit_ratio": 0.9}),
        json!({"service": "web", "cgroup_memory_psi_some_avg10": 0}),
        json!({"signals": {}}),
        json!({"vramBytes": 1}),
        json!({"ttftMs": 10}),
        json!({"node": "peer"}),
        json!({"service": "../web"}),
        json!("web"),
    ] {
        assert!(
            matches!(
                signals.call(args.clone(), &viewer()),
                Err(CallError::Invalid(_))
            ),
            "{args}"
        );
    }
}

#[test]
fn filters_and_tenant_boundaries_hold_in_the_handler() {
    let scratch = Scratch::new("tenants");
    scratch.template("web", false);
    let host = FakeHost::default()
        .with("arcak-svc", "web", running(plain_devices()))
        .with("arcak-svc", "api", running(plain_devices()))
        .with("arcak-t-abcdefgh", "web-abcdefgh", running(plain_devices()))
        .with("arcak-t-ijklmnop", "web-ijklmnop", running(plain_devices()));
    let entries = vec![
        service("web", "web", None, json!({})),
        service("api", "web", None, json!({})),
        service("web", "web", Some("abcdefgh"), json!({})),
        service("web", "web", Some("ijklmnop"), json!({})),
    ];
    let signals = handler(&scratch, entries, host, clock(&[AT]));
    let names = |answer: Value| -> Vec<(String, Option<String>)> {
        answer["replicas"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["replica"].as_str().unwrap().to_string(),
                    row["tenant"].as_str().map(str::to_string),
                )
            })
            .collect()
    };
    // No tenant: the node's own replicas only, never a tenant's.
    assert_eq!(
        names(signals.call(json!({}), &viewer()).unwrap()),
        vec![("api".into(), None), ("web".into(), None)]
    );
    assert_eq!(
        names(signals.call(json!({"service": "web"}), &viewer()).unwrap()),
        vec![("web".into(), None)]
    );
    assert_eq!(
        names(
            signals
                .call(json!({"tenant": "abcdefgh"}), &viewer())
                .unwrap()
        ),
        vec![("web-abcdefgh".into(), Some("abcdefgh".into()))]
    );
    // A tenant-bound token: its own tenant only. Another tenant, or none (the node's own), is refused.
    let bound = caller(
        Scope::Viewer,
        Limits {
            tenant: Some("abcdefgh".into()),
            ..Limits::default()
        },
    );
    assert_eq!(
        names(signals.call(json!({"tenant": "abcdefgh"}), &bound).unwrap()),
        vec![("web-abcdefgh".into(), Some("abcdefgh".into()))]
    );
    for args in [
        json!({"tenant": "ijklmnop"}),
        json!({}),
        json!({"service": "web"}),
    ] {
        match signals.call(args.clone(), &bound) {
            Err(CallError::Refused { code, .. }) => {
                assert_eq!(code, arca_api::tenant::OUTSIDE_TENANT, "{args}")
            }
            other => panic!("{args}: {other:?}"),
        }
    }
    // A token limited to named services sees only those.
    let limited = caller(
        Scope::Viewer,
        Limits {
            services: arca_api::limits::ServiceLimit::parse("api"),
            ..Limits::default()
        },
    );
    assert_eq!(
        names(signals.call(json!({}), &limited).unwrap()),
        vec![("api".into(), None)]
    );
    assert!(
        names(
            signals
                .call(json!({"tenant": "abcdefgh"}), &limited)
                .unwrap()
        )
        .is_empty()
    );
}

#[test]
fn the_group_filter_keeps_this_nodes_member_only() {
    let scratch = Scratch::new("group");
    scratch.template("web", false);
    let host = FakeHost::default()
        .with("arcak-svc", "web", running(plain_devices()))
        .with("arcak-svc", "api", running(plain_devices()));
    let (a, b) = (node(1), node(2));
    let record = json!({
        "id": format!("grp_{}", "0".repeat(32)), "name": "front", "mode": "active",
        "members": [{"node": a.to_hex(), "service": "web"}, {"node": b.to_hex(), "service": "web"}],
        "coordinator": a.to_hex(), "rollout": {"order": [b.to_hex(), a.to_hex()], "settleSeconds": 30},
        "generation": 1
    });
    let entries = vec![
        service("web", "web", None, json!({})),
        service("api", "web", None, json!({})),
        entry("group-front", "arca.group", record),
    ];
    let signals = handler(&scratch, entries, host, clock(&[AT]));
    let answer = signals.call(json!({"group": "front"}), &viewer()).unwrap();
    let rows = answer["replicas"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["service"], "web");
    match signals.call(json!({"group": "absent"}), &viewer()) {
        Err(CallError::Refused { code, .. }) => {
            assert_eq!(code, arca_api::refusals::GROUP_NOT_FORMED)
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_mcp_door_binds_a_tenant_token_and_accepts_a_viewer() {
    let scratch = Scratch::new("door");
    scratch.template("web", false);
    let tokens = scratch.0.join("tokens");
    fs::DirBuilder::new().mode(0o700).create(&tokens).unwrap();
    let host = FakeHost::default()
        .with("arcak-svc", "web", running(plain_devices()))
        .with("arcak-t-abcdefgh", "web-abcdefgh", running(plain_devices()))
        .with("arcak-t-ijklmnop", "web-ijklmnop", running(plain_devices()));
    let entries = vec![
        service("web", "web", None, json!({})),
        service("web", "web", Some("abcdefgh"), json!({})),
        service("web", "web", Some("ijklmnop"), json!({})),
    ];
    let (verb, h) = handler(&scratch, entries, host, clock(&[AT])).handler();
    let server = Arc::new(
        arca_mcp::Server::new(
            arca_api::verbs(),
            arca_mcp::TokenStore::load(&tokens).unwrap(),
        )
        .handle(verb, h),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let call = |caller: &Caller, args: Value| -> Value {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": VERB, "arguments": args}})
        .to_string();
        let answer = runtime
            .block_on(arca_mcp::jsonrpc::dispatch(
                &server,
                caller,
                &arca_mcp::version::Mirrors::default(),
                body.as_bytes(),
            ))
            .unwrap()
            .unwrap();
        answer.body
    };
    let viewer_answer = call(&viewer(), json!({}));
    let rows = &viewer_answer["result"]["structuredContent"]["replicas"];
    assert_eq!(rows.as_array().map(Vec::len), Some(1), "{viewer_answer}");
    assert_eq!(rows[0]["replica"], "web");

    let bound = caller(
        Scope::Viewer,
        Limits {
            tenant: Some("abcdefgh".into()),
            ..Limits::default()
        },
    );
    // The door fills in the token's own tenant: never the node's own replicas.
    let own = call(&bound, json!({}));
    let rows = &own["result"]["structuredContent"]["replicas"];
    assert_eq!(rows.as_array().map(Vec::len), Some(1), "{own}");
    assert_eq!(rows[0]["tenant"], "abcdefgh");
    let other = call(&bound, json!({"tenant": "ijklmnop"}));
    assert_eq!(
        other["error"]["data"]["refusal"],
        arca_api::tenant::OUTSIDE_TENANT,
        "{other}"
    );
    // A figure handed in is refused by the schema before any handler runs.
    let forged = call(&viewer(), json!({"kv_cache_usage_pct": 1}));
    assert_eq!(forged["result"]["isError"], true, "{forged}");
}

#[test]
fn cgroup_paths_follow_incus_and_stay_inside_the_tree() {
    let root = Path::new("/sys/fs/cgroup");
    assert_eq!(
        container_cgroup(root, "default", "web"),
        Some(root.join("lxc.payload.web"))
    );
    assert_eq!(
        container_cgroup(root, "arcak-t-abcdefgh", "web-abcdefgh"),
        Some(root.join("lxc.payload.arcak-t-abcdefgh_web-abcdefgh"))
    );
    for (project, name) in [
        ("..", "web"),
        ("p", "../x"),
        ("p/q", "web"),
        ("", "web"),
        ("p", ".hidden"),
    ] {
        assert_eq!(
            container_cgroup(root, project, name),
            None,
            "{project} {name}"
        );
    }
    assert_eq!(jail_name("svc_0123abcd").as_deref(), Some("ws-0123abcd"));
    assert_eq!(jail_name("svc_../x"), None);
    assert_eq!(jail_name("0123"), None);
    assert_eq!(HostInstance::from_row(&json!({"status": "Running"})), None);
    assert_eq!(
        HostInstance::from_row(&running(json!({}))),
        Some(HostInstance {
            running: true,
            accelerator_free: true
        })
    );
}
