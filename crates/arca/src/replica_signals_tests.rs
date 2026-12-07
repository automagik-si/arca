use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::{AtomicUsize, Ordering};

use arca_api::Scope;
use arca_kernel::canon::Digest;
use arca_kernel::desired::{EntryId, PluginId};
use arca_mcp::auth::Limits;

use super::*;

const AT: u64 = 1_767_225_600_000;
/// A service id as Arca makes one and `arca-fc-helper` accepts it, and its jail.
const FC_ID: &str = "svc_0123456789abcdef0123456789abcdef";
const FC_JAIL: &str = "ws-0123456789abcdef0123456789abcdef";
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
        fs::create_dir_all(dir.join("proc")).unwrap();
        // A mounted cgroup v2 tree has its root's `cgroup.controllers`.
        fs::write(
            dir.join("cgroup").join("cgroup.controllers"),
            "cpu memory pids\n",
        )
        .unwrap();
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

    /// The host's `/proc/<pid>/cgroup` of one process.
    fn process(&self, pid: u32, cgroup: &str) {
        let dir = self.0.join("proc").join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup"), cgroup).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A hook a test runs on each host read, with the instance's name and how many reads of it came before.
type OnRead = Box<dyn Fn(&str, usize) + Send + Sync>;

/// The host's Incus record, counting every read.
struct FakeHost {
    rows: BTreeMap<(String, String), Value>,
    /// What a row says from its second read on, when it changes across one call.
    later: BTreeMap<(String, String), Value>,
    /// The managed networks by name, with their Incus type.
    networks: BTreeMap<String, String>,
    reads: Arc<AtomicUsize>,
    seen: Mutex<BTreeMap<(String, String), usize>>,
    on_read: Option<OnRead>,
}

impl Default for FakeHost {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            later: BTreeMap::new(),
            networks: BTreeMap::from([("arcabr0".to_string(), "bridge".to_string())]),
            reads: Arc::default(),
            seen: Mutex::default(),
            on_read: None,
        }
    }
}

impl FakeHost {
    fn with(mut self, project: &str, name: &str, row: Value) -> Self {
        self.rows.insert((project.into(), name.into()), row);
        self
    }

    /// The row as it reads from its second read on.
    fn later(mut self, project: &str, name: &str, row: Value) -> Self {
        self.later.insert((project.into(), name.into()), row);
        self
    }

    fn network(mut self, name: &str, kind: &str) -> Self {
        self.networks.insert(name.into(), kind.into());
        self
    }

    fn on_read(mut self, hook: impl Fn(&str, usize) + Send + Sync + 'static) -> Self {
        self.on_read = Some(Box::new(hook));
        self
    }
}

impl HostInstances for FakeHost {
    fn instance(&self, project: &str, name: &str) -> Option<HostInstance> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let key = (project.to_string(), name.to_string());
        let before = {
            let mut seen = self.seen.lock().unwrap();
            let count = seen.entry(key.clone()).or_default();
            *count += 1;
            *count - 1
        };
        if let Some(hook) = &self.on_read {
            hook(name, before);
        }
        let row = match self.later.get(&key) {
            Some(later) if before > 0 => later,
            _ => self.rows.get(&key)?,
        };
        HostInstance::from_row(row, &|network| self.networks.get(network).cloned())
    }
}

/// A running container's full Incus record, with `devices` as both its own and its expanded devices. Its identity (the
/// UUID and entry mark) is filled in by [`handler`] for the service it belongs to, unless the row names its own.
fn running(devices: Value) -> Value {
    json!({
        "status": "Running", "type": "container",
        "config": {}, "expanded_config": {},
        "devices": devices.clone(), "expanded_devices": devices,
    })
}

fn with_status(mut row: Value, status: &str) -> Value {
    row["status"] = json!(status);
    row
}

fn with_pid(mut row: Value, pid: u32) -> Value {
    row["state"] = json!({"pid": pid, "status": "Running"});
    row
}

/// The row as Incus answers it with no process id.
fn without_pid(mut row: Value) -> Value {
    row["state"] = json!({"status": "Running"});
    row
}

fn plain_devices() -> Value {
    json!({
        "root": {"type": "disk", "path": "/", "pool": "default"},
        "eth0": {"type": "nic", "network": "arcabr0"},
        "port-8080": {"type": "proxy", "listen": "tcp:0.0.0.0:8080", "connect": "tcp:127.0.0.1:8080"}
    })
}

/// The UUID the kernel journaled for an instance's create in these fixtures.
fn uuid_of(instance: &str) -> String {
    format!("uuid-{instance}")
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

/// A service record whose approved template is not `inference`, unless `extra` says otherwise.
fn service(name: &str, template: &str, tenant: Option<&str>, extra: Value) -> Entry {
    let project = tenant.map_or("arcak-svc".to_string(), |t| format!("arcak-t-{t}"));
    let mut config = json!({
        "name": name, "template": template,
        "instance": crate::service::instance_name(tenant, name),
        "ipv4": "192.0.2.10", "ports": [8080], "created": 1, "source": {},
        "pool": "default", "project": project, "bridge": "arcabr0", "gateway": "192.0.2.1",
        "inference": false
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

/// The handler on a node whose metrics source is a settled local daemon.
fn handler(scratch: &Scratch, entries: Vec<Entry>, host: FakeHost, clock: Clock) -> ReplicaSignals {
    handler_at(scratch, entries, host, clock, true)
}

fn handler_at(
    scratch: &Scratch,
    entries: Vec<Entry>,
    host: FakeHost,
    clock: Clock,
    local: bool,
) -> ReplicaSignals {
    handler_counted(scratch, entries, host, clock, local, Arc::default())
}

/// The handler, counting each time the kernel is asked of a service in `recalls`. Each host row the test gave without a
/// process state gets the identity of the service it belongs to, a process id of its own, and that process's
/// `/proc/<pid>/cgroup` in the instance's payload cgroup, as a live Incus instance has.
fn handler_counted(
    scratch: &Scratch,
    entries: Vec<Entry>,
    mut host: FakeHost,
    clock: Clock,
    local: bool,
    recalls: Arc<AtomicUsize>,
) -> ReplicaSignals {
    let mut uuids = BTreeMap::new();
    let mut next_pid = 5_000;
    for entry in &entries {
        let Ok(config) = serde_json::from_value::<ServiceConfig>(entry.config.clone()) else {
            continue;
        };
        uuids.insert(entry.id.clone(), uuid_of(&config.instance));
        let key = (config.project.clone(), config.instance.clone());
        let pid = host
            .rows
            .get(&key)
            .filter(|row| row.get("state").is_none())
            .map(|_| {
                next_pid += 1;
                next_pid
            });
        if let Some(pid) = pid {
            scratch.process(
                pid,
                &format!(
                    "0::/{}\n",
                    payload_name(&config.project, &config.instance).unwrap()
                ),
            );
        }
        for rows in [&mut host.rows, &mut host.later] {
            let Some(row) = rows.get_mut(&key) else {
                continue;
            };
            if let Some(pid) = pid
                && row.get("state").is_none()
            {
                row["state"] = json!({"pid": pid, "status": "Running"});
            }
            if let Some(own) = row.get_mut("config").and_then(Value::as_object_mut) {
                own.entry("volatile.uuid")
                    .or_insert_with(|| json!(uuid_of(&config.instance)));
                own.entry(KERNEL_ENTRY_KEY)
                    .or_insert_with(|| json!(entry.id.0));
            }
        }
    }
    let records: Records = Arc::new(move || {
        Ok(NodeRecords {
            entries: entries.clone(),
            node: node(1),
        })
    });
    let recall: Recall = Arc::new(move |entry: &EntryId, _: &str| {
        recalls.fetch_add(1, Ordering::SeqCst);
        Ok(Recorded {
            uuid: uuids.get(entry).cloned(),
            unsettled: false,
        })
    });
    let roots = LocalRoots {
        cgroup: scratch.0.join("cgroup"),
        proc: scratch.0.join("proc"),
    };
    let locality: Locality = Arc::new(move || local.then(|| roots.clone()));
    ReplicaSignals::with_parts(records, recall, locality, Arc::new(host), clock)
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
        clock(&[AT, AT, AT + 5]),
    );
    (scratch, signals)
}

const CGROUP_SIGNALS: [&str; 3] = [
    "cgroup_memory_psi_some_avg10",
    "replica_rss_watermark_ratio",
    "cgroup_cpu_throttled_ratio",
];

fn assert_missing(row: &Value, names: &[&str], reason: &str) {
    for name in names {
        let signal = &row["signals"][*name];
        assert_eq!(signal["status"], "missing", "{name}: {row}");
        assert_eq!(signal["value"], Value::Null, "{name}: {row}");
        assert_eq!(signal["reason"], reason, "{name}: {row}");
    }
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
    for name in ["prefix_cache_hit_ratio", "replica_drain_state"] {
        assert_eq!(
            signals[name],
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "no_trusted_source"}),
            "{name}"
        );
    }
}

#[test]
fn a_reading_older_than_the_bound_reports_missing_stale() {
    let scratch = Scratch::new("stale");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let host = || FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let entries = vec![service("web", "web", None, json!({}))];
    // Read at AT, answered 15.001 s later: one past the default bound.
    let stale = handler(
        &scratch,
        entries.clone(),
        host(),
        clock(&[AT, AT, AT + 15_001]),
    );
    let answer = stale.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0];
    // Every observed signal, the KV verdict made from the same host read included.
    assert_missing(row, &CGROUP_SIGNALS, "stale");
    assert_missing(row, &["kv_cache_usage_pct", "replica_drain_state"], "stale");
    for name in CGROUP_SIGNALS {
        assert_eq!(row["signals"][name]["measuredAt"], iso_utc(AT), "{name}");
    }
    // A bound of its own: 2 s, read and answered 2.5 s apart.
    let tight = handler(
        &scratch,
        entries.clone(),
        host(),
        clock(&[AT, AT, AT + 2_500]),
    )
    .with_max_age_ms(2_000);
    let answer = tight.call(json!({}), &viewer()).unwrap();
    assert_eq!(answer["maxAgeSeconds"], 2);
    assert_missing(
        &answer["replicas"][0],
        &["cgroup_memory_psi_some_avg10", "kv_cache_usage_pct"],
        "stale",
    );
    // Exactly at the bound it is still fresh.
    let edge = handler(&scratch, entries, host(), clock(&[AT, AT, AT + 15_000]));
    let answer = edge.call(json!({}), &viewer()).unwrap();
    let row = &answer["replicas"][0]["signals"];
    assert_eq!(row["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    assert_eq!(row["kv_cache_usage_pct"]["status"], "not_applicable");
}

#[test]
fn a_row_that_ages_while_a_later_row_is_read_is_answered_stale() {
    let scratch = Scratch::new("aging");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_api");
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let host = FakeHost::default()
        .with("arcak-svc", "api", running(plain_devices()))
        .with("arcak-svc", "web", running(plain_devices()));
    let entries = vec![
        service("api", "web", None, json!({})),
        service("web", "web", None, json!({})),
    ];
    // The records are read at AT and `api` with them; `web`'s Incus read starts 10 s later; the answer is made at
    // AT + 15.5 s. Each row was fresh when it was read, and `api` is not when the answer is made.
    let signals = handler(
        &scratch,
        entries,
        host,
        clock(&[AT, AT, AT + 10_000, AT + 15_500]),
    );
    let answer = signals.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    let api = &answer["replicas"][0];
    assert_eq!(api["service"], "api");
    assert_missing(api, &CGROUP_SIGNALS, "stale");
    assert_missing(api, &["kv_cache_usage_pct", "replica_drain_state"], "stale");
    let web = &answer["replicas"][1];
    assert_eq!(web["service"], "web");
    assert_eq!(web["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    // `web`'s classification came from the records read at AT, as old as `api`'s.
    assert_missing(web, &["kv_cache_usage_pct"], "stale");
    assert_missing(web, &["replica_drain_state"], "no_trusted_source");
}

#[test]
fn a_later_rows_kv_ages_from_the_service_record_read_before_any_host_io() {
    let scratch = Scratch::new("record-age");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let host = FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let entries = vec![service("web", "web", None, json!({}))];
    // The records are read at AT; earlier I/O held the row back until AT + 10 s; the answer is made at AT + 15.5 s.
    // The host reading is 5.5 s old, the record that says the template is not `inference` 15.5 s.
    let late = handler(
        &scratch,
        entries.clone(),
        host,
        clock(&[AT, AT + 10_000, AT + 15_500]),
    );
    let answer = late.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0];
    assert_eq!(row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    assert_eq!(row["measuredAt"], iso_utc(AT + 10_000));
    assert_missing(row, &["kv_cache_usage_pct"], "stale");
    // The same row, its record read within the bound: not applicable.
    let host = FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let fresh = handler(
        &scratch,
        entries,
        host,
        clock(&[AT + 1_000, AT + 10_000, AT + 15_500]),
    );
    let answer = fresh.call(json!({}), &viewer()).unwrap();
    assert_eq!(
        answer["replicas"][0]["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
}

#[test]
fn a_reading_stamped_after_the_answer_is_stale() {
    let scratch = Scratch::new("future");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let host = FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    // The clock went back between the read and the answer.
    let signals = handler(
        &scratch,
        vec![service("web", "web", None, json!({}))],
        host,
        clock(&[AT + 20_000, AT + 20_000, AT]),
    );
    let answer = signals.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0];
    assert_missing(row, &CGROUP_SIGNALS, "stale");
    assert_missing(row, &["kv_cache_usage_pct", "replica_drain_state"], "stale");
}

#[test]
fn kv_is_not_applicable_only_on_a_host_verified_plain_replica() {
    let scratch = Scratch::new("kv");
    let with = |extra: Value| {
        let mut devices = plain_devices();
        for (key, value) in extra.as_object().cloned().unwrap() {
            devices[key] = value;
        }
        running(devices)
    };
    let with_config = |key: &str, value: Value, expanded: bool| {
        let mut row = running(plain_devices());
        row[if expanded {
            "expanded_config"
        } else {
            "config"
        }][key] = value;
        row
    };
    let mut nodirect = running(plain_devices());
    nodirect.as_object_mut().unwrap().remove("devices");
    let mut inconsistent = running(plain_devices());
    inconsistent["devices"]["gpu"] = json!({"type": "gpu"});
    let mut shadowed = running(plain_devices());
    shadowed["devices"]["root"] = json!({"type": "disk", "path": "/", "source": "/"});
    let rows = [
        ("plain", running(plain_devices()), true),
        // Arca's own `no_new_privs` line hands nothing in.
        (
            "nnp",
            with_config("raw.lxc", json!("lxc.no_new_privs=1"), true),
            true,
        ),
        // A managed storage volume: a pool and a volume name.
        (
            "volume",
            with(
                json!({"data": {"type": "disk", "pool": "default", "source": "data", "path": "/data"}}),
            ),
            true,
        ),
        (
            "gpu",
            with(json!({"gpu-0000:01:00.0": {"type": "gpu", "pci": "0000:01:00.0"}})),
            false,
        ),
        (
            "pci",
            with(json!({"pass": {"type": "pci", "address": "0000:02:00.0"}})),
            false,
        ),
        (
            "char",
            with(json!({"nv": {"type": "unix-char", "source": "/dev/nvidia0"}})),
            false,
        ),
        (
            "devdisk",
            with(json!({"dri": {"type": "disk", "source": "/dev/dri", "path": "/dev/dri"}})),
            false,
        ),
        (
            "devsda",
            with(json!({"sda": {"type": "disk", "source": "/dev/sda", "path": "/mnt"}})),
            false,
        ),
        (
            "hostroot",
            with(json!({"host": {"type": "disk", "source": "/", "path": "/host"}})),
            false,
        ),
        (
            "hostpath",
            with(json!({"srv": {"type": "disk", "source": "/srv/models", "path": "/models"}})),
            false,
        ),
        // A pool does not make a host path a volume.
        (
            "pooledpath",
            with(
                json!({"srv": {"type": "disk", "pool": "default", "source": "/srv", "path": "/srv"}}),
            ),
            false,
        ),
        (
            "nonstring",
            with(json!({"odd": {"type": "disk", "pool": "default", "source": 7, "path": "/odd"}})),
            false,
        ),
        ("typeless", with(json!({"odd": {"source": "x"}})), false),
        ("nodirect", nodirect, false),
        ("inconsistent", inconsistent, false),
        ("shadowed", shadowed, false),
        (
            "rawlxc",
            with_config(
                "raw.lxc",
                json!(
                    "lxc.no_new_privs=1\nlxc.mount.entry = /dev/nvidia0 dev/nvidia0 none bind,create=file"
                ),
                true,
            ),
            false,
        ),
        (
            "rawqemu",
            with_config("raw.qemu", json!("-device vfio-pci,host=01:00.0"), false),
            false,
        ),
        (
            "rawidmap",
            with_config("raw.idmap", json!("both 1000 1000"), true),
            false,
        ),
        ("engine", running(plain_devices()), false),
        ("legacy", running(plain_devices()), false),
    ];
    let mut host = FakeHost::default();
    let mut entries = Vec::new();
    for (name, row, _) in &rows {
        scratch.cgroup(&format!("lxc.payload.arcak-svc_{name}"));
        host = host.with("arcak-svc", name, row.clone());
        let extra = match *name {
            "engine" => json!({"inference": true}),
            // A record made before the approved template's marker was kept.
            "legacy" => json!({"inference": null}),
            _ => json!({}),
        };
        entries.push(service(name, "web", None, extra));
    }
    // `unread` has no host record: the host verifies nothing about it.
    entries.push(service("unread", "web", None, json!({})));
    let answer = handler(&scratch, entries, host, clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    let answered = answer["replicas"].as_array().unwrap();
    assert_eq!(answered.len(), rows.len() + 1);
    for row in answered {
        let name = row["service"].as_str().unwrap();
        let kv = &row["signals"]["kv_cache_usage_pct"];
        // Never a figure: the host has no source that could check one, VRAM bytes included.
        assert_eq!(kv["value"], Value::Null, "{row}");
        let plain = rows
            .iter()
            .any(|(row_name, _, plain)| *row_name == name && *plain);
        if plain {
            assert_eq!(kv["status"], "not_applicable", "{name}");
            assert_eq!(kv["reason"], "not_kv_capable", "{name}");
        } else {
            assert_eq!(kv["status"], "missing", "{name}");
            assert_eq!(kv["reason"], "no_trusted_source", "{name}");
        }
    }
}

#[test]
fn a_template_edited_on_disk_after_the_deploy_changes_nothing() {
    let scratch = Scratch::new("drift");
    // The approved template said `inference: true`; the file installed now no longer does.
    scratch.template("llm", false);
    scratch.cgroup("lxc.payload.arcak-svc_llm");
    scratch.cgroup("lxc.payload.arcak-svc_old");
    let host = FakeHost::default()
        .with("arcak-svc", "llm", running(plain_devices()))
        .with("arcak-svc", "old", running(plain_devices()));
    let entries = vec![
        service("llm", "llm", None, json!({"inference": true})),
        // An older record that never said: the template file on disk does not stand in for the approved one.
        service("old", "llm", None, json!({"inference": null})),
    ];
    let answer = handler(&scratch, entries, host, clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    for row in answer["replicas"].as_array().unwrap() {
        assert_eq!(
            row["signals"]["kv_cache_usage_pct"]["status"], "missing",
            "{row}"
        );
        assert_eq!(
            row["signals"]["kv_cache_usage_pct"]["reason"], "no_trusted_source",
            "{row}"
        );
        // The host readings themselves are unaffected.
        assert_eq!(row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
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
            with_status(running(json!({})), "Stopped"),
        );
    let entries = vec![
        service("web", "web", None, json!({})),
        service("llm", "llm", None, json!({"inference": true})),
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
fn a_stopped_or_unreadable_instance_has_no_readings_and_no_drain_state() {
    let scratch = Scratch::new("stopped");
    scratch.template("web", false);
    // A cgroup left behind does not make a stopped replica's figures current.
    scratch.cgroup("lxc.payload.arcak-svc_down");
    let host = FakeHost::default().with(
        "arcak-svc",
        "down",
        with_status(running(json!({})), "Stopped"),
    );
    let entries = vec![
        service("down", "web", None, json!({})),
        service("lost", "web", None, json!({})),
    ];
    let answer = handler(&scratch, entries, host, clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    let down = &answer["replicas"][0];
    assert_eq!(down["service"], "down");
    assert_missing(down, &CGROUP_SIGNALS, "not_running");
    let lost = &answer["replicas"][1];
    assert_missing(lost, &CGROUP_SIGNALS, "unreadable");
    // Neither is a drain state: that comes from the kernel's drain record (Slice E5), never from liveness.
    for row in [down, lost] {
        assert_missing(row, &["replica_drain_state"], "no_trusted_source");
    }
}

#[test]
fn a_ready_instance_is_sampled_like_a_running_one() {
    let scratch = Scratch::new("ready");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    // Incus reports `Ready` once the guest says so through `/dev/incus`: the host's readings stay the same.
    let host = FakeHost::default().with(
        "arcak-svc",
        "web",
        with_status(running(plain_devices()), "Ready"),
    );
    let answer = handler(
        &scratch,
        vec![service("web", "web", None, json!({}))],
        host,
        clock(&[AT]),
    )
    .call(json!({}), &viewer())
    .unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0]["signals"];
    assert_eq!(row["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    assert_eq!(row["replica_rss_watermark_ratio"]["value"], 0.4);
    assert_eq!(row["cgroup_cpu_throttled_ratio"]["value"], 0.1);
    assert_eq!(row["replica_drain_state"]["status"], "missing");
    assert_eq!(row["replica_drain_state"]["reason"], "no_trusted_source");
}

#[test]
fn an_instance_that_is_not_the_recorded_one_yields_no_trusted_source() {
    let scratch = Scratch::new("identity");
    scratch.template("web", false);
    for name in ["recreated", "foreign", "vmnow", "unjournaled"] {
        scratch.cgroup(&format!("lxc.payload.arcak-svc_{name}"));
    }
    let mut recreated = running(plain_devices());
    recreated["config"]["volatile.uuid"] = json!("uuid-of-another-create");
    let mut foreign = running(plain_devices());
    foreign["config"][KERNEL_ENTRY_KEY] = json!("service-someone-else");
    let mut vmnow = running(plain_devices());
    vmnow["type"] = json!("virtual-machine");
    let host = FakeHost::default()
        .with("arcak-svc", "recreated", recreated)
        .with("arcak-svc", "foreign", foreign)
        .with("arcak-svc", "vmnow", vmnow)
        .with("arcak-svc", "unjournaled", running(plain_devices()));
    let entries = vec![
        service("recreated", "web", None, json!({})),
        service("foreign", "web", None, json!({})),
        service("vmnow", "web", None, json!({})),
        service("unjournaled", "web", None, json!({})),
    ];
    let unjournaled = EntryId(crate::service::entry_id(None, "unjournaled"));
    let signals = handler(&scratch, entries.clone(), host, clock(&[AT]));
    // The kernel holds no journaled create for `unjournaled`: its recall has no UUID.
    let recall = Arc::clone(&signals.recall);
    let signals = ReplicaSignals {
        recall: Arc::new(move |entry: &EntryId, instance: &str| {
            let mut recorded = recall(entry, instance)?;
            if *entry == unjournaled {
                recorded.uuid = None;
            }
            Ok(recorded)
        }),
        ..signals
    };
    let answer = signals.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    let rows = answer["replicas"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for row in rows {
        assert_missing(row, &CGROUP_SIGNALS, "no_trusted_source");
        assert_missing(row, &["kv_cache_usage_pct"], "no_trusted_source");
    }
}

#[test]
fn a_node_whose_incus_is_not_local_never_reads_this_hosts_cgroups() {
    let scratch = Scratch::new("remote");
    scratch.template("web", false);
    // This machine happens to hold a same-named payload and a jail: another workload's figures.
    scratch.cgroup("lxc.payload.arcak-svc_web");
    scratch.cgroup(&format!("arca-fc/{FC_JAIL}"));
    let host = FakeHost::default().with("arcak-svc", "web", with_pid(running(plain_devices()), 42));
    scratch.process(42, "0::/lxc.payload.arcak-svc_web\n");
    let entries = vec![
        service("web", "web", None, json!({})),
        service(
            "ws",
            "workspace",
            None,
            json!({"backend": {"type": "firecracker", "rootfs": "workspace.ext4"}, "id": FC_ID}),
        ),
    ];
    let answer = handler_at(&scratch, entries, host, clock(&[AT]), false)
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    for row in answer["replicas"].as_array().unwrap() {
        assert_missing(row, &CGROUP_SIGNALS, "no_trusted_source");
    }
    // The remote Incus record still verifies the container's devices; a jail this host cannot see verifies nothing.
    let rows = answer["replicas"].as_array().unwrap();
    assert_eq!(rows[0]["service"], "web");
    assert_eq!(
        rows[0]["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
    assert_eq!(rows[1]["backend"], "firecracker");
    assert_missing(&rows[1], &["kv_cache_usage_pct"], "no_trusted_source");
}

#[test]
fn a_firecracker_replica_reads_its_live_jail_cgroup() {
    let scratch = Scratch::new("firecracker");
    scratch.template("workspace", false);
    let jail = scratch.cgroup(&format!("arca-fc/{FC_JAIL}"));
    let backend =
        json!({"backend": {"type": "firecracker", "rootfs": "workspace.ext4"}, "id": FC_ID});
    let entries = vec![service(
        "ws",
        "workspace",
        Some("abcdefgh"),
        backend.clone(),
    )];
    let signals = handler(&scratch, entries.clone(), FakeHost::default(), clock(&[AT]));
    let call = || {
        let answer = signals
            .call(json!({"tenant": "abcdefgh"}), &viewer())
            .unwrap();
        conforming(&answer);
        answer["replicas"][0].clone()
    };
    let row = call();
    assert_eq!(row["replica"], FC_JAIL);
    assert_eq!(row["backend"], "firecracker");
    assert_eq!(row["tenant"], "abcdefgh");
    assert_eq!(row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    assert_eq!(
        row["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
    assert_missing(&row, &["replica_drain_state"], "no_trusted_source");

    // An emptied jail: not running, and no longer evidence for the KV verdict.
    fs::write(jail.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
    let row = call();
    assert_missing(&row, &CGROUP_SIGNALS, "not_running");
    assert_missing(&row, &["kv_cache_usage_pct"], "no_trusted_source");

    // A jail that is gone, on a mounted cgroup v2 tree: ended.
    fs::remove_dir_all(&jail).unwrap();
    let row = call();
    assert_missing(&row, &CGROUP_SIGNALS, "not_running");
    assert_missing(&row, &["kv_cache_usage_pct"], "no_trusted_source");

    // The same absence on a tree that is not a mounted cgroupfs proves nothing.
    fs::remove_file(scratch.0.join("cgroup").join("cgroup.controllers")).unwrap();
    let row = call();
    assert_missing(&row, &CGROUP_SIGNALS, "unreadable");
    assert_missing(&row, &["kv_cache_usage_pct"], "no_trusted_source");
}

#[test]
fn a_firecracker_jail_that_cannot_be_looked_up_fails_closed() {
    let scratch = Scratch::new("fc-lookup");
    scratch.template("workspace", false);
    // `arca-fc` is a link to a tree that holds a populated jail: the lookup refuses it.
    let elsewhere = Scratch::new("fc-lookup-target");
    elsewhere.cgroup(&format!("arca-fc/{FC_JAIL}"));
    std::os::unix::fs::symlink(
        elsewhere.0.join("cgroup").join("arca-fc"),
        scratch.0.join("cgroup").join("arca-fc"),
    )
    .unwrap();
    let entries = vec![
        service(
            "ws",
            "workspace",
            None,
            json!({"backend": {"type": "firecracker", "rootfs": "workspace.ext4"}, "id": FC_ID}),
        ),
        // No service id, so no jail to look up.
        service(
            "noid",
            "workspace",
            None,
            json!({"backend": {"type": "firecracker", "rootfs": "workspace.ext4"}}),
        ),
    ];
    let answer = handler(&scratch, entries, FakeHost::default(), clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    for row in answer["replicas"].as_array().unwrap() {
        assert_missing(row, &CGROUP_SIGNALS, "unreadable");
        assert_missing(row, &["kv_cache_usage_pct"], "no_trusted_source");
    }
}

#[test]
fn a_virtual_machine_is_read_through_its_qemu_process_cgroup() {
    let scratch = Scratch::new("vm");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_vm");
    scratch.process(4242, "0::/lxc.payload.arcak-svc_vm\n");
    // QEMU left in the daemon's own cgroup: shared with Incus, so not the replica's.
    scratch.process(4343, "0::/system.slice/incus.service\n");
    let vm = |pid: u32| {
        let mut row = with_pid(running(plain_devices()), pid);
        row["type"] = json!("virtual-machine");
        row
    };
    let host =
        FakeHost::default()
            .with("arcak-svc", "vm", vm(4242))
            .with("arcak-svc", "shared", vm(4343));
    let vm_service = |name: &str| service(name, "web", None, json!({"vm": {"rootSize": "20GiB"}}));
    let answer = handler(
        &scratch,
        vec![vm_service("vm"), vm_service("shared")],
        host,
        clock(&[AT]),
    )
    .call(json!({}), &viewer())
    .unwrap();
    conforming(&answer);
    let shared = &answer["replicas"][0];
    assert_eq!(shared["service"], "shared");
    assert_missing(shared, &CGROUP_SIGNALS, "no_trusted_source");
    let row = &answer["replicas"][1];
    assert_eq!(row["backend"], "virtual-machine");
    assert_eq!(row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    assert_eq!(row["signals"]["replica_rss_watermark_ratio"]["value"], 0.4);
    assert_missing(row, &["replica_drain_state"], "no_trusted_source");
}

#[test]
fn a_nested_systemd_container_is_read_at_its_own_payload_cgroup() {
    let scratch = Scratch::new("nested");
    scratch.template("web", false);
    // The payload sits below a parent the host's Incus was given, and systemd in the guest moved init into
    // `init.scope`. The payload directory is the replica's; init.scope holds other figures.
    let payload = scratch.cgroup("incus.slice/lxc.payload.arcak-svc_web");
    fs::write(payload.join("memory.max"), "2000\n").unwrap();
    let scope = scratch.cgroup("incus.slice/lxc.payload.arcak-svc_web/init.scope");
    fs::write(scope.join("memory.max"), "10\n").unwrap();
    scratch.process(77, "0::/incus.slice/lxc.payload.arcak-svc_web/init.scope\n");
    // Its parent directory linked elsewhere: the walk refuses it.
    let elsewhere = Scratch::new("nested-target");
    elsewhere.cgroup("lxc.payload.arcak-svc_linked");
    std::os::unix::fs::symlink(
        elsewhere.0.join("cgroup"),
        scratch.0.join("cgroup").join("linked.slice"),
    )
    .unwrap();
    scratch.process(78, "0::/linked.slice/lxc.payload.arcak-svc_linked\n");
    // The root cgroup, a cgroup v1 line only, or a path that never names the instance: not its own.
    scratch.process(79, "0::/\n");
    scratch.process(80, "4:memory:/lxc.payload.arcak-svc_v1\n");
    scratch.process(81, "0::/lxc.payload.arcak-svc_other\n");
    for name in ["root", "v1", "misnamed"] {
        scratch.cgroup(&format!("lxc.payload.arcak-svc_{name}"));
    }
    let host = FakeHost::default()
        .with("arcak-svc", "web", with_pid(running(plain_devices()), 77))
        .with(
            "arcak-svc",
            "linked",
            with_pid(running(plain_devices()), 78),
        )
        .with("arcak-svc", "root", with_pid(running(plain_devices()), 79))
        .with("arcak-svc", "v1", with_pid(running(plain_devices()), 80))
        .with(
            "arcak-svc",
            "misnamed",
            with_pid(running(plain_devices()), 81),
        );
    let entries = ["web", "linked", "root", "v1", "misnamed"]
        .iter()
        .map(|name| service(name, "web", None, json!({})))
        .collect();
    let answer = handler(&scratch, entries, host, clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    let by_name = |name: &str| {
        answer["replicas"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["service"] == name)
            .unwrap()
            .clone()
    };
    // (600 - 200) / 2000: the payload's own memory.max, not init.scope's.
    assert_eq!(
        by_name("web")["signals"]["replica_rss_watermark_ratio"]["value"],
        0.2
    );
    assert_missing(&by_name("linked"), &CGROUP_SIGNALS, "unreadable");
    for name in ["root", "v1", "misnamed"] {
        assert_missing(&by_name(name), &CGROUP_SIGNALS, "no_trusted_source");
    }
}

#[test]
fn a_linked_payload_directory_inside_the_root_is_refused() {
    let scratch = Scratch::new("linked-payload");
    scratch.template("web", false);
    let elsewhere = Scratch::new("linked-payload-target");
    let target = elsewhere.cgroup("anything");
    std::os::unix::fs::symlink(
        &target,
        scratch.0.join("cgroup").join("lxc.payload.arcak-svc_web"),
    )
    .unwrap();
    let host = FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let answer = handler(
        &scratch,
        vec![service("web", "web", None, json!({}))],
        host,
        clock(&[AT]),
    )
    .call(json!({}), &viewer())
    .unwrap();
    assert_missing(&answer["replicas"][0], &CGROUP_SIGNALS, "unreadable");
}

#[test]
fn a_service_limited_token_reads_no_host_for_an_unlisted_service_or_group() {
    let scratch = Scratch::new("limited");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    scratch.cgroup("lxc.payload.arcak-svc_api");
    let host = FakeHost::default()
        .with("arcak-svc", "web", running(plain_devices()))
        .with("arcak-svc", "api", running(plain_devices()));
    let reads = Arc::clone(&host.reads);
    let recalls = Arc::new(AtomicUsize::new(0));
    let record = json!({
        "id": format!("grp_{}", "0".repeat(32)), "name": "front", "mode": "active",
        "members": [{"node": node(1).to_hex(), "service": "web"}, {"node": node(2).to_hex(), "service": "web"}],
        "coordinator": node(1).to_hex(), "rollout": {"order": [node(2).to_hex(), node(1).to_hex()], "settleSeconds": 30},
        "generation": 1
    });
    let entries = vec![
        service("web", "web", None, json!({})),
        service("api", "web", None, json!({})),
        entry("group-front", "arca.group", record),
    ];
    let signals = handler_counted(
        &scratch,
        entries,
        host,
        clock(&[AT]),
        true,
        Arc::clone(&recalls),
    );
    let limited = caller(
        Scope::Viewer,
        Limits {
            services: arca_api::limits::ServiceLimit::parse("api"),
            ..Limits::default()
        },
    );
    // `front` exists and its member `web` is not listed; `absent` does not exist. The token cannot tell them apart.
    let refusal = |group: &str| match signals.call(json!({"group": group}), &limited) {
        Err(CallError::Refused { code, message }) => (code, message),
        other => panic!("{group}: {other:?}"),
    };
    let unlisted = refusal("front");
    let absent = refusal("absent");
    assert_eq!(unlisted, absent);
    assert_eq!(unlisted.0, arca_api::refusals::GROUP_NOT_FORMED);
    // Neither the kernel's journal nor the host is asked of a service the token may not read.
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(recalls.load(Ordering::SeqCst), 0);
    // Naming an unlisted service reads nothing either; the listed one is recalled once and read before and after its
    // cgroup.
    let answer = signals.call(json!({"service": "web"}), &limited).unwrap();
    assert_eq!(answer["replicas"], json!([]));
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(recalls.load(Ordering::SeqCst), 0);
    let answer = signals.call(json!({}), &limited).unwrap();
    assert_eq!(answer["replicas"].as_array().unwrap().len(), 1);
    assert_eq!(answer["replicas"][0]["service"], "api");
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert_eq!(recalls.load(Ordering::SeqCst), 1);
    // An allowlist that names no service of this node: no recall and no host read at all, for a group or for every
    // service.
    let none = caller(
        Scope::Viewer,
        Limits {
            services: arca_api::limits::ServiceLimit::parse("elsewhere"),
            ..Limits::default()
        },
    );
    assert!(none.limits.services.is_some());
    if let Ok(answer) = signals.call(json!({}), &none) {
        assert_eq!(answer["replicas"], json!([]), "{answer}");
    }
    assert!(signals.call(json!({"group": "front"}), &none).is_err());
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert_eq!(recalls.load(Ordering::SeqCst), 1);
    // A token without a service list still gets the group's own refusal and its member.
    let answer = signals.call(json!({"group": "front"}), &viewer()).unwrap();
    assert_eq!(answer["replicas"][0]["service"], "web");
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
    let bridged = |network: &str| (network == "arcabr0").then(|| "bridge".to_string());
    assert_eq!(
        payload_name("default", "web").as_deref(),
        Some("lxc.payload.web")
    );
    assert_eq!(
        payload_name("arcak-t-abcdefgh", "web-abcdefgh").as_deref(),
        Some("lxc.payload.arcak-t-abcdefgh_web-abcdefgh")
    );
    for (project, name) in [
        ("..", "web"),
        ("p", "../x"),
        ("p/q", "web"),
        ("", "web"),
        ("p", ".hidden"),
    ] {
        assert_eq!(payload_name(project, name), None, "{project} {name}");
    }
    let payload = "lxc.payload.p_web";
    for (text, owned) in [
        ("0::/lxc.payload.p_web\n", Some(vec![payload])),
        ("0::/lxc.payload.p_web/init.scope\n", Some(vec![payload])),
        (
            "0::/a.slice/lxc.payload.p_web/lxc.payload.p_web\n",
            Some(vec!["a.slice", payload]),
        ),
        ("12:pids:/x\n0::/lxc.payload.p_web\n", Some(vec![payload])),
        ("0::/\n", None),
        ("0::/system.slice/incus.service\n", None),
        ("0::/lxc.payload.p_webx\n", None),
        ("0::/lxc.payload.p_web\n0::/lxc.payload.p_web\n", None),
        ("0::/../lxc.payload.p_web\n", None),
        ("0::lxc.payload.p_web\n", None),
        // Beneath another instance's payload: that instance's process, whatever it names below.
        ("0::/lxc.payload.p_other/lxc.payload.p_web\n", None),
        (
            "0::/a.slice/lxc.payload.p_other/x/lxc.payload.p_web\n",
            None,
        ),
        ("4:memory:/lxc.payload.p_web\n", None),
        ("", None),
    ] {
        assert_eq!(
            owned_cgroup(text, payload),
            owned.map(|parts| parts.into_iter().map(str::to_string).collect::<Vec<_>>()),
            "{text:?}"
        );
    }
    assert_eq!(jail_name(FC_ID).as_deref(), Some(FC_JAIL));
    // Only the form `arca-fc-helper` creates: 32 lower-case hex digits.
    for id in [
        "svc_../x",
        "0123",
        "svc_0123abcd",
        "svc_",
        "svc_0123456789ABCDEF0123456789abcdef",
        "svc_0123456789abcdef0123456789abcdef0",
        "svc_0123456789abcdef0123456789abcdeg",
        "0123456789abcdef0123456789abcdef",
    ] {
        assert_eq!(jail_name(id), None, "{id}");
    }
    // A record missing any of what a real answer has verifies nothing.
    for key in [
        "status",
        "type",
        "config",
        "expanded_config",
        "devices",
        "expanded_devices",
    ] {
        let mut row = running(json!({}));
        row.as_object_mut().unwrap().remove(key);
        assert_eq!(HostInstance::from_row(&row, &bridged), None, "{key}");
    }
    let mut row = with_pid(running(json!({})), 9);
    row["config"]["volatile.uuid"] = json!("u");
    row["config"][KERNEL_ENTRY_KEY] = json!("service-web");
    row["config"]["raw.lxc"] = json!("lxc.no_new_privs=1");
    assert_eq!(
        HostInstance::from_row(&row, &bridged),
        Some(HostInstance {
            live: true,
            kind: "container".into(),
            uuid: Some("u".into()),
            entry: Some("service-web".into()),
            placed_here: true,
            accelerator_free: true,
            raw_lxc: Some("lxc.no_new_privs=1".into()),
            pid: Some(9),
        })
    );
    // A standalone daemon says `none`, or nothing; a cluster member's name is another machine's placement.
    for (location, here) in [
        (json!("none"), true),
        (json!(""), true),
        (Value::Null, true),
        (json!("node2"), false),
        (json!(7), false),
    ] {
        let mut row = running(json!({}));
        row["location"] = location.clone();
        assert_eq!(
            HostInstance::from_row(&row, &bridged).map(|h| h.placed_here),
            Some(here),
            "{location}"
        );
    }
    for (status, live) in [
        ("Running", true),
        ("Ready", true),
        ("Stopped", false),
        ("Frozen", false),
        ("Error", false),
    ] {
        assert_eq!(
            HostInstance::from_row(&with_status(running(json!({})), status), &bridged)
                .map(|h| h.live),
            Some(live),
            "{status}"
        );
    }
    assert_eq!(
        HostInstance::from_row(&with_pid(running(json!({})), 0), &bridged).and_then(|h| h.pid),
        None
    );
}

/// One container `name`'s answer row, from a handler over the one service and `host`.
fn one_row(scratch: &Scratch, name: &str, host: FakeHost) -> Value {
    let answer = handler(
        scratch,
        vec![service(name, "web", None, json!({}))],
        host,
        clock(&[AT]),
    )
    .call(json!({}), &viewer())
    .unwrap();
    conforming(&answer);
    answer["replicas"][0].clone()
}

#[test]
fn an_instance_a_cluster_places_on_another_member_is_never_read_here() {
    let scratch = Scratch::new("location");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    // The contacted daemon is local, but it forwarded the request: the process id is another member's.
    let mut row = running(plain_devices());
    row["location"] = json!("node2");
    let forwarded = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", row),
    );
    assert_missing(&forwarded, &CGROUP_SIGNALS, "no_trusted_source");
    assert_missing(&forwarded, &["kv_cache_usage_pct"], "no_trusted_source");
    // A standalone daemon answers `none`: read as before.
    let mut row = running(plain_devices());
    row["location"] = json!("none");
    let standalone = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", row),
    );
    assert_eq!(
        standalone["signals"]["cgroup_memory_psi_some_avg10"]["value"],
        2.5
    );
    assert_eq!(
        standalone["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
}

#[test]
fn without_a_process_id_from_incus_no_cgroup_is_owned() {
    let scratch = Scratch::new("no-pid");
    scratch.template("web", false);
    // The payload cgroup exists by its name, and still proves nothing without the host's process in it.
    scratch.cgroup("lxc.payload.arcak-svc_web");
    for row in [
        without_pid(running(plain_devices())),
        with_pid(running(plain_devices()), 0),
    ] {
        let answer = one_row(
            &scratch,
            "web",
            FakeHost::default().with("arcak-svc", "web", row),
        );
        assert_missing(&answer, &CGROUP_SIGNALS, "no_trusted_source");
        assert_missing(&answer, &["kv_cache_usage_pct"], "no_trusted_source");
    }
    // A process id whose `/proc` entry is gone: no ownership either.
    let answer = one_row(
        &scratch,
        "web",
        FakeHost::default().with(
            "arcak-svc",
            "web",
            with_pid(running(plain_devices()), 31_337),
        ),
    );
    assert_missing(&answer, &CGROUP_SIGNALS, "no_trusted_source");
}

#[test]
fn a_process_beneath_another_instances_payload_is_not_this_ones() {
    let scratch = Scratch::new("foreign-outer");
    scratch.template("web", false);
    // A reused process id now in another instance's payload, below which a cgroup happens to carry this one's name.
    scratch.cgroup("lxc.payload.arcak-svc_other/lxc.payload.arcak-svc_web");
    scratch.cgroup("lxc.payload.arcak-svc_web");
    scratch.process(
        900,
        "0::/lxc.payload.arcak-svc_other/lxc.payload.arcak-svc_web\n",
    );
    let answer = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", with_pid(running(plain_devices()), 900)),
    );
    assert_missing(&answer, &CGROUP_SIGNALS, "no_trusted_source");
    assert_missing(&answer, &["kv_cache_usage_pct"], "no_trusted_source");
}

/// `/proc/<pid>/stat` with the start time `start`, and a command that holds a space and a parenthesis.
fn stat(pid: u32, start: u64) -> String {
    format!(
        "{pid} (my (init) x) S 1 {pid} {pid} 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 {start} 1000 10 18446744073709551615\n"
    )
}

#[test]
fn an_instance_that_changes_across_its_read_yields_no_trusted_source() {
    let scratch = Scratch::new("recheck");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let cgroup = "0::/lxc.payload.arcak-svc_web\n";
    for pid in [700, 701] {
        scratch.process(pid, cgroup);
    }
    let first = with_pid(running(plain_devices()), 700);
    // Recreated under the same name while its cgroup was read: another UUID, another process, another type, another
    // entry mark, or a device added.
    let mut recreated = first.clone();
    recreated["config"]["volatile.uuid"] = json!("uuid-of-another-create");
    let moved = with_pid(running(plain_devices()), 701);
    let mut retyped = first.clone();
    retyped["type"] = json!("virtual-machine");
    let mut remarked = first.clone();
    remarked["config"][KERNEL_ENTRY_KEY] = json!("service-someone-else");
    let mut gpu = with_pid(running(plain_devices()), 700);
    gpu["devices"]["gpu"] = json!({"type": "gpu"});
    gpu["expanded_devices"]["gpu"] = json!({"type": "gpu"});
    for (what, later) in [
        ("recreated", recreated),
        ("moved", moved),
        ("retyped", retyped),
        ("remarked", remarked),
        ("gpu", gpu),
    ] {
        let host = FakeHost::default()
            .with("arcak-svc", "web", first.clone())
            .later("arcak-svc", "web", later);
        let answer = one_row(&scratch, "web", host);
        assert_missing(&answer, &CGROUP_SIGNALS, "no_trusted_source");
        assert_missing(&answer, &["kv_cache_usage_pct"], "no_trusted_source");
        let _ = what;
    }
    // Unchanged: read as before.
    let answer = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", first.clone()),
    );
    assert_eq!(
        answer["signals"]["cgroup_memory_psi_some_avg10"]["value"],
        2.5
    );
}

#[test]
fn a_process_id_reused_across_the_read_yields_no_trusted_source() {
    let scratch = Scratch::new("pid-reuse");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    scratch.process(800, "0::/lxc.payload.arcak-svc_web\n");
    let stat_path = scratch.0.join("proc/800/stat");
    fs::write(&stat_path, stat(800, 4_242)).unwrap();
    let row = with_pid(running(plain_devices()), 800);
    // Steady: the start time reads the same before and after.
    let answer = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", row.clone()),
    );
    assert_eq!(
        answer["signals"]["cgroup_memory_psi_some_avg10"]["value"],
        2.5
    );
    assert_eq!(
        answer["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
    // The process ended and its id went to a later process while the cgroup was read.
    let reused = stat_path.clone();
    let host = FakeHost::default()
        .with("arcak-svc", "web", row.clone())
        .on_read(move |_, before| {
            if before == 1 {
                fs::write(&reused, stat(800, 9_999)).unwrap();
            }
        });
    let answer = one_row(&scratch, "web", host);
    assert_missing(&answer, &CGROUP_SIGNALS, "no_trusted_source");
    assert_missing(&answer, &["kv_cache_usage_pct"], "no_trusted_source");
    // A stat the host cannot parse proves nothing.
    fs::write(&stat_path, "800 (init S 1\n").unwrap();
    let answer = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", row),
    );
    assert_missing(&answer, &CGROUP_SIGNALS, "no_trusted_source");
    assert_eq!(start_time(&stat(1, 77)), Some(77));
}

#[test]
fn only_a_software_nic_and_a_legal_disk_shape_leave_kv_not_applicable() {
    let scratch = Scratch::new("nic-disk");
    let with = |extra: Value| {
        let mut devices = plain_devices();
        for (key, value) in extra.as_object().cloned().unwrap() {
            devices[key] = value;
        }
        running(devices)
    };
    let vm = |extra: Value| {
        let mut row = with(extra);
        row["type"] = json!("virtual-machine");
        row
    };
    let rows: Vec<(&str, Value, bool, bool)> = vec![
        // (name, row, a virtual machine, KV not applicable)
        (
            "bridged",
            with(json!({"eth1": {"type": "nic", "nictype": "bridged", "parent": "br0"}})),
            false,
            true,
        ),
        (
            "routed",
            with(json!({"eth1": {"type": "nic", "nictype": "routed"}})),
            false,
            true,
        ),
        (
            "macvlan",
            with(json!({"eth1": {"type": "nic", "nictype": "macvlan", "parent": "eno1"}})),
            false,
            true,
        ),
        (
            "ipvlan",
            with(json!({"eth1": {"type": "nic", "nictype": "ipvlan", "parent": "eno1"}})),
            false,
            true,
        ),
        (
            "ovnnet",
            with(json!({"eth1": {"type": "nic", "network": "ovn0"}})),
            false,
            true,
        ),
        (
            "physical",
            with(json!({"eth1": {"type": "nic", "nictype": "physical", "parent": "eno2"}})),
            false,
            false,
        ),
        (
            "sriov",
            vm(json!({"eth1": {"type": "nic", "nictype": "sriov", "parent": "eno3"}})),
            true,
            false,
        ),
        (
            "sriovnet",
            vm(json!({"eth1": {"type": "nic", "network": "vfs"}})),
            true,
            false,
        ),
        (
            "physnet",
            with(json!({"eth1": {"type": "nic", "network": "uplink"}})),
            false,
            false,
        ),
        (
            "unknownnet",
            with(json!({"eth1": {"type": "nic", "network": "unread"}})),
            false,
            false,
        ),
        (
            "notype",
            with(json!({"eth1": {"type": "nic", "parent": "br0"}})),
            false,
            false,
        ),
        (
            "oddtype",
            with(json!({"eth1": {"type": "nic", "nictype": "p2p-accel"}})),
            false,
            false,
        ),
        (
            "both",
            with(json!({"eth1": {"type": "nic", "nictype": "bridged", "network": "arcabr0"}})),
            false,
            false,
        ),
        // A virtual machine's generated configuration drive, with no pool: Incus's own.
        (
            "vmdrive",
            vm(json!({"config": {"type": "disk", "source": "cloud-init:config"}})),
            true,
            true,
        ),
        (
            "vmagent",
            vm(json!({"agent": {"type": "disk", "source": "agent:config"}})),
            true,
            true,
        ),
        // The same on a container, or with a pool: not a shape Incus generates.
        (
            "ctdrive",
            with(json!({"config": {"type": "disk", "source": "cloud-init:config"}})),
            false,
            false,
        ),
        (
            "pooldrive",
            vm(json!({"config": {"type": "disk", "source": "agent:config", "pool": "default"}})),
            true,
            false,
        ),
        // A pooled disk off the root that names no volume, a root with a source, an empty pool.
        (
            "nosource",
            with(json!({"data": {"type": "disk", "pool": "default", "path": "/data"}})),
            false,
            false,
        ),
        (
            "rootsource",
            with(
                json!({"root": {"type": "disk", "path": "/", "pool": "default", "source": "vol"}}),
            ),
            false,
            false,
        ),
        (
            "emptypool",
            with(json!({"data": {"type": "disk", "pool": "", "source": "data", "path": "/data"}})),
            false,
            false,
        ),
        (
            "nopool",
            with(json!({"root": {"type": "disk", "path": "/"}})),
            false,
            false,
        ),
        (
            "emptysource",
            with(json!({"data": {"type": "disk", "pool": "default", "source": "", "path": "/d"}})),
            false,
            false,
        ),
    ];
    let mut host = FakeHost::default()
        .network("ovn0", "ovn")
        .network("vfs", "sriov")
        .network("uplink", "physical");
    let mut entries = Vec::new();
    for (name, row, is_vm, _) in &rows {
        scratch.cgroup(&format!("lxc.payload.arcak-svc_{name}"));
        host = host.with("arcak-svc", name, row.clone());
        let extra = if *is_vm {
            json!({"vm": {"rootSize": "20GiB"}})
        } else {
            json!({})
        };
        entries.push(service(name, "web", None, extra));
    }
    let answer = handler(&scratch, entries, host, clock(&[AT]))
        .call(json!({}), &viewer())
        .unwrap();
    conforming(&answer);
    for row in answer["replicas"].as_array().unwrap() {
        let name = row["service"].as_str().unwrap();
        let (_, _, _, plain) = rows.iter().find(|(n, ..)| *n == name).unwrap();
        let kv = &row["signals"]["kv_cache_usage_pct"];
        if *plain {
            assert_eq!(kv["status"], "not_applicable", "{name}: {row}");
        } else {
            assert_eq!(kv["status"], "missing", "{name}: {row}");
            assert_eq!(kv["reason"], "no_trusted_source", "{name}: {row}");
        }
    }
}

#[test]
fn kv_stays_missing_while_the_services_config_may_be_ahead_of_its_process() {
    let scratch = Scratch::new("unsettled");
    scratch.template("web", false);
    for name in ["busy", "drifted", "steady"] {
        scratch.cgroup(&format!("lxc.payload.arcak-svc_{name}"));
    }
    // `drifted`'s instance no longer carries the raw LXC its record applies: an edit not booted yet.
    let host = FakeHost::default()
        .with("arcak-svc", "busy", running(plain_devices()))
        .with("arcak-svc", "drifted", running(plain_devices()))
        .with("arcak-svc", "steady", running(plain_devices()));
    let entries = vec![
        service("busy", "web", None, json!({})),
        service("drifted", "web", None, json!({"noNewPrivileges": true})),
        service("steady", "web", None, json!({})),
    ];
    let signals = handler(&scratch, entries, host, clock(&[AT]));
    // An update or reconfigure of `busy` is running (or a plan for it is pending).
    let busy = EntryId(crate::service::entry_id(None, "busy"));
    let recall = Arc::clone(&signals.recall);
    let signals = ReplicaSignals {
        recall: Arc::new(move |entry: &EntryId, instance: &str| {
            let mut recorded = recall(entry, instance)?;
            recorded.unsettled = *entry == busy;
            Ok(recorded)
        }),
        ..signals
    };
    let answer = signals.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    let by_name = |name: &str| {
        answer["replicas"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["service"] == name)
            .unwrap()
            .clone()
    };
    for name in ["busy", "drifted"] {
        let row = by_name(name);
        assert_missing(&row, &["kv_cache_usage_pct"], "no_trusted_source");
        // The host's own figures are still read.
        assert_eq!(row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    }
    assert_eq!(
        by_name("steady")["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
}
