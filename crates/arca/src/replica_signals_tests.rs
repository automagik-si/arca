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

    /// The host's `/proc/<pid>/cgroup` of one process, and its `/proc/<pid>/stat`, as a live process has both.
    fn process(&self, pid: u32, cgroup: &str) {
        self.process_without_stat(pid, cgroup);
        fs::write(
            self.0.join("proc").join(pid.to_string()).join("stat"),
            stat(pid, 1_000),
        )
        .unwrap();
    }

    /// The host's `/proc/<pid>/cgroup` of one process whose `/proc/<pid>/stat` cannot be read.
    fn process_without_stat(&self, pid: u32, cgroup: &str) {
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
    /// The networks by name, as `GET /1.0/networks/<name>` answers for each.
    networks: BTreeMap<String, Value>,
    /// What `GET /1.0` says of the daemon's clustering.
    placement: DaemonPlacement,
    reads: Arc<AtomicUsize>,
    seen: Mutex<BTreeMap<(String, String), usize>>,
    on_read: Option<OnRead>,
}

impl Default for FakeHost {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            later: BTreeMap::new(),
            networks: BTreeMap::from([("arcabr0".to_string(), network_row("arcabr0", "bridge"))]),
            placement: DaemonPlacement::Standalone,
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

    /// A managed network of the Incus type `kind`.
    fn network(mut self, name: &str, kind: &str) -> Self {
        self.networks.insert(name.into(), network_row(name, kind));
        self
    }

    /// A network as Incus answers `GET /1.0/networks/<name>` for it, whole.
    fn network_answer(mut self, name: &str, row: Value) -> Self {
        self.networks.insert(name.into(), row);
        self
    }

    fn placement(mut self, placement: DaemonPlacement) -> Self {
        self.placement = placement;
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
        HostInstance::from_row(row, &self.placement, &|network| {
            self.networks.get(network).and_then(managed_network_type)
        })
    }
}

/// A managed network's `GET /1.0/networks/<name>` answer, as Incus gives it.
fn network_row(name: &str, kind: &str) -> Value {
    json!({
        "name": name, "type": kind, "managed": true, "status": "Created",
        "config": {}, "description": "", "locations": ["none"], "project": "default", "used_by": []
    })
}

/// A running container's full Incus record, with `devices` as both its own and its expanded devices and the `default`
/// profile. Its identity (the UUID and entry mark) is filled in by [`handler`] for the service it belongs to, unless
/// the row names its own.
fn running(devices: Value) -> Value {
    json!({
        "status": "Running", "type": "container",
        "config": {}, "expanded_config": {},
        "devices": devices.clone(), "expanded_devices": devices,
        "profiles": ["default"],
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

/// A clock that answers each value in turn and then keeps answering the last, its wall and monotonic times alike.
fn clock(values: &[u64]) -> SampleClock {
    let readings: Vec<(u64, u64)> = values.iter().map(|value| (*value, *value)).collect();
    dual_clock(&readings)
}

/// A clock that answers each `(wall, monotonic)` reading in turn and then keeps answering the last.
fn dual_clock(readings: &[(u64, u64)]) -> SampleClock {
    let queue = Mutex::new(readings.iter().copied().collect::<VecDeque<(u64, u64)>>());
    Arc::new(move || {
        let mut queue = queue.lock().unwrap();
        let (wall_ms, mono_ms) = if queue.len() > 1 {
            queue.pop_front().unwrap()
        } else {
            *queue.front().unwrap()
        };
        ClockReading { wall_ms, mono_ms }
    })
}

/// The handler on a node whose metrics source is a settled local daemon.
fn handler(
    scratch: &Scratch,
    entries: Vec<Entry>,
    host: FakeHost,
    clock: SampleClock,
) -> ReplicaSignals {
    handler_at(scratch, entries, host, clock, true)
}

fn handler_at(
    scratch: &Scratch,
    entries: Vec<Entry>,
    host: FakeHost,
    clock: SampleClock,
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
    clock: SampleClock,
    local: bool,
    recalls: Arc<AtomicUsize>,
) -> ReplicaSignals {
    let mut uuids = BTreeMap::new();
    let mut configs = BTreeMap::new();
    let mut next_pid = 5_000;
    for entry in &entries {
        let Ok(config) = serde_json::from_value::<ServiceConfig>(entry.config.clone()) else {
            continue;
        };
        uuids.insert(entry.id.clone(), uuid_of(&config.instance));
        configs.insert(entry.id.clone(), entry.config.clone());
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
                own.entry(crate::service::TEMPLATE_KEY)
                    .or_insert_with(|| json!(config.template));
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
            config: configs.get(entry).cloned(),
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
    let row = &answer["replicas"][0];
    assert_eq!(
        row["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
    // Its time is the older input's, the record's: 0.5 s of life left, never the 9.5 s the host read would claim.
    assert_eq!(
        row["signals"]["kv_cache_usage_pct"]["measuredAt"],
        iso_utc(AT + 1_000)
    );
    assert_eq!(row["measuredAt"], iso_utc(AT + 10_000));
    assert_eq!(
        row["signals"]["cgroup_memory_psi_some_avg10"]["measuredAt"],
        iso_utc(AT + 10_000)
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
    // A stopped replica serves nothing, and its record proves nothing of the boot it will get: never exempt.
    assert_missing(down, &["kv_cache_usage_pct"], "not_running");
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
    // A remote Incus record of plain devices says nothing of what the running boot applied, and a jail this host cannot
    // see verifies nothing: neither is ever exempt.
    let rows = answer["replicas"].as_array().unwrap();
    assert_eq!(rows[0]["service"], "web");
    assert_missing(&rows[0], &["kv_cache_usage_pct"], "no_trusted_source");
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

    // An emptied jail: not running, its KV cache included, as a stopped Incus instance.
    fs::write(jail.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
    let row = call();
    assert_missing(&row, &CGROUP_SIGNALS, "not_running");
    assert_missing(&row, &["kv_cache_usage_pct"], "not_running");

    // A jail that is gone, on a mounted cgroup v2 tree: ended.
    fs::remove_dir_all(&jail).unwrap();
    let row = call();
    assert_missing(&row, &CGROUP_SIGNALS, "not_running");
    assert_missing(&row, &["kv_cache_usage_pct"], "not_running");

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
    // Naming an unlisted service reads nothing either; the listed one is recalled before and after its host I/O and
    // read from Incus before and after its cgroup.
    let answer = signals.call(json!({"service": "web"}), &limited).unwrap();
    assert_eq!(answer["replicas"], json!([]));
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(recalls.load(Ordering::SeqCst), 0);
    let answer = signals.call(json!({}), &limited).unwrap();
    assert_eq!(answer["replicas"].as_array().unwrap().len(), 1);
    assert_eq!(answer["replicas"][0]["service"], "api");
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert_eq!(recalls.load(Ordering::SeqCst), 2);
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
    assert_eq!(recalls.load(Ordering::SeqCst), 2);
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
    let bridged = |network: &str| (network == "arcabr0").then(|| "bridged".to_string());
    let here = DaemonPlacement::Standalone;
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
        "profiles",
    ] {
        let mut row = running(json!({}));
        row.as_object_mut().unwrap().remove(key);
        assert_eq!(HostInstance::from_row(&row, &here, &bridged), None, "{key}");
    }
    // Astra round 5 #3: profiles are a list of names, or nothing verifies: null, another type, a name that is not a
    // string.
    for profiles in [
        json!(null),
        json!("default"),
        json!({"default": true}),
        json!(["default", 7]),
        json!([null]),
        json!([["default"]]),
    ] {
        let mut row = running(json!({}));
        row["profiles"] = profiles.clone();
        assert_eq!(
            HostInstance::from_row(&row, &here, &bridged),
            None,
            "{profiles}"
        );
    }
    // An empty list is a list: a virtual machine may have no profile.
    let mut bare = running(json!({}));
    bare["type"] = json!("virtual-machine");
    bare["profiles"] = json!([]);
    assert_eq!(
        HostInstance::from_row(&bare, &here, &bridged).map(|h| h.profiles),
        Some(Vec::<String>::new())
    );
    let mut row = with_pid(running(json!({})), 9);
    row["config"]["volatile.uuid"] = json!("u");
    row["config"][KERNEL_ENTRY_KEY] = json!("service-web");
    row["config"]["raw.lxc"] = json!("lxc.no_new_privs=1");
    row["config"]["user.arca.template"] = json!("web");
    row["profiles"] = json!(["arca-service"]);
    assert_eq!(
        HostInstance::from_row(&row, &here, &bridged),
        Some(HostInstance {
            power: PowerState::Live,
            kind: "container".into(),
            uuid: Some("u".into()),
            entry: Some("service-web".into()),
            placed_here: true,
            accelerator_free: true,
            raw_lxc: Some("lxc.no_new_privs=1".into()),
            raw_lxc_mark: MarkValue::Absent,
            template: MarkValue::Text("web".into()),
            pid: Some(9),
            devices: Map::new(),
            expanded_devices: Map::new(),
            profiles: vec!["arca-service".to_string()],
        })
    );
    for (status, power) in [
        ("Running", PowerState::Live),
        ("Ready", PowerState::Live),
        ("Stopped", PowerState::Stopped),
        ("Frozen", PowerState::Indeterminate),
        ("Starting", PowerState::Indeterminate),
        ("Stopping", PowerState::Indeterminate),
        ("Error", PowerState::Indeterminate),
        ("Something", PowerState::Indeterminate),
    ] {
        assert_eq!(
            HostInstance::from_row(&with_status(running(json!({})), status), &here, &bridged)
                .map(|h| h.power),
            Some(power),
            "{status}"
        );
    }
    assert_eq!(
        HostInstance::from_row(&with_pid(running(json!({})), 0), &here, &bridged)
            .and_then(|h| h.pid),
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
fn the_daemon_placement_comes_from_its_server_document() {
    let server = |environment: Value| json!({"api_version": "1.0", "environment": environment});
    for (document, placement) in [
        (
            server(json!({"server_clustered": false, "server_name": "host1"})),
            DaemonPlacement::Standalone,
        ),
        (
            server(json!({"server_clustered": false})),
            DaemonPlacement::Standalone,
        ),
        (
            server(json!({"server_clustered": true, "server_name": "node1"})),
            DaemonPlacement::Clustered {
                member: "node1".into(),
            },
        ),
        // A cluster member literally named `none` is still a member, never the standalone sentinel.
        (
            server(json!({"server_clustered": true, "server_name": "none"})),
            DaemonPlacement::Clustered {
                member: "none".into(),
            },
        ),
        // Clustered without its own name, clustering unsaid or not a boolean, or no document at all: nothing is here.
        (
            server(json!({"server_clustered": true, "server_name": ""})),
            DaemonPlacement::Unknown,
        ),
        (
            server(json!({"server_clustered": true})),
            DaemonPlacement::Unknown,
        ),
        (
            server(json!({"server_clustered": true, "server_name": 7})),
            DaemonPlacement::Unknown,
        ),
        (
            server(json!({"server_name": "host1"})),
            DaemonPlacement::Unknown,
        ),
        (
            server(json!({"server_clustered": "false"})),
            DaemonPlacement::Unknown,
        ),
        (json!({"api_version": "1.0"}), DaemonPlacement::Unknown),
        (Value::Null, DaemonPlacement::Unknown),
    ] {
        assert_eq!(
            DaemonPlacement::from_server(&document),
            placement,
            "{document}"
        );
    }
    let bridged = |_: &str| Some("bridged".to_string());
    let member = DaemonPlacement::Clustered {
        member: "node1".into(),
    };
    let named_none = DaemonPlacement::Clustered {
        member: "none".into(),
    };
    let absent = Value::String("(absent)".into());
    for (placement, location, here) in [
        // A standalone daemon names no member: absent, null, empty or `none`.
        (&DaemonPlacement::Standalone, absent.clone(), true),
        (&DaemonPlacement::Standalone, Value::Null, true),
        (&DaemonPlacement::Standalone, json!(""), true),
        (&DaemonPlacement::Standalone, json!("none"), true),
        (&DaemonPlacement::Standalone, json!("node2"), false),
        (&DaemonPlacement::Standalone, json!(7), false),
        // A cluster member places here only an instance located on itself, by name.
        (&member, json!("node1"), true),
        (&member, json!("node2"), false),
        (&member, json!("none"), false),
        (&member, json!(""), false),
        (&member, Value::Null, false),
        (&member, absent.clone(), false),
        (&member, json!(["node1"]), false),
        (&named_none, json!("none"), true),
        (&named_none, absent.clone(), false),
        // A daemon whose clustering is unknown places nothing.
        (&DaemonPlacement::Unknown, absent.clone(), false),
        (&DaemonPlacement::Unknown, json!("none"), false),
        (&DaemonPlacement::Unknown, json!("node1"), false),
    ] {
        let mut row = running(json!({}));
        if location != absent {
            row["location"] = location.clone();
        }
        assert_eq!(
            HostInstance::from_row(&row, placement, &bridged).map(|h| h.placed_here),
            Some(here),
            "{placement:?} {location}"
        );
    }
}

#[test]
fn an_instance_is_read_only_where_the_contacted_daemon_places_it() {
    let scratch = Scratch::new("location");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let located = |location: Option<Value>| {
        let mut row = running(plain_devices());
        if let Some(location) = location {
            row["location"] = location;
        }
        row
    };
    let member = |name: &str| DaemonPlacement::Clustered {
        member: name.into(),
    };
    let cases: Vec<(&str, DaemonPlacement, Option<Value>, bool)> = vec![
        (
            "standalone, absent",
            DaemonPlacement::Standalone,
            None,
            true,
        ),
        (
            "standalone, null",
            DaemonPlacement::Standalone,
            Some(Value::Null),
            true,
        ),
        (
            "standalone, empty",
            DaemonPlacement::Standalone,
            Some(json!("")),
            true,
        ),
        (
            "standalone, none",
            DaemonPlacement::Standalone,
            Some(json!("none")),
            true,
        ),
        (
            "standalone, a member",
            DaemonPlacement::Standalone,
            Some(json!("node2")),
            false,
        ),
        // The verified local member answers for its own instance.
        (
            "member, itself",
            member("node1"),
            Some(json!("node1")),
            true,
        ),
        // A remote member named `none`, or no location from a clustered daemon: forwarded, never this host's.
        ("member, none", member("node1"), Some(json!("none")), false),
        ("member, empty", member("node1"), Some(json!("")), false),
        ("member, null", member("node1"), Some(Value::Null), false),
        ("member, absent", member("node1"), None, false),
        (
            "member, another",
            member("node1"),
            Some(json!("node2")),
            false,
        ),
        ("unknown, absent", DaemonPlacement::Unknown, None, false),
        (
            "unknown, none",
            DaemonPlacement::Unknown,
            Some(json!("none")),
            false,
        ),
    ];
    for (what, placement, location, here) in cases {
        let host =
            FakeHost::default()
                .placement(placement)
                .with("arcak-svc", "web", located(location));
        let row = one_row(&scratch, "web", host);
        if here {
            assert_eq!(
                row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5,
                "{what}: {row}"
            );
            assert_eq!(
                row["signals"]["kv_cache_usage_pct"]["status"], "not_applicable",
                "{what}: {row}"
            );
        } else {
            assert_missing(&row, &CGROUP_SIGNALS, "no_trusted_source");
            assert_missing(&row, &["kv_cache_usage_pct"], "no_trusted_source");
        }
    }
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
    assert_eq!(start_time(&stat(1, 77), 1), Some(77));
}

#[test]
fn a_stat_is_read_only_for_its_own_process_id_and_command() {
    // The command may hold spaces and parentheses, a closing one included: the fields are counted after the last.
    assert_eq!(start_time(&stat(812, 77), 812), Some(77));
    let tail = " S 1 1 1 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 77 1000 10 1\n";
    assert_eq!(start_time(&format!("5 (a) b ) c){tail}"), 5), Some(77));
    assert_eq!(start_time(&format!("5 ()){tail}"), 5), Some(77));
    for (text, why) in [
        (format!("(init){tail}"), "no process id"),
        (format!(" (init){tail}"), "an empty process id"),
        (format!("6 (init){tail}"), "another process id"),
        (format!("+5 (init){tail}"), "a signed process id"),
        (
            format!("05x (init){tail}"),
            "a process id that is not a number",
        ),
        (format!("05 (init){tail}"), "a zero-padded process id"),
        (format!("005 (init){tail}"), "a process id padded twice"),
        (format!("5 init){tail}"), "no opening parenthesis"),
        (format!("5init){tail}"), "no space before the command"),
        (format!("5 (init{tail}"), "no closing parenthesis"),
        ("5 (init) S 1".to_string(), "too few fields"),
        (
            format!("5 (init){}", tail.replace(" 77 ", " x ")),
            "a start time that is not a number",
        ),
    ] {
        assert_eq!(start_time(&text, 5), None, "{why}: {text}");
    }
}

#[test]
fn a_mark_that_is_not_a_string_is_never_arcas() {
    let here = DaemonPlacement::Standalone;
    let bridged = |_: &str| Some("bridged".to_string());
    let host = |marks: Value| {
        let mut row = running(json!({}));
        for (key, value) in marks.as_object().unwrap() {
            row["config"][key] = value.clone();
        }
        HostInstance::from_row(&row, &here, &bridged).expect("a whole record")
    };
    let template = crate::service::TEMPLATE_KEY;
    let raw = crate::service::RAW_LXC_KEY;
    assert_eq!(host(json!({})).template, MarkValue::Absent);
    assert_eq!(host(json!({})).raw_lxc_mark, MarkValue::Absent);
    assert_eq!(
        host(json!({ template: "web" })).template,
        MarkValue::Text("web".into())
    );
    for value in [
        json!(null),
        json!(1),
        json!(true),
        json!(["web"]),
        json!({"web": 1}),
    ] {
        assert_eq!(
            host(json!({ template: value.clone() })).template,
            MarkValue::Invalid
        );
        assert_eq!(
            host(json!({ raw: value.clone() })).raw_lxc_mark,
            MarkValue::Invalid
        );
        // Absent and invalid are two incarnations' records, never one.
        assert!(!host(json!({})).same_incarnation(&host(json!({ raw: value.clone() }))));
        assert!(!host(json!({})).same_incarnation(&host(json!({ template: value.clone() }))));
    }
    // An invalid mark matches no record: not the template's name, not an absent raw LXC mark, not an adopted service.
    let config: ServiceConfig =
        serde_json::from_value(service("web", "web", None, json!({})).config).unwrap();
    let mut adopted = config.clone();
    adopted.adopted = true;
    assert!(arca_managed(
        &host(json!({ template: "web" })),
        &config,
        Backend::Container
    ));
    assert!(arca_managed(&host(json!({})), &adopted, Backend::Container));
    for value in [json!(null), json!(7)] {
        let invalid_template = host(json!({ template: value.clone() }));
        assert!(!arca_managed(
            &invalid_template,
            &config,
            Backend::Container
        ));
        assert!(!arca_managed(
            &invalid_template,
            &adopted,
            Backend::Container
        ));
        let invalid_raw = host(json!({ template: "web", raw: value }));
        assert!(!arca_managed(&invalid_raw, &config, Backend::Container));
        // Astra round 5: a virtual machine's raw LXC is not compared, but a malformed mark on it is not Arca's either.
        assert!(!arca_managed(
            &invalid_raw,
            &config,
            Backend::VirtualMachine
        ));
        assert!(!arca_managed(
            &invalid_raw,
            &adopted,
            Backend::VirtualMachine
        ));
    }
    assert!(arca_managed(
        &host(json!({ template: "web" })),
        &config,
        Backend::VirtualMachine
    ));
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

#[test]
fn a_process_whose_start_time_cannot_be_read_owns_nothing() {
    let scratch = Scratch::new("no-stat");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let cgroup = "0::/lxc.payload.arcak-svc_web\n";
    // No `/proc/<pid>/stat` at all: the process's generation is unknown, so a reused id could not be told apart.
    scratch.process_without_stat(810, cgroup);
    let answer = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", with_pid(running(plain_devices()), 810)),
    );
    assert_missing(&answer, &CGROUP_SIGNALS, "no_trusted_source");
    assert_missing(&answer, &["kv_cache_usage_pct"], "no_trusted_source");
    // A `stat` that is there and cannot be read as a file: the same.
    scratch.process_without_stat(811, cgroup);
    fs::create_dir(scratch.0.join("proc/811/stat")).unwrap();
    let answer = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", with_pid(running(plain_devices()), 811)),
    );
    assert_missing(&answer, &CGROUP_SIGNALS, "no_trusted_source");
    assert_missing(&answer, &["kv_cache_usage_pct"], "no_trusted_source");
    // Readable before the cgroup read, lost or garbled by the time the instance is read again: the process that was
    // read cannot be shown to be the one still there.
    for (what, after) in [("gone", None), ("garbled", Some("812 (init S 1\n"))] {
        scratch.process(812, cgroup);
        let stat_path = scratch.0.join("proc/812/stat");
        let host = FakeHost::default()
            .with("arcak-svc", "web", with_pid(running(plain_devices()), 812))
            .on_read(move |_, before| {
                if before == 1 {
                    match after {
                        None => fs::remove_file(&stat_path).unwrap(),
                        Some(text) => fs::write(&stat_path, text).unwrap(),
                    }
                }
            });
        let answer = one_row(&scratch, "web", host);
        assert_missing(&answer, &CGROUP_SIGNALS, "no_trusted_source");
        assert_missing(&answer, &["kv_cache_usage_pct"], "no_trusted_source");
        let _ = what;
    }
    // With its start time steady before and after, the same process is read.
    scratch.process(813, cgroup);
    let answer = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", with_pid(running(plain_devices()), 813)),
    );
    assert_eq!(
        answer["signals"]["cgroup_memory_psi_some_avg10"]["value"],
        2.5
    );
    assert_eq!(
        answer["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
}

#[test]
fn a_nics_network_counts_only_when_incus_says_it_is_managed() {
    let row = |extra: Value| {
        let mut row = network_row("n", "bridge");
        for (key, value) in extra.as_object().cloned().unwrap() {
            row[key] = value;
        }
        row
    };
    let without_managed = {
        let mut row = network_row("n", "bridge");
        row.as_object_mut().unwrap().remove("managed");
        row
    };
    for (answer, counts) in [
        (row(json!({})), Some("bridged")),
        (row(json!({"type": "ovn"})), Some("ovn")),
        (row(json!({"type": "macvlan"})), Some("macvlan")),
        // An unmanaged host bridge answers with the same type: not one Arca can vouch for.
        (row(json!({"managed": false})), None),
        (without_managed, None),
        (row(json!({"managed": "true"})), None),
        (row(json!({"managed": 1})), None),
        (row(json!({"type": "sriov"})), None),
        (row(json!({"type": "physical"})), None),
        (row(json!({"type": "dpu"})), None),
        (row(json!({"type": 7})), None),
        (json!({"managed": true}), None),
        (Value::Null, None),
    ] {
        assert_eq!(managed_network_type(&answer).as_deref(), counts, "{answer}");
    }
}

#[test]
fn an_accelerated_or_unmanaged_nic_leaves_kv_missing() {
    let scratch = Scratch::new("accel");
    let nic = |nic: Value| {
        let mut devices = plain_devices();
        devices["eth1"] = nic;
        running(devices)
    };
    let vm = |nic_device: Value| {
        let mut row = nic(nic_device);
        row["type"] = json!("virtual-machine");
        row
    };
    let unmanaged = {
        let mut row = network_row("hostbr", "bridge");
        row["managed"] = json!(false);
        row
    };
    let unsaid = {
        let mut row = network_row("unsaid", "bridge");
        row.as_object_mut().unwrap().remove("managed");
        row
    };
    let rows: Vec<(&str, Value, bool, bool)> = vec![
        // (name, row, a virtual machine, KV not applicable)
        (
            "managedbr",
            nic(json!({"type": "nic", "network": "arcabr0"})),
            false,
            true,
        ),
        (
            "unmanagedbr",
            nic(json!({"type": "nic", "network": "hostbr"})),
            false,
            false,
        ),
        (
            "unsaidbr",
            nic(json!({"type": "nic", "network": "unsaid"})),
            false,
            false,
        ),
        (
            "ovn",
            vm(json!({"type": "nic", "network": "ovn0"})),
            true,
            true,
        ),
        (
            "ovnnone",
            vm(json!({"type": "nic", "network": "ovn0", "acceleration": "none"})),
            true,
            true,
        ),
        // OVN hardware offload: the type stays `ovn`, and a VF of the host's card is handed to the replica.
        (
            "ovnsriov",
            vm(json!({"type": "nic", "network": "ovn0", "acceleration": "sriov"})),
            true,
            false,
        ),
        (
            "ovnvdpa",
            vm(json!({"type": "nic", "network": "ovn0", "acceleration": "vdpa"})),
            true,
            false,
        ),
        (
            "ovnunknown",
            vm(json!({"type": "nic", "network": "ovn0", "acceleration": "unknown"})),
            true,
            false,
        ),
        (
            "ovnempty",
            vm(json!({"type": "nic", "network": "ovn0", "acceleration": ""})),
            true,
            false,
        ),
        (
            "ovnbool",
            vm(json!({"type": "nic", "network": "ovn0", "acceleration": true})),
            true,
            false,
        ),
        // An explicit `nictype` is checked the same way.
        (
            "ctaccel",
            nic(
                json!({"type": "nic", "nictype": "bridged", "parent": "br0", "acceleration": "sriov"}),
            ),
            false,
            false,
        ),
    ];
    let mut host = FakeHost::default()
        .network("ovn0", "ovn")
        .network_answer("hostbr", unmanaged)
        .network_answer("unsaid", unsaid);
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
        // The cgroup is read either way: only the exemption depends on the devices.
        assert_eq!(
            row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5,
            "{name}"
        );
    }
    // The same verdicts straight from Incus's answers, as the node's own client builds them.
    let networks: BTreeMap<&str, Value> = BTreeMap::from([
        ("arcabr0", network_row("arcabr0", "bridge")),
        ("ovn0", network_row("ovn0", "ovn")),
        ("hostbr", {
            let mut row = network_row("hostbr", "bridge");
            row["managed"] = json!(false);
            row
        }),
    ]);
    let lookup = |network: &str| networks.get(network).and_then(managed_network_type);
    for (device, free) in [
        (json!({"type": "nic", "network": "arcabr0"}), true),
        (json!({"type": "nic", "network": "ovn0"}), true),
        (
            json!({"type": "nic", "network": "ovn0", "acceleration": "none"}),
            true,
        ),
        (
            json!({"type": "nic", "network": "ovn0", "acceleration": "sriov"}),
            false,
        ),
        (
            json!({"type": "nic", "network": "ovn0", "acceleration": "vdpa"}),
            false,
        ),
        (json!({"type": "nic", "network": "hostbr"}), false),
        (json!({"type": "nic", "network": "absent"}), false),
    ] {
        let devices = json!({"eth0": device.clone()});
        let mut row = running(devices);
        row["type"] = json!("virtual-machine");
        assert_eq!(
            HostInstance::from_row(&row, &DaemonPlacement::Standalone, &lookup)
                .map(|host| host.accelerator_free),
            Some(free),
            "{device}"
        );
    }
}

#[test]
fn a_containers_volume_needs_an_absolute_mount_path() {
    let volume = |path: Option<Value>| {
        let mut disk = json!({"type": "disk", "pool": "default", "source": "data"});
        if let Some(path) = path {
            disk["path"] = path;
        }
        disk
    };
    for (disk, vm, free) in [
        (volume(Some(json!("/data"))), false, true),
        (volume(Some(json!("/srv/data"))), false, true),
        // A container's filesystem volume has to be mounted somewhere: Incus refuses one without a path.
        (volume(None), false, false),
        (volume(Some(json!(""))), false, false),
        (volume(Some(json!("data"))), false, false),
        (volume(Some(json!(7))), false, false),
        (volume(Some(Value::Null)), false, false),
        // `/` with a source is never the root disk.
        (volume(Some(json!("/"))), false, false),
        // A virtual machine's block volume has no mount path.
        (volume(None), true, true),
        (volume(Some(json!("/"))), true, false),
    ] {
        assert_eq!(plain_disk(&disk, vm), free, "{disk} vm={vm}");
    }
    // Through the handler: a container whose volume has no mount path is not exempt.
    let scratch = Scratch::new("volume-path");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let mut devices = plain_devices();
    devices["data"] = volume(None);
    let row = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", running(devices)),
    );
    assert_missing(&row, &["kv_cache_usage_pct"], "no_trusted_source");
}

/// A handler over one plain container `web`, whose recall `then` rewrites by its count of calls before.
fn recalled(
    scratch: &Scratch,
    entries: Vec<Entry>,
    host: FakeHost,
    then: impl Fn(usize, Recorded) -> Recorded + Send + Sync + 'static,
) -> ReplicaSignals {
    let signals = handler(scratch, entries, host, clock(&[AT]));
    let recall = Arc::clone(&signals.recall);
    let calls = AtomicUsize::new(0);
    ReplicaSignals {
        recall: Arc::new(move |entry: &EntryId, instance: &str| {
            let recorded = recall(entry, instance)?;
            Ok(then(calls.fetch_add(1, Ordering::SeqCst), recorded))
        }),
        ..signals
    }
}

#[test]
fn a_service_record_that_changes_around_the_host_io_is_never_classified() {
    let scratch = Scratch::new("version");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let entries = vec![service("web", "web", None, json!({}))];
    let host = || FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let inference = |mut recorded: Recorded| {
        if let Some(config) = recorded.config.as_mut() {
            config["inference"] = json!(true);
        }
        recorded
    };
    // A reconfigure from `inference: false` to `true` completed between the records and the first recall: the record
    // this call would classify by is no longer the kernel's. No host is read for it, and nothing of it is exempt.
    let fake = host();
    let reads = Arc::clone(&fake.reads);
    let answer = recalled(&scratch, entries.clone(), fake, move |_, recorded| {
        inference(recorded)
    })
    .call(json!({}), &viewer())
    .unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0];
    assert_missing(row, &CGROUP_SIGNALS, "no_trusted_source");
    assert_missing(row, &["kv_cache_usage_pct"], "no_trusted_source");
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    // The same with the service disabled or removed, or recreated under its name (another create's UUID).
    for change in [
        (|mut recorded: Recorded| {
            recorded.config = None;
            recorded
        }) as fn(Recorded) -> Recorded,
        |mut recorded: Recorded| {
            if let Some(config) = recorded.config.as_mut() {
                config["created"] = json!(2);
            }
            recorded
        },
    ] {
        let answer = recalled(&scratch, entries.clone(), host(), move |_, recorded| {
            change(recorded)
        })
        .call(json!({}), &viewer())
        .unwrap();
        assert_missing(&answer["replicas"][0], &CGROUP_SIGNALS, "no_trusted_source");
        assert_missing(
            &answer["replicas"][0],
            &["kv_cache_usage_pct"],
            "no_trusted_source",
        );
    }
    // An update or reconfigure that began while the host was read: the figures stand, the exemption does not.
    let answer = recalled(&scratch, entries.clone(), host(), |calls, mut recorded| {
        recorded.unsettled = calls > 0;
        recorded
    })
    .call(json!({}), &viewer())
    .unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0];
    assert_eq!(row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    assert_missing(row, &["kv_cache_usage_pct"], "no_trusted_source");
    // A reconfigure to `inference: true` that began and completed while the host was read, settled before and after:
    // the record changed under the reading, so nothing of it counts.
    let answer = recalled(&scratch, entries.clone(), host(), move |calls, recorded| {
        if calls > 0 {
            inference(recorded)
        } else {
            recorded
        }
    })
    .call(json!({}), &viewer())
    .unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0];
    assert_missing(row, &CGROUP_SIGNALS, "no_trusted_source");
    assert_missing(row, &["kv_cache_usage_pct"], "no_trusted_source");
    // Recreated under the same name while the host was read: another UUID afterwards.
    let answer = recalled(&scratch, entries.clone(), host(), |calls, mut recorded| {
        if calls > 0 {
            recorded.uuid = Some("uuid-of-another-create".into());
        }
        recorded
    })
    .call(json!({}), &viewer())
    .unwrap();
    assert_missing(&answer["replicas"][0], &CGROUP_SIGNALS, "no_trusted_source");
    assert_missing(
        &answer["replicas"][0],
        &["kv_cache_usage_pct"],
        "no_trusted_source",
    );
    // A Firecracker replica is held to the same version.
    scratch.template("workspace", false);
    scratch.cgroup(&format!("arca-fc/{FC_JAIL}"));
    let fc = vec![service(
        "ws",
        "workspace",
        None,
        json!({"backend": {"type": "firecracker", "rootfs": "workspace.ext4"}, "id": FC_ID}),
    )];
    let steady = recalled(&scratch, fc.clone(), FakeHost::default(), |_, recorded| {
        recorded
    })
    .call(json!({}), &viewer())
    .unwrap();
    assert_eq!(
        steady["replicas"][0]["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
    let answer = recalled(&scratch, fc, FakeHost::default(), |calls, mut recorded| {
        recorded.unsettled = calls > 0;
        recorded
    })
    .call(json!({}), &viewer())
    .unwrap();
    assert_missing(
        &answer["replicas"][0],
        &["kv_cache_usage_pct"],
        "no_trusted_source",
    );
    // Unchanged throughout: exempt.
    let answer = recalled(&scratch, entries, host(), |_, recorded| recorded)
        .call(json!({}), &viewer())
        .unwrap();
    assert_eq!(
        answer["replicas"][0]["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
}

/// A journal line as [`crate::handlers::service_update`] writes it.
fn journal_line(update: &str, entry: Option<&str>, step: &str, ok: bool, detail: Value) -> String {
    let mut row = json!({"update": update, "at": 1, "service": "web", "step": step, "ok": ok, "detail": detail});
    if let Some(entry) = entry {
        row["entry"] = json!(entry);
    }
    format!("{row}\n")
}

#[test]
fn the_update_journal_says_when_a_service_may_run_ahead_of_its_boot() {
    use crate::handlers::service_update::journal_text_unsettled as unsettled;
    let web = Some("service-web");
    let line = |update: &str, step: &str, ok: bool, detail: Value| {
        journal_line(update, web, step, ok, detail)
    };
    let begun = line("u1", "begin", true, json!({})) + &line("u1", "apply", true, json!({}));
    // (a) Arca stopped between applying the config and restarting: begun, never ended.
    assert!(unsettled(&begun, "service-web", "web"));
    // (b) A later clean run settles it, and so does this one ending well.
    let clean = line("u2", "begin", true, json!({}))
        + &line("u2", "apply", true, json!({}))
        + &line("u2", "restart", true, json!({"restarted": true}))
        + &line("u2", "end", true, json!({}));
    assert!(!unsettled(&(begun.clone() + &clean), "service-web", "web"));
    assert!(!unsettled(&clean, "service-web", "web"));
    // (d) A restart that failed with the old record not put back stays unsettled, ended or not, until a clean run.
    let failed = line("u3", "begin", true, json!({}))
        + &line("u3", "apply", true, json!({}))
        + &line(
            "u3",
            "restart",
            false,
            json!({"restored": false, "running": true}),
        )
        + &line("u3", "end", false, json!({"restored": false}));
    assert!(unsettled(&failed, "service-web", "web"));
    assert!(!unsettled(&(failed.clone() + &clean), "service-web", "web"));
    let apply_failed = line("u4", "begin", true, json!({}))
        + &line("u4", "apply", false, json!({"restored": false}))
        + &line("u4", "end", false, json!({"restored": false}));
    assert!(unsettled(&apply_failed, "service-web", "web"));
    // A failure whose old version was put back, or a run that changed nothing, settles.
    let put_back = line("u5", "begin", true, json!({}))
        + &line("u5", "apply", true, json!({}))
        + &line(
            "u5",
            "restart",
            false,
            json!({"restored": true, "running": true}),
        )
        + &line("u5", "end", false, json!({"restored": true}));
    assert!(!unsettled(&put_back, "service-web", "web"));
    let refused = line("u6", "begin", true, json!({}))
        + &line(
            "u6",
            "end",
            false,
            json!({"why": "the plan moved", "changedAnything": false}),
        );
    assert!(!unsettled(&refused, "service-web", "web"));
    // An update's own end that says the old version is not back.
    for detail in [
        json!({"rolledBack": false, "why": "rebuild back"}),
        json!({"rolledBack": false, "unsettled": true}),
        json!({"rolledBack": true, "recordRestored": false}),
        json!({"recordRestored": true, "guestRestored": false}),
    ] {
        let text = line("u7", "begin", true, json!({})) + &line("u7", "end", false, detail.clone());
        assert!(unsettled(&text, "service-web", "web"), "{detail}");
    }
    let rolled_back = line("u8", "begin", true, json!({}))
        + &line(
            "u8",
            "end",
            false,
            json!({"rolledBack": true, "rootKept": false, "oldAnswers": true}),
        );
    assert!(!unsettled(&rolled_back, "service-web", "web"));
    // Another service's lines, or another tenant's service of the same name, say nothing of this one.
    let other = journal_line(
        "x1",
        Some("service-t-abcdefgh-web"),
        "begin",
        true,
        json!({}),
    );
    assert!(!unsettled(&other, "service-web", "web"));
    // A line written before entries were journalled is matched by the service's name.
    let legacy = journal_line("l1", None, "begin", true, json!({}));
    assert!(unsettled(&legacy, "service-web", "web"));
    assert!(!unsettled(&legacy, "service-api", "api"));
    // A follow note is not an update under way.
    assert!(!unsettled(
        &line("f1", "follow skipped", true, json!({})),
        "service-web",
        "web"
    ));
    // (c) A line that is not the journal's proves nothing.
    assert!(unsettled(
        &(clean.clone() + "{\"update\": \n"),
        "service-web",
        "web"
    ));
    assert!(unsettled("not json\n", "service-web", "web"));
    assert!(unsettled(
        &(clean + "{\"step\": \"end\"}\n"),
        "service-web",
        "web"
    ));
    assert!(!unsettled("", "service-web", "web"));
}

/// A node config whose state directory is `dir`.
fn node_config(dir: &std::path::Path) -> NodeConfig {
    serde_json::from_value(json!({
        "stateDir": dir,
        "incus": { "socket": "/nonexistent/incus.sock" },
        "listen": { "unix": "/nonexistent/arca.sock" },
        "tokens": { "hashDir": "/nonexistent/tokens" },
        "kernel": { "droiddProjects": [] }
    }))
    .expect("the fixture config parses")
}

#[test]
fn an_interrupted_update_in_the_durable_journal_keeps_kv_missing() {
    use crate::handlers::service_update::{SERVICE_UPDATES_FILE, journal_unsettled};
    let scratch = Scratch::new("journal");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let state = scratch.0.join("state");
    fs::create_dir_all(&state).unwrap();
    let cfg = node_config(&state);
    let journal = state.join(SERVICE_UPDATES_FILE);
    let web = EntryId(crate::service::entry_id(None, "web"));
    let entries = vec![service("web", "web", None, json!({}))];
    // The recall as the node makes it through `node_recall`: the update journal is read for each service.
    let kv_of = |status: &str| {
        let signals = handler(
            &scratch,
            entries.clone(),
            FakeHost::default().with(
                "arcak-svc",
                "web",
                with_status(running(plain_devices()), status),
            ),
            clock(&[AT]),
        );
        let held = Arc::clone(&signals.recall);
        let signals = ReplicaSignals {
            recall: node_recall(
                cfg.clone(),
                Arc::new(move |entry: &EntryId, instance: &str| {
                    let recorded = held(entry, instance)?;
                    Ok(KernelHeld {
                        uuid: recorded.uuid,
                        pending: false,
                        config: recorded.config,
                    })
                }),
            ),
            ..signals
        };
        let answer = signals.call(json!({}), &viewer()).unwrap();
        conforming(&answer);
        answer["replicas"][0]["signals"]["kv_cache_usage_pct"].clone()
    };
    let kv = || kv_of("Running");
    // No journal yet: nothing is in doubt.
    assert!(!journal_unsettled(&cfg, &web, "web"));
    assert_eq!(kv()["status"], "not_applicable");
    // (a) The record and the instance's config were written, and Arca stopped before the restart.
    let line = |update: &str, step: &str, ok: bool, detail: Value| {
        journal_line(update, Some(&web.0), step, ok, detail)
    };
    let write = |text: &str| {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&journal)
            .unwrap();
        std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
    };
    write(&(line("r1", "begin", true, json!({})) + &line("r1", "apply", true, json!({}))));
    assert!(journal_unsettled(&cfg, &web, "web"));
    assert_eq!(kv()["status"], "missing");
    assert_eq!(kv()["reason"], "no_trusted_source");
    // A replica found stopped holds no KV cache: it says so, unsettled or not. Live, `Ready` included, it is unsettled.
    assert_eq!(kv_of("Stopped")["reason"], "not_running");
    assert_eq!(kv_of("Ready")["status"], "missing");
    assert_eq!(kv_of("Ready")["reason"], "no_trusted_source");
    // (b) A later reconfigure ran to its end: settled.
    write(
        &(line("r2", "begin", true, json!({}))
            + &line("r2", "apply", true, json!({}))
            + &line("r2", "restart", true, json!({"restarted": true}))
            + &line("r2", "end", true, json!({}))),
    );
    assert!(!journal_unsettled(&cfg, &web, "web"));
    assert_eq!(kv()["status"], "not_applicable");
    // (d) A restart that failed without putting the old record back: unsettled, until another clean run.
    write(
        &(line("r3", "begin", true, json!({}))
            + &line("r3", "apply", true, json!({}))
            + &line("r3", "restart", false, json!({"restored": false}))
            + &line("r3", "end", false, json!({"restored": false}))),
    );
    assert!(journal_unsettled(&cfg, &web, "web"));
    assert_eq!(kv()["status"], "missing");
    // The older half, set aside as `<file>.1`, is read first: an update begun there and ended here is settled.
    let aside = state.join(format!("{SERVICE_UPDATES_FILE}.1"));
    fs::rename(&journal, &aside).unwrap();
    write(&(line("r4", "begin", true, json!({})) + &line("r4", "end", true, json!({}))));
    assert!(!journal_unsettled(&cfg, &web, "web"));
    fs::remove_file(&journal).unwrap();
    assert!(journal_unsettled(&cfg, &web, "web"));
    fs::remove_file(&aside).unwrap();
    assert!(!journal_unsettled(&cfg, &web, "web"));
    // (c) A corrupt journal, one that is a link, or one that is not a file proves nothing.
    write("{\"update\": \"r5\", \"step\": \n");
    assert!(journal_unsettled(&cfg, &web, "web"));
    assert_eq!(kv()["reason"], "no_trusted_source");
    fs::remove_file(&journal).unwrap();
    let elsewhere = scratch.0.join("elsewhere.jsonl");
    fs::write(&elsewhere, "").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &journal).unwrap();
    assert!(journal_unsettled(&cfg, &web, "web"));
    fs::remove_file(&journal).unwrap();
    fs::create_dir(&journal).unwrap();
    assert!(journal_unsettled(&cfg, &web, "web"));
    fs::remove_dir(&journal).unwrap();
    assert!(!journal_unsettled(&cfg, &web, "web"));
}

#[test]
fn kv_says_the_older_of_its_input_times() {
    let scratch = Scratch::new("kv-time");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let entries = vec![service("web", "web", None, json!({}))];
    let host = || FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    // The record at AT + 1 s, the host read at AT + 10 s, the answer at AT + 15.5 s.
    let answer = handler(
        &scratch,
        entries.clone(),
        host(),
        dual_clock(&[
            (AT + 1_000, 1_000),
            (AT + 10_000, 10_000),
            (AT + 15_500, 15_500),
        ]),
    )
    .call(json!({}), &viewer())
    .unwrap();
    conforming(&answer);
    let kv = &answer["replicas"][0]["signals"]["kv_cache_usage_pct"];
    assert_eq!(kv["status"], "not_applicable");
    assert_eq!(kv["measuredAt"], iso_utc(AT + 1_000));
    // A wall clock stepped back during the read cannot make the host reading look older than the record either: the
    // older wall time is still the one KV says.
    let answer = handler(
        &scratch,
        entries,
        host(),
        dual_clock(&[
            (AT + 5_000, 1_000),
            (AT + 2_000, 2_000),
            (AT + 3_000, 3_000),
        ]),
    )
    .call(json!({}), &viewer())
    .unwrap();
    let row = &answer["replicas"][0];
    // The host read is stamped before the record by the wall clock: the record is from the answer's future.
    assert_missing(row, &["kv_cache_usage_pct"], "stale");
    assert_eq!(
        row["signals"]["kv_cache_usage_pct"]["measuredAt"],
        iso_utc(AT + 2_000)
    );
}

#[test]
fn a_wall_clock_stepped_back_cannot_hide_an_old_reading() {
    let scratch = Scratch::new("ntp");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let entries = vec![service("web", "web", None, json!({}))];
    let host = || FakeHost::default().with("arcak-svc", "web", running(plain_devices()));
    let call = |readings: &[(u64, u64)]| {
        let answer = handler(&scratch, entries.clone(), host(), dual_clock(readings))
            .call(json!({}), &viewer())
            .unwrap();
        conforming(&answer);
        answer["replicas"][0].clone()
    };
    // 20 s went by on the monotonic clock while the wall clock was stepped back 10 s: only 10 s of wall time show.
    let row = call(&[(AT, 0), (AT, 0), (AT + 10_000, 20_000)]);
    assert_missing(&row, &CGROUP_SIGNALS, "stale");
    assert_missing(
        &row,
        &["kv_cache_usage_pct", "replica_drain_state"],
        "stale",
    );
    // A wall time in the future of the answer is still refused, however little monotonic time passed.
    let row = call(&[(AT, 0), (AT + 5_000, 1_000), (AT, 2_000)]);
    assert_missing(&row, &CGROUP_SIGNALS, "stale");
    assert_missing(&row, &["kv_cache_usage_pct"], "stale");
    // And so is a monotonic time that went backwards.
    let row = call(&[(AT, 5_000), (AT, 5_000), (AT + 1_000, 4_000)]);
    assert_missing(&row, &CGROUP_SIGNALS, "stale");
    // Within the bound on both clocks: fresh.
    let row = call(&[(AT, 0), (AT, 0), (AT + 15_000, 15_000)]);
    assert_eq!(row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    assert_eq!(
        row["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
    let stale = ClockReading {
        wall_ms: AT,
        mono_ms: 0,
    };
    assert!(!stale.stale_at(
        ClockReading {
            wall_ms: AT + 15_000,
            mono_ms: 15_000
        },
        15_000
    ));
    assert!(stale.stale_at(
        ClockReading {
            wall_ms: AT + 15_000,
            mono_ms: 15_001
        },
        15_000
    ));
    assert!(stale.stale_at(
        ClockReading {
            wall_ms: AT + 15_001,
            mono_ms: 15_000
        },
        15_000
    ));
}

#[test]
fn the_classification_ages_from_before_the_records_are_read() {
    let scratch = Scratch::new("records-pause");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    let now = Arc::new(std::sync::atomic::AtomicU64::new(AT));
    let clock: SampleClock = {
        let now = Arc::clone(&now);
        Arc::new(move || {
            let at = now.load(Ordering::SeqCst);
            ClockReading {
                wall_ms: at,
                mono_ms: at - AT,
            }
        })
    };
    let signals = handler(
        &scratch,
        vec![service("web", "web", None, json!({}))],
        FakeHost::default().with("arcak-svc", "web", running(plain_devices())),
        clock,
    );
    // Loading the records takes 20 s: the classification they give is that old before any host is read.
    let records = Arc::clone(&signals.records);
    let paused = Arc::clone(&now);
    let signals = ReplicaSignals {
        records: Arc::new(move || {
            let records = records()?;
            paused.fetch_add(20_000, Ordering::SeqCst);
            Ok(records)
        }),
        ..signals
    };
    let answer = signals.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    let row = &answer["replicas"][0];
    // The host reading was taken after the pause and is fresh.
    assert_eq!(row["signals"]["cgroup_memory_psi_some_avg10"]["value"], 2.5);
    assert_eq!(row["measuredAt"], iso_utc(AT + 20_000));
    // The classification is from before it.
    assert_missing(row, &["kv_cache_usage_pct"], "stale");
    assert_eq!(
        row["signals"]["kv_cache_usage_pct"]["measuredAt"],
        iso_utc(AT)
    );
}

#[test]
fn any_device_or_profile_change_across_the_read_is_another_incarnation() {
    let scratch = Scratch::new("incarnation");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    scratch.process(820, "0::/lxc.payload.arcak-svc_web\n");
    let mut first = with_pid(running(plain_devices()), 820);
    first["profiles"] = json!(["arca-service"]);
    // Both shapes are allowed, so the device verdict is the same before and after: the change still counts.
    let mut port = first.clone();
    for key in ["devices", "expanded_devices"] {
        port[key]["port-8080"]["listen"] = json!("tcp:0.0.0.0:9090");
    }
    let mut expanded_only = first.clone();
    expanded_only["expanded_devices"]["data"] =
        json!({"type": "disk", "pool": "default", "source": "data", "path": "/data"});
    let mut profiled = first.clone();
    profiled["profiles"] = json!(["arca-service", "extra"]);
    let mut unprofiled = first.clone();
    unprofiled.as_object_mut().unwrap().remove("profiles");
    let mut retemplated = first.clone();
    retemplated["config"]["user.arca.template"] = json!("other");
    for (what, later) in [
        ("port", port),
        ("expanded", expanded_only),
        ("profiled", profiled),
        ("unprofiled", unprofiled),
        ("retemplated", retemplated),
    ] {
        let host = FakeHost::default()
            .with("arcak-svc", "web", first.clone())
            .later("arcak-svc", "web", later);
        let row = one_row(&scratch, "web", host);
        assert_missing(&row, &CGROUP_SIGNALS, "no_trusted_source");
        assert_missing(&row, &["kv_cache_usage_pct"], "no_trusted_source");
        let _ = what;
    }
    let row = one_row(
        &scratch,
        "web",
        FakeHost::default().with("arcak-svc", "web", first),
    );
    assert_eq!(
        row["signals"]["kv_cache_usage_pct"]["status"],
        "not_applicable"
    );
}

/// Astra round 5 #3: two records that both lack their profiles, or both hold something other than a list of names,
/// verify nothing, so neither the cgroup readings nor the KV exemption survive; an empty list is a list.
#[test]
fn profiles_that_are_not_a_list_of_names_fail_both_classifications_closed() {
    let scratch = Scratch::new("profiles");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    scratch.process(821, "0::/lxc.payload.arcak-svc_web\n");
    let good = with_pid(running(plain_devices()), 821);
    let mut omitted = good.clone();
    omitted.as_object_mut().unwrap().remove("profiles");
    let with = |profiles: Value| {
        let mut row = good.clone();
        row["profiles"] = profiles;
        row
    };
    for (what, row) in [
        ("omitted", omitted),
        ("null", with(json!(null))),
        ("a string", with(json!("default"))),
        ("a number in the list", with(json!(["default", 7]))),
    ] {
        // The same incomplete record on both reads: equal, and still nothing verified.
        let row = one_row(
            &scratch,
            "web",
            FakeHost::default().with("arcak-svc", "web", row),
        );
        assert_missing(&row, &CGROUP_SIGNALS, "unreadable");
        assert_missing(&row, &["kv_cache_usage_pct"], "no_trusted_source");
        let _ = what;
    }
    for profiles in [json!(["default"]), json!([])] {
        let row = one_row(
            &scratch,
            "web",
            FakeHost::default().with("arcak-svc", "web", with(profiles.clone())),
        );
        assert_eq!(
            row["signals"]["kv_cache_usage_pct"]["status"], "not_applicable",
            "{profiles}"
        );
    }
}

/// Astra round 5: only `Stopped` is stopped. A frozen container keeps its memory, and an instance starting, stopping or
/// in error is not verified to hold nothing: `no_trusted_source`, never `not_running`.
#[test]
fn an_instance_neither_live_nor_stopped_is_no_trusted_source_never_not_running() {
    let scratch = Scratch::new("frozen");
    scratch.template("web", false);
    scratch.cgroup("lxc.payload.arcak-svc_web");
    scratch.process(822, "0::/lxc.payload.arcak-svc_web\n");
    for status in ["Frozen", "Starting", "Stopping", "Error", "Unknown"] {
        let row = one_row(
            &scratch,
            "web",
            FakeHost::default().with(
                "arcak-svc",
                "web",
                with_status(with_pid(running(plain_devices()), 822), status),
            ),
        );
        assert_missing(&row, &CGROUP_SIGNALS, "no_trusted_source");
        assert_missing(&row, &["kv_cache_usage_pct"], "no_trusted_source");
        assert_ne!(
            row["signals"]["kv_cache_usage_pct"]["reason"], "not_running",
            "{status}"
        );
    }
}

#[test]
fn kv_is_exempt_only_on_an_instance_carrying_what_arca_wrote_from_the_record() {
    let scratch = Scratch::new("arca-marks");
    scratch.template("web", false);
    let mut entries = Vec::new();
    let mut host = FakeHost::default();
    let with_config = |pairs: Value| {
        let mut row = running(plain_devices());
        for (key, value) in pairs.as_object().cloned().unwrap() {
            row["config"][key] = value;
        }
        row
    };
    let rows: Vec<(&str, Value, Value, bool)> = vec![
        ("plain", running(plain_devices()), json!({}), true),
        // Made from another template than the record says.
        (
            "othertemplate",
            with_config(json!({"user.arca.template": "other"})),
            json!({}),
            false,
        ),
        // Arca marks a raw LXC value as its own only for declared lines: a mark with none declared is not its.
        (
            "strangemark",
            with_config(
                json!({"user.arca.rawlxc": "lxc.no_new_privs=1", "raw.lxc": "lxc.no_new_privs=1"}),
            ),
            json!({"noNewPrivileges": true}),
            false,
        ),
        // Arca's own no-new-privileges line, as the record applies it.
        (
            "nnp",
            with_config(json!({"raw.lxc": "lxc.no_new_privs=1"})),
            json!({"noNewPrivileges": true}),
            true,
        ),
        // An adopted service was made by someone else and carries no template of Arca's.
        (
            "adopted",
            with_config(json!({"user.arca.template": "someone-elses"})),
            json!({"adopted": true}),
            true,
        ),
    ];
    for (name, row, extra, _) in &rows {
        scratch.cgroup(&format!("lxc.payload.arcak-svc_{name}"));
        host = host.with("arcak-svc", name, row.clone());
        entries.push(service(name, "web", None, extra.clone()));
    }
    let signals = handler(&scratch, entries, host, clock(&[AT]));
    let answer = signals.call(json!({}), &viewer()).unwrap();
    conforming(&answer);
    for row in answer["replicas"].as_array().unwrap() {
        let name = row["service"].as_str().unwrap();
        let (_, _, _, exempt) = rows.iter().find(|(n, ..)| *n == name).unwrap();
        let kv = &row["signals"]["kv_cache_usage_pct"];
        if *exempt {
            assert_eq!(kv["status"], "not_applicable", "{name}: {row}");
        } else {
            assert_eq!(kv["reason"], "no_trusted_source", "{name}: {row}");
        }
    }
}
