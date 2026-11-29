//! The Firecracker launcher against a fake root helper whose jails run a fake Firecracker API socket and a fake guest
//! agent: a class's snapshot is made once (boot, agent ready, pause, full snapshot, kept) and reused; a job is a
//! restore of it with its own tap and slot, made unique before its runner starts, watched, its logs read, destroyed;
//! a crash mid-job and a restore that fails are handled; the pool runs jobs through it against the fake GitHub with no
//! state leaking between jobs; the root helper refuses anything outside its command set; the config is checked.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arca_runners::access::RegistrationAccess;
use arca_runners::config::{FirecrackerConfig, LauncherKind, PoolConfig};
use arca_runners::fake::{FakeGitHub, JobSpec};
use arca_runners::firecracker::fake::FakeHelper;
use arca_runners::firecracker::helper::{Command, Helper as _, Subnet, tap_name};
use arca_runners::firecracker::{FirecrackerLauncher, MACHINE_ENDED, Waits, end_leftovers};
use arca_runners::launcher::{Launcher, MachineSpec, RunnerStart};
use arca_runners::record::Recorder;
use arca_runners::scaleset::{Http, ScaleSetClient};
use arca_runners::{Pool, Secret, SignInBoard, Timing};
use serde_json::{Value, json};

static SCRATCH: AtomicU64 = AtomicU64::new(0);

const POOL: &str = "acme";

/// A short folder: a jail's sockets live in it, and a Unix socket's path is at most 107 bytes.
fn scratch() -> std::path::PathBuf {
    let base = std::env::temp_dir();
    let base = if base.as_os_str().len() <= 24 {
        base
    } else {
        std::path::PathBuf::from("/tmp")
    };
    let dir = base.join(format!(
        "afc-{}-{}-{}",
        std::process::id(),
        arca_runners::time::now_ms(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn config() -> FirecrackerConfig {
    FirecrackerConfig {
        kernel: "vmlinux-6.18.65".to_string(),
        rootfs: "rootfs-ubuntu24.ext4".to_string(),
        subnet: "10.217.0.0/24".to_string(),
        dns: vec!["192.0.2.53".to_string()],
        helper: vec!["arca-fc-helper".to_string()],
    }
}

fn waits() -> Waits {
    Waits {
        boot: Duration::from_secs(10),
        retry_first: Duration::from_millis(50),
        retry_max: Duration::from_millis(200),
    }
}

/// A launcher whose class snapshot is made (it is made in the background).
fn launcher(helper: &FakeHelper) -> FirecrackerLauncher {
    let launcher = FirecrackerLauncher::with_waits(
        Box::new(helper.clone()),
        POOL,
        0,
        &config(),
        &[(2, 4096)],
        waits(),
    )
    .expect("launcher");
    assert!(
        launcher.wait_classes(Duration::from_secs(10)),
        "the class's snapshot"
    );
    launcher
}

fn spec(name: &str) -> MachineSpec {
    MachineSpec {
        name: name.to_string(),
        cpu: 2,
        memory_mib: 4096,
        disk_gib: None,
    }
}

fn start() -> RunnerStart {
    RunnerStart {
        runner_dir: "/home/runner/actions-runner".to_string(),
        work_folder: "/home/runner/work".to_string(),
    }
}

fn ready(launcher: &FirecrackerLauncher, name: &str) {
    let until = Instant::now() + Duration::from_secs(10);
    while !launcher.ready(name).expect("ready") {
        assert!(Instant::now() < until, "the machine became ready");
    }
}

fn paths(helper: &FakeHelper, jail: &str) -> Vec<String> {
    helper
        .api_calls()
        .into_iter()
        .filter(|call| call.jail == jail)
        .map(|call| format!("{} {}", call.method, call.path))
        .collect()
}

#[test]
fn a_class_snapshot_is_made_once_from_a_boot_and_never_resumed() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let first = launcher(&helper);
    let commands = helper.commands();
    assert!(
        matches!(&commands[0], Command::List { pool } if pool == POOL),
        "old jails first: {commands:?}"
    );
    assert!(
        commands
            .iter()
            .any(|command| matches!(command, Command::NetUp { pool, subnet }
        if pool == POOL && *subnet == Subnet::parse("10.217.0.0/24").expect("subnet")))
    );
    let boot = commands
        .iter()
        .find_map(|command| match command {
            Command::JailBoot {
                name,
                kernel,
                rootfs,
                slot,
                ..
            } => Some((name.clone(), kernel.clone(), rootfs.clone(), *slot)),
            _ => None,
        })
        .expect("a boot for the class");
    assert_eq!(boot.1, "vmlinux-6.18.65");
    assert_eq!(boot.2, "rootfs-ubuntu24.ext4");
    assert!(boot.0.starts_with("acme-s-"));
    assert_eq!(
        paths(&helper, &boot.0),
        vec![
            "PUT /machine-config",
            "PUT /boot-source",
            "PUT /drives/rootfs",
            "PUT /network-interfaces/eth0",
            "PUT /vsock",
            "PUT /entropy",
            "PUT /actions",
            "PATCH /vm",
            "PUT /snapshot/create",
        ],
        "boot, pause, snapshot; never resumed"
    );
    let calls = helper.api_calls();
    let machine = calls
        .iter()
        .find(|call| call.path == "/machine-config")
        .expect("machine config");
    assert_eq!(machine.body["vcpu_count"], 2);
    assert_eq!(machine.body["mem_size_mib"], 4096);
    let create = calls
        .iter()
        .find(|call| call.path == "/snapshot/create")
        .expect("create");
    assert_eq!(create.body["snapshot_type"], "Full");
    let keep = commands
        .iter()
        .position(|command| matches!(command, Command::Keep { .. }))
        .expect("kept");
    let end = commands
        .iter()
        .position(|command| matches!(command, Command::End { name, .. } if *name == boot.0))
        .expect("the boot's jail ended");
    assert!(keep < end, "kept before its jail is ended");
    assert_eq!(helper.snapshots().len(), 1);
    assert!(
        helper.jails().is_empty(),
        "no jail left: {:?}",
        helper.jails()
    );
    drop(first);

    // The next start finds the snapshot and boots nothing.
    let before = helper.commands().len();
    let _second = launcher(&helper);
    assert!(
        !helper.commands()[before..]
            .iter()
            .any(|command| matches!(command, Command::JailBoot { .. })),
        "the snapshot is reused"
    );
    assert!(
        helper.commands()[before..]
            .iter()
            .any(|command| matches!(command, Command::Prune { keys, .. } if keys.len() == 1))
    );
}

#[test]
fn a_job_is_a_restore_made_unique_then_watched_read_and_destroyed() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    helper.exit_code(0);
    let launcher = launcher(&helper);
    launcher.create(&spec("acme-0-0000000a")).expect("create");
    launcher.create(&spec("acme-0-0000000b")).expect("create");
    let restores: Vec<(String, u32)> = helper
        .commands()
        .into_iter()
        .filter_map(|command| match command {
            Command::JailRestore { name, slot, .. } => Some((name, slot)),
            _ => None,
        })
        .collect();
    assert_eq!(
        restores,
        vec![
            ("acme-0-0000000a".to_string(), 0),
            ("acme-0-0000000b".to_string(), 1)
        ]
    );
    let load = helper
        .api_calls()
        .into_iter()
        .find(|call| call.jail == "acme-0-0000000b" && call.path == "/snapshot/load")
        .expect("a load");
    assert_eq!(load.body["network_overrides"][0]["iface_id"], "eth0");
    assert_eq!(
        load.body["network_overrides"][0]["host_dev_name"],
        Value::from(tap_name(POOL, 1))
    );
    assert_eq!(load.body["clock_realtime"], true);
    assert_eq!(load.body["resume_vm"], true);
    assert_eq!(load.body["mem_backend"]["backend_type"], "File");
    assert!(
        launcher
            .start_runner("acme-0-0000000a", &Secret::new("jit-a"), &start())
            .is_err(),
        "no runner before the machine is made unique"
    );

    ready(&launcher, "acme-0-0000000a");
    ready(&launcher, "acme-0-0000000b");
    let identities = helper.identities();
    assert_eq!(identities.len(), 2, "one identity each, once");
    let (a, b) = (&identities[0].1, &identities[1].1);
    assert_eq!(a.hostname, "acme-0-0000000a");
    assert_eq!(a.address, "10.217.0.2/30");
    assert_eq!(a.gateway, "10.217.0.1");
    assert_eq!(b.address, "10.217.0.6/30");
    assert_eq!(a.dns, vec!["192.0.2.53".to_string()]);
    assert_eq!(a.seed.len(), 128);
    assert_ne!(a.seed, b.seed, "each restore is seeded apart");
    assert_ne!(a.machine_id, b.machine_id);
    let now = arca_runners::time::now_ms();
    assert!(now.abs_diff(a.unix_ms) < 60_000, "the clock is the host's");
    assert!(
        launcher.ready("acme-0-0000000a").expect("ready"),
        "ready stays ready"
    );
    assert_eq!(helper.identities().len(), 2);

    launcher
        .start_runner("acme-0-0000000a", &Secret::new("jit-a"), &start())
        .expect("start");
    let starts = helper.starts();
    assert_eq!(starts[0].1.jit, "jit-a");
    assert_eq!(starts[0].1.script, arca_runners::incus::GUEST_SCRIPT);
    assert_eq!(starts[0].1.work_folder, "/home/runner/work");
    assert_eq!(
        launcher
            .runner_exited("acme-0-0000000a", Duration::from_secs(1))
            .expect("watch"),
        Some(0)
    );
    assert_eq!(
        launcher.collect_logs("acme-0-0000000a").expect("logs"),
        Some(b"logs of acme-0-0000000a".to_vec())
    );

    let mut existing = launcher.existing().expect("existing");
    existing.sort();
    assert_eq!(
        existing,
        vec!["acme-0-0000000a".to_string(), "acme-0-0000000b".to_string()]
    );
    launcher.destroy("acme-0-0000000a").expect("destroy");
    assert_eq!(
        launcher.existing().expect("existing"),
        vec!["acme-0-0000000b".to_string()]
    );
    launcher
        .destroy("acme-0-0000000a")
        .expect("a machine that is gone is destroyed");
    // Its slot is free again.
    launcher.create(&spec("acme-0-0000000c")).expect("create");
    assert!(helper.commands().iter().any(|command| matches!(command,
        Command::JailRestore { name, slot: 0, .. } if name == "acme-0-0000000c")));
}

#[test]
fn a_machine_whose_agent_is_not_up_yet_is_not_ready() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let launcher = launcher(&helper);
    helper.not_ready(2);
    launcher.create(&spec("acme-0-00000001")).expect("create");
    assert!(!launcher.ready("acme-0-00000001").expect("ready"));
    assert!(!launcher.ready("acme-0-00000001").expect("ready"));
    assert!(launcher.ready("acme-0-00000001").expect("ready"));
    assert_eq!(helper.identities().len(), 1);
}

#[test]
fn a_crash_mid_job_is_an_exit_and_the_machine_still_goes() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    helper.exit_code(0);
    let launcher = launcher(&helper);
    launcher.create(&spec("acme-0-0000c0de")).expect("create");
    ready(&launcher, "acme-0-0000c0de");
    helper.crash("acme-0-0000c0de");
    assert_eq!(
        launcher
            .runner_exited("acme-0-0000c0de", Duration::from_millis(100))
            .expect("an ended process is an exit"),
        Some(MACHINE_ENDED)
    );
    assert_eq!(
        launcher.collect_logs("acme-0-0000c0de").expect("no logs"),
        None
    );
    launcher.destroy("acme-0-0000c0de").expect("destroy");
    assert!(helper.jails().is_empty());
    let mut other = launcher.create(&spec("acme-0-0000c0df"));
    assert!(other.is_ok());
    ready(&launcher, "acme-0-0000c0df");
    helper.crash("acme-0-0000c0df");
    other = launcher.ready("acme-0-0000c0df").map(|_| ());
    assert!(other.is_ok(), "a machine made unique stays ready");
}

#[test]
fn a_restore_that_fails_ends_its_jail_and_frees_its_slot() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let launcher = launcher(&helper);
    helper.fail_restores(1);
    let error = launcher
        .create(&spec("acme-0-0000bad0"))
        .expect_err("the restore failed");
    assert!(error.0.contains("/snapshot/load"), "{error}");
    assert!(helper.jails().is_empty(), "its jail is gone");
    assert!(helper.commands().iter().any(|command| matches!(command,
        Command::End { name, .. } if name == "acme-0-0000bad0")));
    launcher
        .create(&spec("acme-0-0000bad1"))
        .expect("the next restore");
    assert!(helper.commands().iter().any(|command| matches!(command,
        Command::JailRestore { name, slot: 0, .. } if name == "acme-0-0000bad1")));
    // A machine whose process ended before it was made unique fails its readiness read.
    helper.crash("acme-0-0000bad1");
    assert!(launcher.ready("acme-0-0000bad1").is_err());
}

#[test]
fn a_class_with_a_disk_size_is_refused() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let launcher = launcher(&helper);
    let mut sized = spec("acme-0-00000d15");
    sized.disk_gib = Some(80);
    assert!(launcher.create(&sized).is_err());
    assert!(helper.jails().is_empty());
}

#[test]
fn old_jails_of_the_pool_are_ended_before_anything_runs() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let first = launcher(&helper);
    first.create(&spec("acme-0-00000aaa")).expect("create");
    drop(first);
    let _again = launcher(&helper);
    assert!(helper.jails().is_empty(), "the left jail was ended");
}

#[test]
fn the_root_helper_refuses_anything_outside_its_command_set() {
    let words = |text: &str| {
        text.split_whitespace()
            .map(str::to_string)
            .collect::<Vec<String>>()
    };
    for refused in [
        "",
        "rm -rf /",
        "net-up acme",
        "net-up acme 10.217.0.0/24 extra",
        "net-up acme 8.8.8.0/24",
        "net-up acme 10.217.0.1/24",
        "net-up acme 10.0.0.0/8",
        "net-up Acme 10.217.0.0/24",
        "net-up ../acme 10.217.0.0/24",
        "jail-restore acme other-0-00000001 0123456789abcdef 10.217.0.0/24 0 0",
        "jail-restore acme acme 0123456789abcdef 10.217.0.0/24 0 0",
        "jail-restore acme acme-0-0000/../x 0123456789abcdef 10.217.0.0/24 0 0",
        "jail-restore acme acme-0-00000001 0123456789ABCDEF 10.217.0.0/24 0 0",
        "jail-restore acme acme-0-00000001 0123456789abcde 10.217.0.0/24 0 0",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 64 0",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 -1 0",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 0 256",
        "jail-boot acme acme-s-01234567 0123456789abcdef ../vmlinux rootfs.ext4 10.217.0.0/24 0 0",
        "jail-boot acme acme-s-01234567 0123456789abcdef vmlinux /etc/shadow 10.217.0.0/24 0 0",
        "jail-boot acme acme-s-01234567 0123456789abcdef vmlinux .hidden 10.217.0.0/24 0 0",
        "key acme vmlinux rootfs.ext4 3 4096 0123456789abcdef",
        "key acme vmlinux rootfs.ext4 2 64 0123456789abcdef",
        "key acme vmlinux rootfs.ext4 2 4096",
        "key acme vmlinux rootfs.ext4 2 4096 0123456789ABCDEF",
        "end acme",
        "end acme /",
        "keep acme acme-s-01234567 nothex",
        "prune acme ../x",
        "list",
        "list acme acme",
        "pools acme",
        "exec acme /bin/sh",
    ] {
        assert!(
            Command::parse(&words(refused)).is_err(),
            "{refused:?} is refused"
        );
    }
    for accepted in [
        "net-up acme 10.217.0.0/24",
        "net-down acme",
        "key acme vmlinux-6.18.65 rootfs-ubuntu24.ext4 2 4096 0123456789abcdef",
        "jail-boot acme acme-s-01234567 0123456789abcdef vmlinux rootfs.ext4 10.217.0.0/24 0 0",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 63 0",
        "keep acme acme-s-01234567 0123456789abcdef",
        "prune acme",
        "prune acme 0123456789abcdef fedcba9876543210",
        "end acme acme-0-00000001",
        "list acme",
        "pools",
    ] {
        let command =
            Command::parse(&words(accepted)).unwrap_or_else(|why| panic!("{accepted:?}: {why}"));
        assert_eq!(command.args(), words(accepted), "args read back");
    }
}

#[test]
fn a_pool_subnet_hands_out_slash_30s() {
    let subnet = Subnet::parse("10.217.0.0/20").expect("subnet");
    assert_eq!(subnet.slots(), 1024);
    assert_eq!(subnet.gateway(0).to_string(), "10.217.0.1");
    assert_eq!(subnet.guest(0).to_string(), "10.217.0.2");
    assert_eq!(subnet.guest(1023).to_string(), "10.217.15.254");
    let tap = tap_name("acme", 1023);
    assert_eq!(tap.len(), 13);
    assert!(tap.starts_with("fc") && tap.ends_with("03ff"), "{tap}");
    assert_ne!(tap_name("acme", 0), tap_name("acme-two", 0));
}

fn pool_json() -> Value {
    json!({
        "name": "acme",
        "binding": "acme-org",
        "launcher": "firecracker",
        "budget": { "cpu": 16, "memory": "64GiB" },
        "firecracker": {
            "kernel": "vmlinux-6.18.65",
            "rootfs": "rootfs-ubuntu24-20261111-370.ext4",
            "subnet": "10.217.0.0/20"
        },
        "classes": [
            { "labels": ["acme-4vcpu-ubuntu-2404"], "cpu": 4, "memory": "16GiB", "max": 4 }
        ]
    })
}

#[test]
fn a_firecracker_pool_reads_and_checks() {
    let pool: PoolConfig = serde_json::from_value(pool_json()).expect("a pool");
    pool.check().expect("valid without project or image");
    assert_eq!(pool.launcher, LauncherKind::Firecracker);
    let firecracker = pool.firecracker.as_ref().expect("section");
    assert_eq!(
        firecracker.dns,
        vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()]
    );
    assert_eq!(firecracker.helper, vec!["arca-fc-helper".to_string()]);

    let incus: PoolConfig = serde_json::from_value(json!({
        "name": "acme", "binding": "acme-org", "budget": { "cpu": 4, "memory": "8GiB" },
        "classes": [{ "labels": ["acme-2"], "cpu": 2, "memory": "4GiB", "max": 1 }]
    }))
    .expect("a pool");
    assert_eq!(incus.launcher, LauncherKind::Incus, "Incus is the default");
    assert!(
        incus.check().is_err(),
        "an Incus pool still names its project and image"
    );

    let broken = |edit: &dyn Fn(&mut Value)| {
        let mut value = pool_json();
        edit(&mut value);
        serde_json::from_value::<PoolConfig>(value).map_or(true, |pool| pool.check().is_err())
    };
    assert!(broken(&|value| {
        value.as_object_mut().expect("object").remove("firecracker");
    }));
    assert!(broken(
        &|value| value["firecracker"]["kernel"] = json!("/boot/vmlinuz")
    ));
    assert!(broken(
        &|value| value["firecracker"]["subnet"] = json!("198.51.100.0/24")
    ));
    assert!(broken(
        &|value| value["firecracker"]["subnet"] = json!("10.217.0.0/29")
    ));
    assert!(broken(
        &|value| value["firecracker"]["dns"] = json!(["192.168.1.1"])
    ));
    assert!(broken(&|value| value["firecracker"]["dns"] = json!([])));
    assert!(broken(&|value| value["firecracker"]["extra"] = json!(1)));
    assert!(broken(&|value| value["classes"][0]["cpu"] = json!(3)));
    assert!(broken(&|value| value["classes"][0]["diskGiB"] = json!(80)));
    assert!(broken(&|value| value["launcher"] = json!("qemu")));
}

const TOKEN: &str = "fake-installation-token";
const LABEL: &str = "acme-2vcpu-ubuntu-2404";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_runs_jobs_on_restored_machines_and_no_state_leaks() {
    let dir = scratch();
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    let helper = FakeHelper::with_github(&dir.join("fc"), github.clone());
    let made = helper.clone();
    let launcher = tokio::task::spawn_blocking(move || {
        let launcher = FirecrackerLauncher::with_waits(
            Box::new(made),
            POOL,
            0,
            &config(),
            &[(2, 8192)],
            waits(),
        )
        .expect("launcher");
        assert!(launcher.wait_classes(Duration::from_secs(10)));
        launcher
    })
    .await
    .expect("join");
    let mut value = pool_json();
    value["url"] = json!("https://github.com/acme");
    value["runnerGroupId"] = json!(3);
    value["firecracker"]["subnet"] = json!("10.217.0.0/24");
    value["classes"] = json!([{ "labels": [LABEL], "cpu": 2, "memory": "8GiB", "max": 2 }]);
    let config: PoolConfig = serde_json::from_value(value).expect("a pool");
    config.check().expect("valid");
    let http = Http::new().expect("http");
    let access = Arc::new(
        RegistrationAccess::new(
            http.clone(),
            github.api_url(),
            "https://github.com/acme",
            Secret::new(TOKEN),
        )
        .expect("access"),
    );
    let client = Arc::new(ScaleSetClient::new(http, access, &config.binding));
    let recorder = Recorder::open(dir.join("records"), 7).expect("recorder");
    let timing = Timing {
        sweep_every: Duration::from_secs(3600),
        ..Timing::default()
    };
    let pool = Pool::with_timing(
        config,
        client,
        Arc::new(launcher),
        SignInBoard::new(),
        recorder,
        "arca-node-test",
        timing,
    );
    let (stop, watch) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(Arc::clone(&pool).run(watch));

    let writer = JobSpec {
        name: "leak-writer".to_string(),
        repo: "acme/app".to_string(),
        labels: vec![LABEL.to_string()],
        seconds: 0.2,
        writes: vec![
            "/home/runner/marker".to_string(),
            "docker:leak-image".to_string(),
        ],
        absent: vec![],
    };
    github.queue_job(writer);
    let until = Instant::now() + Duration::from_secs(30);
    while github.finished().is_empty() {
        assert!(Instant::now() < until, "the writer finished");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let reader = JobSpec {
        name: "leak-reader".to_string(),
        repo: "acme/app".to_string(),
        labels: vec![LABEL.to_string()],
        seconds: 0.2,
        writes: vec![],
        absent: vec![
            "/home/runner/marker".to_string(),
            "docker:leak-image".to_string(),
        ],
    };
    github.queue_job(reader);
    while github.finished().len() < 2 {
        assert!(Instant::now() < until, "the reader finished");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let finished = github.finished();
    assert_eq!(finished[0].result, "succeeded");
    assert_eq!(
        finished[1].result, "succeeded",
        "the reader found nothing of the writer's"
    );
    assert_ne!(
        finished[0].runner, finished[1].runner,
        "a fresh machine each"
    );

    let jails_used: BTreeSet<String> = helper
        .commands()
        .into_iter()
        .filter_map(|command| match command {
            Command::JailRestore { name, .. } => Some(name),
            _ => None,
        })
        .collect();
    assert!(jails_used.contains(&finished[0].runner) && jails_used.contains(&finished[1].runner));
    let _ = stop.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(30), task).await;
    let ended = tokio::task::spawn_blocking(move || {
        let until = Instant::now() + Duration::from_secs(10);
        while !helper.jails().is_empty() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        helper.jails()
    })
    .await
    .expect("join");
    assert!(ended.is_empty(), "no jail left: {ended:?}");
}

#[test]
fn the_guest_has_no_serial_console() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let _launcher = launcher(&helper);
    let boot = helper
        .api_calls()
        .into_iter()
        .find(|call| call.path == "/boot-source")
        .expect("the class's boot");
    let args = boot.body["boot_args"].as_str().expect("boot args");
    assert!(!args.contains("console="), "no serial console: {args}");
    assert!(args.contains("8250.nr_uarts=0"), "no serial port: {args}");
}

#[test]
fn the_key_carries_the_launchers_own_boot_settings() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let _launcher = launcher(&helper);
    let boot = helper
        .commands()
        .into_iter()
        .find_map(|command| match command {
            Command::Key { boot, .. } => Some(boot),
            _ => None,
        })
        .expect("a key asked");
    assert_eq!(boot, arca_runners::firecracker::boot_digest(2, 4096));
    assert_ne!(boot, arca_runners::firecracker::boot_digest(4, 4096));
    assert_ne!(boot, arca_runners::firecracker::boot_digest(2, 8192));
}

#[test]
fn a_class_whose_snapshot_fails_is_retried_in_the_background_and_takes_no_job_until_made() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    helper.fail_boots(2);
    let started = Instant::now();
    let launcher = FirecrackerLauncher::with_waits(
        Box::new(helper.clone()),
        POOL,
        0,
        &config(),
        &[(2, 4096)],
        waits(),
    )
    .expect("the launcher starts although its class's snapshot failed");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "no wait at start"
    );
    if !launcher.class_ready(2, 4096) {
        let refused = launcher
            .create(&spec("acme-0-00000e01"))
            .expect_err("no machine before the snapshot");
        assert!(refused.0.contains("snapshot"), "{refused}");
    }
    assert!(
        launcher.wait_classes(Duration::from_secs(10)),
        "made on a retry"
    );
    assert!(launcher.class_ready(2, 4096));
    let boots = helper
        .commands()
        .iter()
        .filter(|command| matches!(command, Command::JailBoot { .. }))
        .count();
    assert_eq!(boots, 3, "two failures, then the boot that worked");
    launcher.create(&spec("acme-0-00000e02")).expect("create");
}

#[test]
fn a_launcher_dropped_during_a_class_boot_ends_it_without_waiting() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    helper.not_ready(u32::MAX);
    let launcher = FirecrackerLauncher::with_waits(
        Box::new(helper.clone()),
        POOL,
        0,
        &config(),
        &[(2, 4096)],
        waits(),
    )
    .expect("launcher");
    let until = Instant::now() + Duration::from_secs(5);
    while helper.jails().is_empty() {
        assert!(Instant::now() < until, "the class's boot started");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!launcher.class_ready(2, 4096));
    let dropped = Instant::now();
    drop(launcher);
    assert!(
        dropped.elapsed() < Duration::from_millis(500),
        "a stop does not wait for a boot"
    );
    let until = Instant::now() + Duration::from_secs(5);
    while !helper.jails().is_empty() {
        assert!(
            Instant::now() < until,
            "the boot's jail is ended: {:?}",
            helper.jails()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        helper.snapshots().is_empty(),
        "no snapshot of a cancelled boot"
    );
}

#[test]
fn a_slot_whose_jail_could_not_be_ended_is_freed_by_its_destroy() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let launcher = launcher(&helper);
    helper.fail_restores(1);
    helper.fail_ends(1);
    launcher
        .create(&spec("acme-0-0000bad2"))
        .expect_err("the restore failed and so did its end");
    launcher.create(&spec("acme-0-0000bad3")).expect("create");
    assert!(
        helper.commands().iter().any(|command| matches!(command,
        Command::JailRestore { name, slot: 1, .. } if name == "acme-0-0000bad3")),
        "slot 0 is still held"
    );
    launcher
        .destroy("acme-0-0000bad2")
        .expect("the destroy ends it");
    launcher.create(&spec("acme-0-0000bad4")).expect("create");
    assert!(
        helper.commands().iter().any(|command| matches!(command,
        Command::JailRestore { name, slot: 0, .. } if name == "acme-0-0000bad4")),
        "slot 0 is free again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweep_never_ends_a_class_boot_under_way() {
    let dir = scratch();
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    let helper = FakeHelper::with_github(&dir.join("fc"), github.clone());
    // About 3 s to Docker: three sweeps come by during the class's boot.
    helper.not_ready(30);
    let made = helper.clone();
    let launcher = tokio::task::spawn_blocking(move || {
        FirecrackerLauncher::with_waits(Box::new(made), POOL, 0, &config(), &[(2, 8192)], waits())
            .expect("launcher")
    })
    .await
    .expect("join");
    let mut value = pool_json();
    value["url"] = json!("https://github.com/acme");
    value["runnerGroupId"] = json!(3);
    value["firecracker"]["subnet"] = json!("10.217.0.0/24");
    value["classes"] = json!([{ "labels": [LABEL], "cpu": 2, "memory": "8GiB", "max": 2 }]);
    let config: PoolConfig = serde_json::from_value(value).expect("a pool");
    config.check().expect("valid");
    let http = Http::new().expect("http");
    let access = Arc::new(
        RegistrationAccess::new(
            http.clone(),
            github.api_url(),
            "https://github.com/acme",
            Secret::new(TOKEN),
        )
        .expect("access"),
    );
    let client = Arc::new(ScaleSetClient::new(http, access, &config.binding));
    let recorder = Recorder::open(dir.join("records"), 7).expect("recorder");
    let timing = Timing {
        sweep_every: Duration::from_secs(1),
        ..Timing::default()
    };
    let pool = Pool::with_timing(
        config,
        client,
        Arc::new(launcher),
        SignInBoard::new(),
        recorder,
        "arca-node-test",
        timing,
    );
    let (stop, watch) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(Arc::clone(&pool).run(watch));
    let until = Instant::now() + Duration::from_secs(20);
    while pool.capacity(0) == 0 {
        assert!(
            Instant::now() < until,
            "the class's snapshot was made under the sweeps"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let commands = helper.commands();
    let boots = commands
        .iter()
        .filter(|command| matches!(command, Command::JailBoot { .. }))
        .count();
    assert_eq!(boots, 1, "one boot, never ended by a sweep");
    let kept = commands
        .iter()
        .position(|command| matches!(command, Command::Keep { .. }))
        .expect("kept");
    assert!(
        !commands[..kept]
            .iter()
            .any(|command| matches!(command, Command::End { name, .. } if name.contains("-s-"))),
        "no end of the snapshot jail before it was kept"
    );
    let _ = stop.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(30), task).await;
}

#[test]
fn a_pools_jails_carry_its_index_for_their_users() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let launcher = FirecrackerLauncher::with_waits(
        Box::new(helper.clone()),
        POOL,
        7,
        &config(),
        &[(2, 4096)],
        waits(),
    )
    .expect("launcher");
    assert!(launcher.wait_classes(Duration::from_secs(10)));
    launcher.create(&spec("acme-0-00000700")).expect("create");
    let commands = helper.commands();
    assert!(
        commands
            .iter()
            .any(|command| matches!(command, Command::JailBoot { users: 7, .. }))
    );
    assert!(
        commands
            .iter()
            .any(|command| matches!(command, Command::JailRestore { users: 7, .. }))
    );
}

#[test]
fn a_kept_snapshot_is_used_although_its_boot_jail_did_not_end() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    helper.fail_ends(1);
    let launcher = FirecrackerLauncher::with_waits(
        Box::new(helper.clone()),
        POOL,
        0,
        &config(),
        &[(2, 4096)],
        waits(),
    )
    .expect("launcher");
    assert!(
        launcher.wait_classes(Duration::from_secs(5)),
        "the kept snapshot counts"
    );
    let boots = helper
        .commands()
        .iter()
        .filter(|command| matches!(command, Command::JailBoot { .. }))
        .count();
    assert_eq!(boots, 1, "no second boot for a snapshot the store has");
    launcher.create(&spec("acme-0-00000801")).expect("create");
}

#[test]
fn a_restore_that_fails_says_what_firecracker_logged() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let launcher = launcher(&helper);
    helper.fail_restores(1);
    let error = launcher
        .create(&spec("acme-0-0000bad5"))
        .expect_err("the restore failed");
    assert!(
        error
            .0
            .contains("the memory file does not match the state file"),
        "{error}"
    );
}

#[test]
fn a_machine_that_was_never_made_is_not_dialled() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let launcher = launcher(&helper);
    helper.fail_restores(1);
    helper.fail_ends(1);
    launcher
        .create(&spec("acme-0-0000bad6"))
        .expect_err("the restore failed and so did its end");
    let refused = launcher
        .collect_logs("acme-0-0000bad6")
        .expect_err("no agent to read");
    assert!(refused.0.contains("never made"), "{refused}");
    assert!(launcher.ready("acme-0-0000bad6").is_err());
    launcher.destroy("acme-0-0000bad6").expect("destroy");
}

/// A class whose first boot never brings Docker up and whose snapshot jail then fails to end `failed_ends` times in a
/// row: each retry finds the jail still there until an end works, and the boot after that is let through. Answers the
/// slot the first job is given once the class is made.
fn first_slot_after_held_snapshot_jails(failed_ends: u32) -> u32 {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    helper.not_ready(u32::MAX);
    helper.fail_ends(failed_ends);
    let launcher = FirecrackerLauncher::with_waits(
        Box::new(helper.clone()),
        POOL,
        0,
        &config(),
        &[(2, 4096)],
        Waits {
            boot: Duration::from_millis(300),
            retry_first: Duration::from_millis(500),
            retry_max: Duration::from_secs(1),
        },
    )
    .expect("launcher");
    let until = Instant::now() + Duration::from_secs(10);
    while !helper
        .commands()
        .iter()
        .any(|command| matches!(command, Command::End { name, .. } if name.contains("-s-")))
    {
        assert!(Instant::now() < until, "the first boot's jail was ended");
        std::thread::sleep(Duration::from_millis(2));
    }
    // From now on a boot brings Docker up: the boot after the jail is gone makes the snapshot.
    helper.not_ready(0);
    assert!(
        launcher.wait_classes(Duration::from_secs(20)),
        "the class is made once its old jail is ended"
    );
    launcher.create(&spec("acme-0-00000901")).expect("create");
    helper
        .commands()
        .iter()
        .find_map(|command| match command {
            Command::JailRestore { name, slot, .. } if name == "acme-0-00000901" => Some(*slot),
            _ => None,
        })
        .expect("the job's restore")
}

#[test]
fn a_held_snapshot_jail_frees_its_slot_when_a_retry_ends_it() {
    assert_eq!(
        first_slot_after_held_snapshot_jails(1),
        0,
        "slot 0, held by the snapshot jail whose end failed, is free once a retry's end worked"
    );
}

#[test]
fn a_second_failed_end_keeps_the_first_held_slot_and_frees_both() {
    assert_eq!(
        first_slot_after_held_snapshot_jails(2),
        0,
        "neither the first held slot nor the second is lost"
    );
}

#[test]
fn a_destroy_never_ends_a_class_boot_under_way() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    helper.not_ready(u32::MAX);
    let launcher = FirecrackerLauncher::with_waits(
        Box::new(helper.clone()),
        POOL,
        0,
        &config(),
        &[(2, 4096)],
        Waits {
            boot: Duration::from_secs(30),
            ..waits()
        },
    )
    .expect("launcher");
    let until = Instant::now() + Duration::from_secs(5);
    let booting = loop {
        if let Some(name) = helper.jails().into_iter().next() {
            break name;
        }
        assert!(Instant::now() < until, "the class's boot started");
        std::thread::sleep(Duration::from_millis(5));
    };
    // A sweep that listed this name when it was a held jail, and destroys it late, finds a new class boot under it.
    let refused = launcher
        .destroy(&booting)
        .expect_err("a class boot under way is the launcher's own");
    assert!(refused.0.contains("under way"), "{refused}");
    assert_eq!(helper.jails(), vec![booting.clone()], "the boot goes on");
    assert!(
        !helper
            .commands()
            .iter()
            .any(|command| matches!(command, Command::End { name, .. } if *name == booting)),
        "no end of the class boot"
    );
}

/// A jail an earlier run left, marked with `pool`.
fn leftover(helper: &FakeHelper, pool: &str, name: &str, slot: u32) {
    helper
        .run(&Command::JailBoot {
            pool: pool.to_string(),
            name: name.to_string(),
            key: "0123456789abcdef".to_string(),
            kernel: "vmlinux".to_string(),
            rootfs: "rootfs.ext4".to_string(),
            subnet: Subnet::parse("10.217.0.0/24").expect("subnet"),
            slot,
            users: 0,
        })
        .expect("a jail left by an earlier run");
}

fn net_downs(helper: &FakeHelper) -> Vec<String> {
    helper
        .commands()
        .into_iter()
        .filter_map(|command| match command {
            Command::NetDown { pool } => Some(pool),
            _ => None,
        })
        .collect()
}

#[test]
fn a_nodes_start_ends_every_jail_left_and_a_removed_pools_rules() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    leftover(&helper, POOL, "acme-0-00000a01", 0);
    leftover(&helper, "old", "old-0-00000a02", 0);
    leftover(&helper, "old", "old-s-0123abcd", 1);
    let gone = end_leftovers(&helper, &[POOL.to_string()]).expect("every jail ended");
    assert_eq!(gone, vec!["old".to_string()], "the removed pool is named");
    assert!(helper.jails().is_empty(), "{:?}", helper.jails());
    assert_eq!(
        net_downs(&helper),
        vec!["old".to_string()],
        "only the removed pool's rules are deleted"
    );
}

#[test]
fn a_removed_pools_rules_stay_while_one_of_its_jails_is_left() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    leftover(&helper, "old", "old-0-00000a03", 0);
    helper.fail_ends(1);
    let error = end_leftovers(&helper, &[POOL.to_string()]).expect_err("an end failed");
    assert!(error.0.contains("old-0-00000a03"), "{error}");
    assert_eq!(helper.jails(), vec!["old-0-00000a03".to_string()]);
    assert!(
        net_downs(&helper).is_empty(),
        "the rules of a jail that may still run are kept"
    );
}

#[test]
fn a_jail_list_that_fails_deletes_no_pools_rules() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    // Marked pools are listed in name order: "able"'s list is the one that fails, before "old"'s.
    leftover(&helper, "able", "able-0-00000a04", 0);
    leftover(&helper, "old", "old-0-00000a05", 1);
    helper.fail_lists(1);
    let error = end_leftovers(&helper, &[POOL.to_string()]).expect_err("a list failed");
    assert_eq!(
        net_downs(&helper),
        Vec::<String>::new(),
        "no pool's rules are deleted on an incomplete inventory"
    );
    assert!(error.0.contains("could not all be listed"), "{error}");
    assert!(
        helper.jails().contains(&"able-0-00000a04".to_string()),
        "the jail the failed list hid is left as it is"
    );
}

#[test]
fn a_removed_pools_rules_that_failed_to_go_are_tried_again_once_its_last_jail_is_gone() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    // The run before had pool "old" up, with one job machine.
    helper
        .run(&Command::NetUp {
            pool: "old".to_string(),
            subnet: Subnet::parse("10.217.0.0/24").expect("subnet"),
        })
        .expect("its rules");
    leftover(&helper, "old", "old-0-00000a06", 0);
    helper.fail_net_downs(1);
    let error = end_leftovers(&helper, &[POOL.to_string()]).expect_err("the net-down failed");
    assert!(error.0.contains("pool old's network rules"), "{error}");
    assert!(helper.jails().is_empty(), "its last jail is ended");
    // The next start still finds the pool, with no jail left to name it, and deletes its rules.
    let gone = end_leftovers(&helper, &[POOL.to_string()]).expect("the retry works");
    assert_eq!(gone, vec!["old".to_string()]);
    assert_eq!(
        net_downs(&helper),
        vec!["old".to_string(), "old".to_string()]
    );
    assert_eq!(
        end_leftovers(&helper, &[POOL.to_string()]).expect("nothing left"),
        Vec::<String>::new(),
        "a pool whose rules went is not named again"
    );
}

const SLOT_RACE: &str =
    "a_sweep_between_a_failed_snapshot_end_and_its_bookkeeping_never_loses_the_slot";

/// The maker's snapshot is kept but its jail's end fails. While the maker writes that to its log, a sweep lists the jail
/// and its destroy ends it. The maker's log line is held up the way a slow standard error does it: run in a child
/// process whose standard error is a pipe the parent leaves full until the sweep had its chance.
#[test]
fn a_sweep_between_a_failed_snapshot_end_and_its_bookkeeping_never_loses_the_slot() {
    use std::io::{BufRead as _, Read as _, Write as _};
    if std::env::var_os("ARCA_SLOT_RACE_CHILD").is_none() {
        let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([SLOT_RACE, "--exact", "--nocapture", "--test-threads=1"])
            .env("ARCA_SLOT_RACE_CHILD", "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("the child test");
        let (stdout, mut stderr) = (
            child.stdout.take().expect("stdout"),
            child.stderr.take().expect("stderr"),
        );
        let (drain, drained) = std::sync::mpsc::channel();
        let out = std::thread::spawn(move || {
            let mut text = String::new();
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                // libtest's "test <name> ... " has no line end of its own.
                if line.ends_with("drain") {
                    let _ = drain.send(());
                }
                text.push_str(&line);
                text.push('\n');
            }
            text
        });
        let _ = drained.recv_timeout(Duration::from_secs(60));
        let mut errors = String::new();
        let _ = stderr.read_to_string(&mut errors);
        let status = child.wait().expect("the child ends");
        let out = out.join().expect("its output");
        assert!(
            status.success(),
            "{out}\n{}",
            errors.trim_start_matches('.')
        );
        return;
    }
    // Standard error is held: this write fills the pipe and waits, holding it, until the parent reads.
    let filler = std::thread::spawn(|| {
        let _ = std::io::stderr().write_all(&vec![b'.'; 1 << 20]);
    });
    std::thread::sleep(Duration::from_millis(200));
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    // The first end is the snapshot jail's, after its snapshot was kept.
    helper.fail_ends(1);
    let launcher = Arc::new(
        FirecrackerLauncher::with_waits(
            Box::new(helper.clone()),
            POOL,
            0,
            &config(),
            &[(2, 4096)],
            waits(),
        )
        .expect("launcher"),
    );
    let sweep = {
        let launcher = Arc::clone(&launcher);
        std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(20);
            while Instant::now() < until {
                let names = launcher.existing().map_err(|error| error.0)?;
                if let Some(name) = names.into_iter().find(|name| name.contains("-s-")) {
                    return launcher.destroy(&name).map_err(|error| error.0);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err("the snapshot jail was never listed".to_string())
        })
    };
    let until = Instant::now() + Duration::from_secs(3);
    while !sweep.is_finished() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    println!("drain");
    std::io::stdout().flush().expect("stdout");
    let swept = sweep.join().expect("the sweep");
    swept.expect("the sweep ended the jail whose end had failed");
    filler.join().expect("the filler");
    assert!(
        launcher.wait_classes(Duration::from_secs(10)),
        "the class's snapshot was kept"
    );
    launcher.create(&spec("acme-0-00000c01")).expect("create");
    let slot = helper
        .commands()
        .iter()
        .find_map(|command| match command {
            Command::JailRestore { name, slot, .. } if name == "acme-0-00000c01" => Some(*slot),
            _ => None,
        })
        .expect("the job's restore");
    assert_eq!(slot, 0, "the slot of the jail the sweep ended is free");
    assert!(helper.jails().contains(&"acme-0-00000c01".to_string()));
}
