//! The Firecracker launcher against a fake root helper whose jails run a fake Firecracker API socket and a fake guest
//! agent: a class's snapshot is made once (boot, agent ready, pause, full snapshot, kept) and reused; a job is a
//! restore of it with its own tap and slot, made unique before its runner starts, watched, its logs read, destroyed;
//! a crash mid-job and a restore that fails are handled; the pool runs jobs through it against the fake GitHub with no
//! state leaking between jobs; the root helper refuses anything outside its command set; the config is checked.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use arca_runners::access::RegistrationAccess;
use arca_runners::config::{FirecrackerConfig, LauncherKind, PoolConfig};
use arca_runners::fake::{FakeGitHub, JobSpec};
use arca_runners::firecracker::fake::FakeHelper;
use arca_runners::firecracker::helper::{Command, Helper, ROOT_DISK, Subnet, tap_name};
use arca_runners::firecracker::{FirecrackerLauncher, MACHINE_ENDED, Place, Waits};
use arca_runners::launcher::{AnyLauncher, LaunchError, Launcher, MachineSpec, RunnerStart};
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
        uid_range: 0,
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
    let expected_subnet = Subnet::parse(&config().subnet).expect("subnet");
    assert!(commands.iter().any(
        |command| matches!(command, Command::NetUp { pool, subnet, users: 0 }
        if pool == POOL && *subnet == expected_subnet)
    ));
    let boot = commands
        .iter()
        .find_map(|command| match command {
            Command::JailBoot {
                name,
                kernel,
                rootfs,
                slot,
                require_reflinks: true,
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
            Command::JailRestore {
                name,
                slot,
                require_reflinks: true,
                ..
            } => Some((name, slot)),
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
fn any_launcher_forwards_every_method() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let launcher = launcher(&helper);
    let name = "acme-0-0000000a";
    launcher.create(&spec(name)).expect("create");
    let place = launcher.place(name).expect("a place");
    assert_eq!(place.slot, 0);
    assert!(
        place.root.ends_with("acme-0-0000000a/root"),
        "{:?}",
        place.root
    );
    let memory = launcher.memory_used_mib(name);
    let any = AnyLauncher::Firecracker(launcher);
    assert_eq!(any.place(name), Some(place));
    assert_eq!(any.place("acme-0-0000000b"), None);
    assert!(any.disk_free_mib().is_some_and(|mib| mib > 0));
    // A test host has no cgroup for the jail, so this answer cannot tell a forward from the default: the lint on the
    // impl (`clippy::missing_trait_methods`) refuses a method left out.
    assert_eq!(any.memory_used_mib(name), memory);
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
        "net-up acme 10.217.0.0/24 0 extra",
        "net-up acme 10.217.0.0/24 256",
        "net-up acme 8.8.8.0/24 0",
        "net-up acme 10.217.0.1/24 0",
        "net-up acme 10.0.0.0/8 0",
        "net-up Acme 10.217.0.0/24 0",
        "net-up ../acme 10.217.0.0/24 0",
        "reconcile ../acme",
        "jail-restore acme other-0-00000001 0123456789abcdef 10.217.0.0/24 0 0",
        "jail-restore acme acme 0123456789abcdef 10.217.0.0/24 0 0",
        "jail-restore acme acme-0-0000/../x 0123456789abcdef 10.217.0.0/24 0 0",
        "jail-restore acme acme-0-00000001 0123456789ABCDEF 10.217.0.0/24 0 0",
        "jail-restore acme acme-0-00000001 0123456789abcde 10.217.0.0/24 0 0",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 64 0",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 -1 0",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 0 256",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 0 0 extra",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 0 --require-reflinks",
        "jail-boot acme acme-s-01234567 0123456789abcdef vmlinux rootfs.ext4 10.217.0.0/24 0 0 --require-reflinks x",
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
        "exec acme /bin/sh",
    ] {
        assert!(
            Command::parse(&words(refused)).is_err(),
            "{refused:?} is refused"
        );
    }
    for accepted in [
        "net-up acme 10.217.0.0/24",
        "net-up acme 10.217.0.0/24 1",
        "net-down acme",
        "reconcile",
        "reconcile acme second",
        "key acme vmlinux-6.18.65 rootfs-ubuntu24.ext4 2 4096 0123456789abcdef",
        "jail-boot acme acme-s-01234567 0123456789abcdef vmlinux rootfs.ext4 10.217.0.0/24 0 0",
        "jail-boot acme acme-s-01234567 0123456789abcdef vmlinux rootfs.ext4 10.217.0.0/24 0 0 --require-reflinks",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 63 0",
        "jail-restore acme acme-0-00000001 0123456789abcdef 10.217.0.0/24 63 0 --require-reflinks",
        "keep acme acme-s-01234567 0123456789abcdef",
        "prune acme",
        "prune acme 0123456789abcdef fedcba9876543210",
        "end acme acme-0-00000001",
        "list acme",
    ] {
        let command =
            Command::parse(&words(accepted)).unwrap_or_else(|why| panic!("{accepted:?}: {why}"));
        assert_eq!(command.args(), words(accepted), "args read back");
    }
    let explicit = Command::parse(&words("net-up acme 10.217.0.0/24 0")).expect("explicit zero");
    assert!(matches!(explicit, Command::NetUp { users: 0, .. }));
    assert_eq!(explicit.args(), words("net-up acme 10.217.0.0/24"));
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
        let launcher =
            FirecrackerLauncher::with_waits(Box::new(made), POOL, &config(), &[(2, 8192)], waits())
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

/// The settings' part of the key, written down: it is the same in every release of Arca, so an update keeps the
/// snapshots. When this fails, a class's first boot or [`arca_fc_agent::RUNNER_PROTOCOL`] changed, and every node makes
/// its snapshots again: write the new digests down only if that is meant.
#[test]
fn a_release_of_arca_alone_keeps_the_snapshot_key() {
    use arca_runners::firecracker::boot_digest;
    assert_eq!(arca_fc_agent::RUNNER_PROTOCOL, 1);
    assert_eq!(boot_digest(2, 4096), "c962dd7b8bc5a609");
    assert_eq!(boot_digest(4, 16384), "b8120d9ec70e2c7c");
}

#[test]
fn a_snapshot_cut_short_is_made_again_at_the_next_start() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    drop(launcher(&helper));
    let boots = || {
        helper
            .commands()
            .iter()
            .filter(|command| matches!(command, Command::JailBoot { .. }))
            .count()
    };
    drop(launcher(&helper));
    assert_eq!(boots(), 1, "a whole snapshot is used again");
    let kept = helper.snapshots();
    assert_eq!(kept.len(), 1, "{kept:?}");
    let memory = helper.store().join(&kept[0]).join("snap.mem");
    let whole = std::fs::metadata(&memory).expect("memory").len();
    assert_eq!(whole, 4096 << 20);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&memory)
        .expect("memory")
        .set_len(whole - 4096)
        .expect("cut");
    let launcher = launcher(&helper);
    assert_eq!(boots(), 2, "made again");
    assert_eq!(std::fs::metadata(&memory).expect("memory").len(), whole);
    launcher.create(&spec("acme-0-0000cafe")).expect("create");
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
        FirecrackerLauncher::with_waits(Box::new(made), POOL, &config(), &[(2, 8192)], waits())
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
fn a_pools_jails_carry_its_reserved_uid_range() {
    let dir = scratch();
    let helper = FakeHelper::new(&dir);
    let launcher = FirecrackerLauncher::with_waits(
        Box::new(helper.clone()),
        POOL,
        &FirecrackerConfig {
            uid_range: 7,
            ..config()
        },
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
            .any(|command| matches!(command, Command::NetUp { users: 7, .. }))
    );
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

/// The fake helper a test's launcher is given: it hangs up its sender once the launcher and its snapshot maker are
/// done with it.
struct Watched {
    helper: FakeHelper,
    _alive: mpsc::Sender<()>,
}

impl Helper for Watched {
    fn run(&self, command: &Command) -> Result<String, LaunchError> {
        self.helper.run(command)
    }
}

/// A test's fake helper and its launchers. Dropped, an unwind too, it waits until every launcher it made is dropped
/// and that launcher's snapshot maker has finished, then ends every jail left: whatever assertion fails, no fake
/// microVM outlives its test. Made first, it drops after the test's launchers, gates and threads.
struct Bench {
    dir: std::path::PathBuf,
    helper: FakeHelper,
    alive: Option<mpsc::Sender<()>>,
    gone: mpsc::Receiver<()>,
}

impl Bench {
    fn new() -> Self {
        let dir = scratch();
        let (alive, gone) = mpsc::channel();
        Self {
            helper: FakeHelper::new(&dir),
            dir,
            alive: Some(alive),
            gone,
        }
    }

    /// A launcher of `classes`: its snapshot maker makes the missing ones in the background.
    fn launcher(&self, classes: &[(u32, u64)]) -> FirecrackerLauncher {
        let alive = self.alive.clone().expect("the bench");
        FirecrackerLauncher::with_waits(
            Box::new(Watched {
                helper: self.helper.clone(),
                _alive: alive,
            }),
            POOL,
            &config(),
            classes,
            waits(),
        )
        .expect("launcher")
    }

    /// A launcher whose class (2, 4096) is made, as [`launcher`] makes it.
    fn made(&self) -> FirecrackerLauncher {
        let launcher = self.launcher(&[(2, 4096)]);
        assert!(
            launcher.wait_classes(Duration::from_secs(10)),
            "the class's snapshot"
        );
        launcher
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        drop(self.alive.take());
        let finished = self.gone.recv_timeout(Duration::from_secs(60))
            == Err(mpsc::RecvTimeoutError::Disconnected);
        self.helper.disarm();
        for name in self.helper.jails() {
            let _ = self.helper.run(&Command::End {
                pool: POOL.to_string(),
                name,
            });
        }
        if !std::thread::panicking() {
            assert!(finished, "every snapshot maker finished");
        }
    }
}

/// Creates the job `name` and answers its slot, which no other jail that exists owns.
fn create_apart(helper: &FakeHelper, launcher: &FirecrackerLauncher, name: &str) -> u32 {
    launcher.create(&spec(name)).expect("create");
    let owned = helper.jail_slots();
    let slot = owned[name];
    for (other, &taken) in &owned {
        assert!(
            other == name || taken != slot,
            "{name} was given slot {slot}, which {other} owns: {owned:?}"
        );
    }
    slot
}

/// Destroys the jobs `names`, and no jail is left.
fn end_all(helper: &FakeHelper, launcher: &FirecrackerLauncher, names: &[&str]) {
    for name in names {
        launcher.destroy(name).expect("destroy");
    }
    assert_eq!(helper.jails(), Vec::<String>::new(), "no jail is left");
}

/// Makes class (2, 4096) through the failures armed on the bench's helper, then two jobs, and ends them: the class's
/// snapshot jail, whether a placeholder of it was left, and the jobs' slots.
fn two_jobs_after(bench: &Bench) -> (String, bool, Vec<u32>) {
    let helper = &bench.helper;
    let launcher = bench.made();
    let jail = helper
        .commands()
        .into_iter()
        .find_map(|command| match command {
            Command::JailBoot { name, .. } => Some(name),
            _ => None,
        })
        .expect("a class boot");
    let held = launcher.agent_socket(&jail).is_some();
    let jobs = ["acme-0-000000f0", "acme-0-000000f1"];
    let slots = jobs
        .iter()
        .map(|name| create_apart(helper, &launcher, name))
        .collect();
    end_all(helper, &launcher, &jobs);
    (jail, held, slots)
}

#[test]
fn a_held_snapshot_jail_ended_by_a_later_try_frees_its_slot() {
    let bench = Bench::new();
    // The first try fails and so does its end: its slot is held. A later try ends the jail of that name.
    bench.helper.fail_boots(1);
    bench.helper.fail_ends(1);
    let (jail, held, slots) = two_jobs_after(&bench);
    assert!(!held, "no placeholder of {jail} is left");
    assert_eq!(slots, [0, 1], "every slot is free again");
}

#[test]
fn failed_tries_of_a_held_snapshot_jail_boot_nothing_new_while_it_is_held() {
    let bench = Bench::new();
    // Two boots fail and so do two ends.
    bench.helper.fail_boots(2);
    bench.helper.fail_ends(2);
    let (jail, held, slots) = two_jobs_after(&bench);
    let boots: Vec<u32> = bench
        .helper
        .commands()
        .into_iter()
        .filter_map(|command| match command {
            Command::JailBoot { slot, .. } => Some(slot),
            _ => None,
        })
        .collect();
    // Keeping the older entry and freeing the newer slot boots [0, 1, 1]; overwriting it, [0, 1, 2]; overwriting it
    // and freeing the older, [0, 1, 0].
    assert_eq!(
        boots,
        [0, 0, 0],
        "no try boots on a new slot while the first one's is held"
    );
    assert!(!held, "no placeholder of {jail} is left");
    assert_eq!(slots, [0, 1], "every slot is free again");
}

/// The command a gate of the fake helper holds the reply of.
fn reached(gate: &mpsc::Receiver<Command>) -> Command {
    gate.recv_timeout(Duration::from_secs(10))
        .expect("the gated command")
}

#[test]
fn no_job_is_given_the_slot_of_a_listed_snapshot_jail() {
    let bench = Bench::new();
    let helper = &bench.helper;
    drop(bench.made());
    // The first try of class (2, 8192) makes no jail and its end fails, and so does the next end. The try that boots
    // a jail is paused once its snapshot is kept.
    helper.fail_boots(1);
    helper.fail_ends(2);
    let (kept, go) = helper.gate("keep");
    let launcher = bench.launcher(&[(2, 4096), (2, 8192)]);
    let Command::Keep { name, .. } = reached(&kept) else {
        panic!("a keep")
    };
    create_apart(helper, &launcher, "acme-0-000000f0");
    // Its end fails: the snapshot is made, the jail stays.
    helper.fail_ends(1);
    drop(go);
    assert!(launcher.wait_classes(Duration::from_secs(10)));
    assert!(helper.jails().contains(&name), "{name} is still listed");
    create_apart(helper, &launcher, "acme-0-000000f1");
    launcher
        .destroy(&name)
        .expect("the sweep's destroy ends it");
    end_all(helper, &launcher, &["acme-0-000000f0", "acme-0-000000f1"]);
}

/// Class (2, 4096) made, a launcher of it and of classes a (2, 8192) and b (4, 8192). Class a's first try boots its
/// jail, cannot keep its snapshot and cannot end it: a placeholder holds it. Class b's first try fails at its jail,
/// and the maker is paused in it until the returned sender sends or is dropped. Answers the launcher, a's name, b's
/// name and that sender.
fn a_held_b_paused(bench: &Bench) -> (FirecrackerLauncher, String, String, mpsc::Sender<()>) {
    let helper = &bench.helper;
    drop(bench.made());
    let (boot, go) = helper.gate("jail-boot");
    let launcher = bench.launcher(&[(2, 4096), (2, 8192), (4, 8192)]);
    let Command::JailBoot { name: a, .. } = reached(&boot) else {
        panic!("class a's boot")
    };
    std::fs::remove_file(
        bench
            .dir
            .join("jails")
            .join(&a)
            .join("root")
            .join(ROOT_DISK),
    )
    .expect("the jail's disk");
    helper.fail_ends(1);
    helper.fail_boots(1);
    let (boot, go_b) = helper.gate("jail-boot");
    drop(go);
    let Command::JailBoot { name: b, .. } = reached(&boot) else {
        panic!("class b's boot")
    };
    assert_ne!(a, b, "two classes");
    assert!(
        launcher.agent_socket(&a).is_some(),
        "a placeholder holds class a's jail"
    );
    (launcher, a, b, go_b)
}

#[test]
fn a_sweep_ending_an_older_snapshot_jail_never_reaches_the_next_try() {
    let bench = Bench::new();
    let helper = &bench.helper;
    let (launcher, a, b, go_first) = a_held_b_paused(&bench);
    std::thread::scope(|scope| {
        // The pool's sweep lists class a's jail and ends it; its destroy is paused before its bookkeeping.
        assert!(launcher.existing().expect("existing").contains(&a));
        let (end, go_end) = helper.gate("end");
        let launcher = &launcher;
        let gone = a.clone();
        let destroy = scope.spawn(move || launcher.destroy(&gone));
        reached(&end);
        assert!(!helper.jails().contains(&a), "class a's old jail is gone");
        // The maker's next round: class a's try comes first, then class b's, paused again.
        helper.fail_boots(1);
        let (boot, go_next) = helper.gate("jail-boot");
        drop(go_first);
        let Command::JailBoot { name, .. } = reached(&boot) else {
            panic!("a class boot")
        };
        assert_eq!(
            name, b,
            "class a's try did nothing while its name was being ended"
        );
        create_apart(helper, launcher, "acme-0-000000f0");
        drop(go_end);
        destroy.join().expect("destroy").expect("destroyed");
        assert!(
            launcher.agent_socket(&a).is_none(),
            "no placeholder of {a} is left"
        );
        drop(go_next);
        assert!(launcher.wait_classes(Duration::from_secs(10)));
        let boots: Vec<u32> = helper
            .commands()
            .into_iter()
            .filter_map(|command| match command {
                Command::JailBoot { name, slot, .. } if name == a => Some(slot),
                _ => None,
            })
            .collect();
        assert_eq!(
            boots,
            [0, 0],
            "class a's next try boots fresh on the freed slot"
        );
        create_apart(helper, launcher, "acme-0-000000f1");
        end_all(helper, launcher, &["acme-0-000000f0", "acme-0-000000f1"]);
    });
}

#[test]
fn a_destroy_of_a_snapshot_jail_under_way_leaves_it_alone() {
    let bench = Bench::new();
    let helper = &bench.helper;
    drop(bench.made());
    let (boot, go) = helper.gate("jail-boot");
    let launcher = bench.launcher(&[(2, 4096), (2, 8192)]);
    // The maker's try is paused once its jail has booted.
    let Command::JailBoot { name, .. } = reached(&boot) else {
        panic!("a class boot")
    };
    launcher
        .destroy(&name)
        .expect("the sweep lists it again later");
    assert!(helper.jails().contains(&name), "the jail is left");
    assert!(
        !helper
            .commands()
            .iter()
            .any(|command| matches!(command, Command::End { name: ended, .. } if *ended == name)),
        "nothing ended it"
    );
    assert!(launcher.agent_socket(&name).is_none(), "no placeholder");
    // Its slot is still the try's.
    create_apart(helper, &launcher, "acme-0-000000f0");
    drop(go);
    assert!(launcher.wait_classes(Duration::from_secs(10)));
    end_all(helper, &launcher, &["acme-0-000000f0"]);
}

#[test]
fn a_snapshot_try_that_unwinds_leaves_its_jail_to_the_sweep_and_its_slot_held() {
    let bench = Bench::new();
    let helper = &bench.helper;
    drop(bench.made());
    // Class (2, 8192)'s try boots and keeps its snapshot; its end panics, and the maker's thread unwinds.
    let unwound = helper.panic_on_end();
    let launcher = bench.launcher(&[(2, 4096), (2, 8192)]);
    unwound
        .recv_timeout(Duration::from_secs(10))
        .expect("the maker unwound");
    let jails = helper.jails();
    assert_eq!(
        launcher.existing().expect("existing"),
        jails,
        "the sweep sees the jail"
    );
    let jail = &jails[0];
    assert!(
        launcher.agent_socket(jail).is_some(),
        "a placeholder holds its slot"
    );
    assert_eq!(create_apart(helper, &launcher, "acme-0-000000f0"), 1);
    launcher.destroy(jail).expect("the sweep's destroy ends it");
    assert!(!helper.jails().contains(jail), "{jail} is ended");
    assert_eq!(
        create_apart(helper, &launcher, "acme-0-000000f1"),
        0,
        "its slot is free again"
    );
    end_all(helper, &launcher, &["acme-0-000000f0", "acme-0-000000f1"]);
}

#[test]
fn a_job_destroy_ends_its_jail_while_a_sweep_list_is_paused() {
    let bench = Bench::new();
    let helper = &bench.helper;
    let launcher = bench.made();
    let job = "acme-0-000000f0";
    create_apart(helper, &launcher, job);
    std::thread::scope(|scope| {
        // The pool's sweep asks for the list, and the answer is paused.
        let (list, go_list) = helper.gate("list");
        let launcher = &launcher;
        let sweep = scope.spawn(move || launcher.existing());
        reached(&list);
        // The job's teardown does not wait for it.
        let (destroyed, on_destroyed) = mpsc::channel();
        scope.spawn(move || {
            let _ = destroyed.send(launcher.destroy(job));
        });
        on_destroyed
            .recv_timeout(Duration::from_secs(10))
            .expect("the job's destroy returns while the sweep's list is paused")
            .expect("destroyed");
        assert!(!helper.jails().contains(&job.to_string()), "{job} is gone");
        drop(go_list);
        sweep.join().expect("the sweep").expect("existing");
    });
    end_all(helper, &launcher, &[]);
}

#[test]
fn a_late_listing_of_a_snapshot_name_never_ends_its_fresh_jail() {
    let bench = Bench::new();
    let helper = &bench.helper;
    let (launcher, a, _, go_b) = a_held_b_paused(&bench);
    std::thread::scope(|scope| {
        // The pool's sweep lists the pool's jails, class a's old one among them, and the answer is paused.
        let (list, go_list) = helper.gate("list");
        let launcher = &launcher;
        let sweep = scope.spawn(move || launcher.existing());
        reached(&list);
        // Class a's next try ends the old jail, boots a fresh one under the same name, keeps its snapshot and cannot
        // end it: a placeholder holds the fresh jail.
        let (boot, go_a) = helper.gate("jail-boot");
        drop(go_b);
        let Command::JailBoot { name, .. } = reached(&boot) else {
            panic!("class a's next boot")
        };
        assert_eq!(name, a, "class a's next try");
        helper.fail_ends(1);
        drop(go_a);
        assert!(launcher.wait_classes(Duration::from_secs(10)));
        assert!(helper.jails().contains(&a), "class a's fresh jail is left");
        assert!(
            launcher.agent_socket(&a).is_some(),
            "a placeholder holds class a's fresh jail"
        );
        // The late answer does not name a jail booted while it was under way.
        drop(go_list);
        let late = sweep.join().expect("the sweep").expect("existing");
        assert!(
            !late.contains(&a),
            "the late listing does not name class a's fresh jail: {late:?}"
        );
        assert!(helper.jails().contains(&a), "class a's fresh jail is left");
        // The next sweep's listing names it, and its destroy ends it.
        assert!(launcher.existing().expect("existing").contains(&a));
        launcher.destroy(&a).expect("the next sweep's destroy");
        assert!(!helper.jails().contains(&a), "{a} is ended");
        assert!(launcher.agent_socket(&a).is_none(), "no placeholder");
    });
    end_all(helper, &launcher, &[]);
}

#[test]
fn a_held_snapshot_jail_whose_ends_keep_failing_is_listed_by_every_sweep() {
    let bench = Bench::new();
    let helper = &bench.helper;
    let (launcher, a, b, go_b) = a_held_b_paused(&bench);
    let ends_of_a = || {
        helper
            .commands()
            .iter()
            .filter(|command| matches!(command, Command::End { name, .. } if *name == a))
            .count()
    };
    let go_b = std::thread::scope(|scope| {
        let (launcher, mut go_b) = (&launcher, go_b);
        for sweep in 1..=12 {
            // The sweep's list answers while class a's name is free, and the answer is paused.
            let (list, go_list) = helper.gate("list");
            let listing = scope.spawn(move || launcher.existing());
            reached(&list);
            // Class b's try ends its jail. Then the maker's next round: class a's try fails to end its old jail and
            // boots nothing, and class b's boot fails and is paused.
            let (end, go_end) = helper.gate("end");
            drop(go_b);
            let Command::End { name, .. } = reached(&end) else {
                panic!("class b's end")
            };
            assert_eq!(name, b, "class b's end");
            let ends = ends_of_a();
            helper.fail_ends(1);
            helper.fail_boots(1);
            let (boot, go) = helper.gate("jail-boot");
            go_b = go;
            drop(go_end);
            let Command::JailBoot { name, .. } = reached(&boot) else {
                panic!("class b's boot")
            };
            assert_eq!(name, b, "class a's try booted nothing");
            assert_eq!(
                ends_of_a(),
                ends + 1,
                "class a's try failed to end its jail"
            );
            // The answer is let go once class a's name is free again.
            drop(go_list);
            let names = listing.join().expect("the sweep").expect("existing");
            assert!(names.contains(&a), "sweep {sweep} names {a}: {names:?}");
        }
        go_b
    });
    let boots = helper
        .commands()
        .iter()
        .filter(|command| matches!(command, Command::JailBoot { name, .. } if *name == a))
        .count();
    assert_eq!(boots, 1, "class a's jail is the one its first try booted");
    assert!(helper.jails().contains(&a), "class a's jail is left");
    launcher.destroy(&a).expect("the sweep's destroy");
    assert!(!helper.jails().contains(&a), "{a} is ended");
    assert!(launcher.agent_socket(&a).is_none(), "no placeholder");
    drop(go_b);
    assert!(launcher.wait_classes(Duration::from_secs(10)));
    end_all(helper, &launcher, &[]);
}

/// A listing that names a snapshot name leads the sweep to end only a jail that waits for its end: a jail of that
/// name exists unclaimed only once the try that booted it is over, ended or held. A try under way has its name
/// claimed, and a job's name is never a snapshot name.
#[test]
fn a_listing_of_a_snapshot_name_never_ends_a_try_under_way_or_a_job() {
    let bench = Bench::new();
    let helper = &bench.helper;
    let (launcher, a, _, go_b) = a_held_b_paused(&bench);
    let job = "acme-0-000000f0";
    create_apart(helper, &launcher, job);
    // The sweep's listing names class a's held jail and the job.
    let listed = launcher.existing().expect("existing");
    assert!(listed.contains(&a) && listed.contains(&job.to_string()));
    // Before the sweep ends what it listed, class a's next try ends the held jail, boots a fresh one and is paused.
    let (boot, go_a) = helper.gate("jail-boot");
    drop(go_b);
    let Command::JailBoot { name, .. } = reached(&boot) else {
        panic!("class a's next boot")
    };
    assert_eq!(name, a, "class a's next try");
    let commands = helper.commands().len();
    launcher.destroy(&a).expect("the sweep's destroy");
    assert!(helper.jails().contains(&a), "the try's jail is left");
    assert!(
        !helper.commands()[commands..]
            .iter()
            .any(|command| matches!(command, Command::End { .. })),
        "nothing was ended"
    );
    assert!(
        helper.jails().contains(&job.to_string()),
        "the job's jail is left"
    );
    drop(go_a);
    assert!(launcher.wait_classes(Duration::from_secs(10)));
    end_all(helper, &launcher, &[job]);
}

/// The pool of two-vCPU jobs on `helper`'s microVMs as one start of the daemon makes it: the launcher keeps the jails
/// of the machines on record in `records`, as the daemon's own start does.
async fn daemon_start(
    github: &FakeGitHub,
    helper: &FakeHelper,
    records: &std::path::Path,
) -> Arc<Pool<RegistrationAccess, FirecrackerLauncher>> {
    let recorder = Recorder::open(records.to_path_buf(), 7).expect("recorder");
    let kept: Vec<_> = recorder
        .machines()
        .expect("records")
        .machines
        .into_iter()
        .map(|record| {
            let place = Place {
                slot: record.slot,
                root: record.root,
            };
            (record.name, place)
        })
        .collect();
    let made = helper.clone();
    let launcher = tokio::task::spawn_blocking(move || {
        let launcher = FirecrackerLauncher::with_kept(
            Box::new(made),
            POOL,
            &config(),
            &[(2, 8192)],
            waits(),
            &kept,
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
    value["classes"] = json!([{ "labels": [LABEL], "cpu": 2, "memory": "8GiB", "max": 3 }]);
    let config: PoolConfig = serde_json::from_value(value).expect("a pool");
    let http = Http::new().expect("http");
    let access = RegistrationAccess::new(
        http.clone(),
        github.api_url(),
        "https://github.com/acme",
        Secret::new(TOKEN),
    )
    .expect("access");
    let client = Arc::new(ScaleSetClient::new(http, Arc::new(access), &config.binding));
    Pool::new(
        config,
        client,
        Arc::new(launcher),
        SignInBoard::new(),
        recorder,
        "arca-node-test",
    )
}

/// Waits for `check`, fifteen seconds at most.
async fn wait_for(what: &str, mut check: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(15);
    while !check() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_the_jails_on_record_in_their_slots() {
    let dir = scratch();
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    let helper = FakeHelper::with_github(&dir.join("fc"), github.clone());
    let records = dir.join("records");
    let job = |name: &str, seconds| JobSpec {
        name: name.to_string(),
        repo: "app".to_string(),
        labels: vec![LABEL.to_string()],
        seconds,
        ..JobSpec::default()
    };
    let on_record = || {
        Recorder::open(records.clone(), 7)
            .expect("recorder")
            .machines()
            .expect("records")
            .machines
    };

    // A first daemon, on a runtime of its own so it can be ended as a killed one.
    let first = tokio::runtime::Runtime::new().expect("runtime");
    {
        let (github, helper, records) = (github.clone(), helper.clone(), records.clone());
        first.spawn(async move {
            let pool = daemon_start(&github, &helper, &records).await;
            let (_stop, stopped) = tokio::sync::watch::channel(false);
            pool.run(stopped).await;
        });
    }
    wait_for("the session", || github.session_open(LABEL)).await;
    github.queue_job(job("one", 3.0));
    github.queue_job(job("two", 3.0));
    wait_for("both jobs on record", || {
        on_record()
            .iter()
            .filter(|record| record.job.is_some())
            .count()
            == 2
    })
    .await;
    first.shutdown_background();
    let before: Vec<(String, u32)> = on_record()
        .into_iter()
        .map(|record| (record.name, record.slot))
        .collect();
    assert_ne!(before[0].1, before[1].1);
    let seen = helper.commands().len();

    let pool = daemon_start(&github, &helper, &records).await;
    let jails = helper.jail_slots();
    for (name, slot) in &before {
        assert_eq!(jails.get(name), Some(slot), "{name} goes on in its slot");
    }
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(Arc::clone(&pool).run(stopped));
    github.queue_job(job("three", 0.2));
    wait_for("all three jobs", || github.finished().len() == 3).await;
    let finished = github.finished();
    assert!(
        finished.iter().all(|job| job.result == "succeeded"),
        "{finished:?}"
    );
    let third = helper.commands()[seen..]
        .iter()
        .find_map(|command| match command {
            Command::JailRestore { slot, .. } => Some(*slot),
            _ => None,
        })
        .expect("a machine for the third job");
    assert!(
        before.iter().all(|(_, slot)| *slot != third),
        "slot {third} is a kept job's: {before:?}"
    );
    wait_for("every jail gone", || helper.jails().is_empty()).await;
    let _ = stop.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(30), task).await;
    let _ = std::fs::remove_dir_all(dir);
}
