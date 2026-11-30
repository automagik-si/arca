//! The Firecracker launcher on a real host with KVM, Firecracker, the jailer and `arca-fc-helper` installed: ignored,
//! run by hand as root with `ARCA_REAL_FC_PROOF=1` (never on a node that serves anything; a lab machine of its own).
//!
//! It makes the class's snapshot (or finds it), then restores it `ARCA_FC_RUNS` times (default 10), one machine at a
//! time, and for each prints the restore call, restore to a ready agent (the uniqueness steps included), the runner's
//! start with a made-up configuration of GitHub's shape, the time to the runner's first line of output, and the
//! destroy. Then one restored machine builds and runs a Docker image and checks its network (the internet answers;
//! the host, its gateway and a private address do not), and the next one must find none of what the first left.
//! The first also sends from a source it was not given (another slot's address, then another MAC): a watch table
//! of the test's own counts those packets as they come in on the tap and as they would leave, and none may leave.
//!
//! - `ARCA_FC_HELPER`: the helper's command line (default `arca-fc-helper`)
//! - `ARCA_FC_KERNEL`, `ARCA_FC_ROOTFS`: file names in the helper's image folder
//! - `ARCA_FC_CPU`, `ARCA_FC_MIB`: the class (default 2 and 4096)
//! - `ARCA_FC_PRIVATE`: a private address the host reaches that a job must not (default 10.0.0.1)

use std::io::Read as _;
use std::time::{Duration, Instant};

use arca_fc_agent::{Request, Start};
use arca_runners::Secret;
use arca_runners::config::FirecrackerConfig;
use arca_runners::firecracker::FirecrackerLauncher;
use arca_runners::firecracker::api;
use arca_runners::firecracker::helper::ExecHelper;
use arca_runners::launcher::{Launcher, MachineSpec, RunnerStart};

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

/// The lab pool `lab` has one owner at a time: each test that starts a launcher holds this for the launcher's whole
/// life, so the two run one after the other whatever the harness's thread count (a launcher sweeps the pool's jails
/// when it starts, and two would hand out the same slots).
static LAB_POOL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// [`LAB_POOL`], also after a test that held it failed.
fn lab_pool() -> std::sync::MutexGuard<'static, ()> {
    LAB_POOL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1000.0
}

fn launcher() -> (FirecrackerLauncher, f64, MachineSpec) {
    let helper = env("ARCA_FC_HELPER", "arca-fc-helper")
        .split_whitespace()
        .map(str::to_string)
        .collect::<Vec<_>>();
    let config = FirecrackerConfig {
        kernel: env("ARCA_FC_KERNEL", "vmlinux-6.18.65"),
        rootfs: env("ARCA_FC_ROOTFS", "rootfs.ext4"),
        subnet: "10.217.0.0/24".to_string(),
        dns: vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()],
        helper: helper.clone(),
    };
    let cpu: u32 = env("ARCA_FC_CPU", "2").parse().expect("ARCA_FC_CPU");
    let mib: u64 = env("ARCA_FC_MIB", "4096").parse().expect("ARCA_FC_MIB");
    let started = Instant::now();
    let launcher = FirecrackerLauncher::new(
        Box::new(ExecHelper::new(helper).expect("helper")),
        "lab",
        0,
        &config,
        &[(cpu, mib)],
    )
    .expect("the launcher");
    assert!(
        launcher.wait_classes(Duration::from_secs(1800)),
        "the class's snapshot"
    );
    let spec = MachineSpec {
        name: String::new(),
        cpu,
        memory_mib: mib,
        disk_gib: None,
    };
    (launcher, ms(started), spec)
}

fn named(spec: &MachineSpec, name: &str) -> MachineSpec {
    MachineSpec {
        name: name.to_string(),
        ..spec.clone()
    }
}

fn ready(launcher: &FirecrackerLauncher, name: &str) {
    let until = Instant::now() + Duration::from_secs(60);
    while !launcher.ready(name).expect("ready") {
        assert!(Instant::now() < until, "{name} became ready");
    }
}

fn log_bytes(launcher: &FirecrackerLauncher, name: &str) -> u64 {
    let socket = launcher.agent_socket(name).expect("socket");
    api::agent(&socket, &Request::Status, Duration::from_secs(5))
        .map(|(answer, _)| answer.log_bytes.unwrap_or(0))
        .unwrap_or(0)
}

/// The text of `runner.log` in a machine's packed logs.
fn runner_log(packed: &[u8]) -> String {
    let mut child = std::process::Command::new("tar")
        .args(["-xzO", "-f", "-", "var/log/arca-job/runner.log"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("tar");
    {
        use std::io::Write as _;
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(packed).expect("write");
    }
    let mut text = String::new();
    child
        .stdout
        .take()
        .expect("stdout")
        .read_to_string(&mut text)
        .expect("read");
    let _ = child.wait();
    text
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

#[test]
#[ignore = "needs a lab host with KVM, Firecracker and arca-fc-helper; run as root with ARCA_REAL_FC_PROOF=1"]
fn restores_measured_on_a_real_host() {
    if std::env::var("ARCA_REAL_FC_PROOF").as_deref() != Ok("1") {
        eprintln!("set ARCA_REAL_FC_PROOF=1 to run");
        return;
    }
    let _pool = lab_pool();
    let (launcher, made, spec) = launcher();
    println!("launcher start (the class's snapshot made or found): {made:.0} ms");
    let runs: usize = env("ARCA_FC_RUNS", "10").parse().expect("ARCA_FC_RUNS");
    let start = RunnerStart {
        runner_dir: "/home/runner/actions-runner".to_string(),
        work_folder: "/home/runner/work".to_string(),
    };
    let mut table = vec![[0f64; 5]; runs];
    println!(
        "| run | restore call ms | restore to agent ready ms | ready to runner started ms | runner started to first log line ms | destroy ms |"
    );
    println!("|---|---|---|---|---|---|");
    for (run, row) in table.iter_mut().enumerate() {
        let name = format!("lab-0-{run:08x}");
        let at = Instant::now();
        launcher.create(&named(&spec, &name)).expect("create");
        row[0] = ms(at);
        // From here on the machine is destroyed on every way out, a panic's included.
        let machine = Finally(|| {
            if let Err(error) = launcher.destroy(&name) {
                eprintln!("destroy {name}: {error}");
            }
        });
        let at = Instant::now();
        ready(&launcher, &name);
        row[1] = ms(at);
        let jit =
            arca_runners::fake::unusable_jit_config(9000 + run as u64, &name, &format!("lab{run}"));
        let at = Instant::now();
        launcher
            .start_runner(&name, &Secret::new(&jit), &start)
            .expect("start");
        row[2] = ms(at);
        // arca-job writes its own first line, then the runner's output follows it.
        let at = Instant::now();
        let mut first = 0;
        loop {
            let bytes = log_bytes(&launcher, &name);
            if first == 0 && bytes > 0 {
                first = bytes;
            } else if first > 0 && bytes > first {
                break;
            }
            assert!(
                at.elapsed() < Duration::from_secs(60),
                "the runner wrote something"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        row[3] = ms(at);
        if run == 0 {
            let exit = launcher
                .runner_exited(&name, Duration::from_secs(30))
                .expect("exit");
            let logs = launcher
                .collect_logs(&name)
                .expect("logs")
                .expect("packed logs");
            println!(
                "<!-- run 0: the runner exited {exit:?}; runner.log:\n{}\n-->",
                runner_log(&logs)
            );
        }
        // Destroyed here, so its failure fails the test; the guard would only log it.
        std::mem::forget(machine);
        let at = Instant::now();
        launcher.destroy(&name).expect("destroy");
        row[4] = ms(at);
        println!(
            "| {run} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} |",
            row[0], row[1], row[2], row[3], row[4]
        );
    }
    let column = |index: usize| median(&mut table.iter().map(|row| row[index]).collect::<Vec<_>>());
    println!(
        "| median | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} |",
        column(0),
        column(1),
        column(2),
        column(3),
        column(4)
    );
    let restore_to_runner: Vec<f64> = table
        .iter()
        .map(|row| row[0] + row[1] + row[2] + row[3])
        .collect();
    println!(
        "restore call to the runner's first line: median {:.0} ms, max {:.0} ms",
        median(&mut restore_to_runner.clone()),
        restore_to_runner.iter().copied().fold(0.0, f64::max)
    );

    // Docker, the network, and the leak check across two restores.
    let private = env("ARCA_FC_PRIVATE", "10.0.0.1");
    watch(
        "add table inet arca_lab_watch
         add chain inet arca_lab_watch come { type filter hook prerouting priority -400; }
         add chain inet arca_lab_watch leave { type filter hook postrouting priority 0; }
         add rule inet arca_lab_watch come iifname \"fc*\" ip saddr 10.217.0.22 counter comment \"ip-in\"
         add rule inet arca_lab_watch come iifname \"fc*\" ether saddr 06:00:0a:d9:00:99 counter comment \"mac-in\"
         add rule inet arca_lab_watch leave ip saddr 10.217.0.22 counter comment \"ip-out\"
         add rule inet arca_lab_watch leave iifname \"fc*\" ip daddr 1.1.1.1 tcp dport 443 counter comment \"mac-out\"
",
    );
    for (run, writer) in [("writer", true), ("reader", false)] {
        let name = format!("lab-1-0000{}", if writer { "00a1" } else { "00b2" });
        launcher.create(&named(&spec, &name)).expect("create");
        let machine = Finally(|| {
            if let Err(error) = launcher.destroy(&name) {
                eprintln!("destroy {name}: {error}");
            }
        });
        ready(&launcher, &name);
        let script = format!(
            r#"#!/bin/bash
OUT=/var/log/arca-job
mkdir -p "$OUT"
exec >>"$OUT/runner.log" 2>&1
check() {{ if "$@" >/dev/null 2>&1; then echo "yes"; else echo "no"; fi; }}
echo "role={run}"
echo "hostname=$(hostname) machine-id=$(cat /etc/machine-id) boot-time=$(date -u +%FT%T.%3NZ)"
echo "leak-file=$(check test -e /home/runner/arca-leak-marker)"
echo "leak-tmp=$(check test -e /tmp/arca-leak-marker)"
echo "leak-image=$(check docker image inspect arca-leak:lab)"
echo "internet=$(check timeout 10 curl -sS -o /dev/null https://example.com)"
gw=$(ip route show default | awk '{{print $3}}')
echo "gateway=$(check timeout 4 bash -c "exec 3<>/dev/tcp/$gw/22")"
echo "private=$(check timeout 4 bash -c "exec 3<>/dev/tcp/{private}/22")"
if [ {writer} = true ]; then
  echo marker > /home/runner/arca-leak-marker
  echo marker > /tmp/arca-leak-marker
  d=$(mktemp -d)
  printf 'FROM alpine:latest\nRUN echo built-in-microvm > /built\n' > "$d/Dockerfile"
  start=$(date +%s%N)
  docker build -q -t arca-leak:lab "$d"
  echo "docker-build=$? ms=$(( ($(date +%s%N) - start) / 1000000 ))"
  echo "docker-run=$(docker run --rm arca-leak:lab cat /built)"
  # Another slot's address, then another MAC: the pool's guard drops both at this tap.
  ip addr add 10.217.0.22/32 dev eth0
  echo "forged-ip=$(check timeout 5 curl -sS -o /dev/null --interface 10.217.0.22 https://1.0.0.1)"
  ip addr del 10.217.0.22/32 dev eth0
  mac=$(cat /sys/class/net/eth0/address)
  ip link set dev eth0 address 06:00:0a:d9:00:99
  echo "forged-mac=$(check timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443')"
  ip link set dev eth0 address "$mac"
fi
tar -czf "$OUT/logs.tar.gz" -C / var/log/arca-job/runner.log
echo 0 > "$OUT/exit"
"#,
            writer = if writer { "true" } else { "false" },
        );
        let socket = launcher.agent_socket(&name).expect("socket");
        api::agent(
            &socket,
            &Request::Start(Start {
                script,
                jit: "lab".to_string(),
                runner_dir: start.runner_dir.clone(),
                work_folder: start.work_folder.clone(),
            }),
            Duration::from_secs(10),
        )
        .expect("the check started");
        let exit = launcher
            .runner_exited(&name, Duration::from_secs(300))
            .expect("exit");
        let logs = launcher.collect_logs(&name).expect("logs").expect("logs");
        let text = runner_log(&logs);
        println!("--- {run} (exit {exit:?}) ---\n{text}");
        std::mem::forget(machine);
        launcher.destroy(&name).expect("destroy");
        assert!(text.contains("internet=yes"), "the internet answers");
        assert!(
            text.contains("gateway=no"),
            "the host's gateway address does not"
        );
        assert!(text.contains("private=no"), "a private address does not");
        assert!(
            text.contains("leak-file=no")
                && text.contains("leak-tmp=no")
                && text.contains("leak-image=no")
        );
        if writer {
            assert!(
                text.contains("docker-run=built-in-microvm"),
                "Docker built and ran"
            );
            let counts = watched();
            println!("forged sources, packets in on the tap and out of the host: {counts:?}");
            watch("delete table inet arca_lab_watch\n");
            let count = |name: &str| counts.get(name).copied().unwrap_or(0);
            assert!(
                count("ip-in") > 0 && count("mac-in") > 0,
                "the forged packets came in"
            );
            assert_eq!(
                (count("ip-out"), count("mac-out")),
                (0, 0),
                "no forged packet left its tap"
            );
        }
    }
    assert!(launcher.existing().expect("existing").is_empty());
}

/// Applies `rules` to the host's nftables.
fn watch(rules: &str) {
    use std::io::Write as _;
    let mut nft = std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("nft");
    nft.stdin
        .take()
        .expect("stdin")
        .write_all(rules.as_bytes())
        .expect("rules");
    assert!(nft.wait().expect("nft").success(), "nft took the rules");
}

/// The watch table's counters by their rule's comment.
fn watched() -> std::collections::BTreeMap<String, u64> {
    let out = std::process::Command::new("nft")
        .args(["-j", "list", "table", "inet", "arca_lab_watch"])
        .output()
        .expect("nft");
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("nft json");
    let mut counts = std::collections::BTreeMap::new();
    for item in value["nftables"].as_array().into_iter().flatten() {
        let rule = &item["rule"];
        let (Some(comment), Some(exprs)) = (rule["comment"].as_str(), rule["expr"].as_array())
        else {
            continue;
        };
        if let Some(packets) = exprs
            .iter()
            .find_map(|expr| expr["counter"]["packets"].as_u64())
        {
            counts.insert(comment.to_string(), packets);
        }
    }
    counts
}

/// A launcher whose uid is not the jail's, in the jails' group only (as on a production host whose service manager
/// runs the launcher as a non-root user), reaches a restored jail's API and vsock sockets and opens its log once the
/// helper has started it: the jailer leaves the chroot root 0700 to the jail's uid, and the helper opens it to the group
/// again. The probe is this test binary, copied into a folder this run makes new, connecting as `ARCA_FC_LAUNCHER_UID`
/// (default 65534; never root's, never the jail's) with the root's group and no other.
#[test]
#[ignore = "needs a lab host with KVM, Firecracker and arca-fc-helper; run as root with ARCA_REAL_FC_PROOF=1"]
fn a_launcher_of_another_uid_in_the_jails_group_reaches_the_sockets() {
    use std::os::unix::fs::{
        DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
    };
    use std::os::unix::process::CommandExt as _;
    if std::env::var("ARCA_REAL_FC_PROOF").as_deref() != Ok("1") {
        eprintln!("set ARCA_REAL_FC_PROOF=1 to run");
        return;
    }
    let uid: u32 = env("ARCA_FC_LAUNCHER_UID", "65534")
        .parse()
        .expect("ARCA_FC_LAUNCHER_UID");
    assert_ne!(uid, 0, "the probe's uid is not root's");
    // The probe's folder and copy first, before any host work. A folder of this run's own, made new (its creation fails
    // when the name is there) and private from its first system call, which the probe's uid may then only pass through;
    // the copy in it is made new too, so nothing there before is opened, truncated or run.
    let folder = std::env::temp_dir().join(format!("arca-fc-probe-{}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .expect("a new folder");
    let _folder = Finally(|| {
        let _ = std::fs::remove_dir_all(&folder);
    });
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o711)).expect("mode");
    let probe = folder.join("probe");
    {
        let mut copy = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&probe)
            .expect("a new copy");
        std::io::copy(
            &mut std::fs::File::open(std::env::current_exe().expect("this binary")).expect("open"),
            &mut copy,
        )
        .expect("copy");
        copy.set_permissions(std::fs::Permissions::from_mode(0o755))
            .expect("mode");
    }
    let _pool = lab_pool();
    let (launcher, _, spec) = launcher();
    let name = "lab-0-0000fffe";
    launcher.create(&named(&spec, name)).expect("create");
    // From here on the machine is destroyed on every way out, a panic's included.
    let machine = Finally(|| {
        if let Err(error) = launcher.destroy(name) {
            eprintln!("destroy {name}: {error}");
        }
    });
    ready(&launcher, name);
    let vsock = launcher.agent_socket(name).expect("socket");
    let root = vsock.parent().expect("root").to_path_buf();
    let group = std::fs::metadata(&root).expect("root").gid();
    assert_ne!(
        std::fs::metadata(&root).expect("root").uid(),
        uid,
        "the probe's uid is the jail's"
    );
    let sockets = format!("{}:{}", root.join("api.sock").display(), vsock.display());
    let log = root.join("fc.log");
    // std drops the supplementary groups itself: a root parent's child given a uid and no groups calls setgroups(0, NULL)
    // before setuid (library/std/src/sys/process/unix/unix.rs, `do_exec`, Rust 1.97.1), so the probe has `group` alone.
    let output = std::process::Command::new(&probe)
        .args([
            "--ignored",
            "--exact",
            "probe_connects_to_the_sockets_named",
            "--nocapture",
        ])
        .env("ARCA_FC_PROBE_SOCKETS", &sockets)
        .env("ARCA_FC_PROBE_LOG", &log)
        .uid(uid)
        .gid(group)
        .output()
        .expect("the probe runs");
    // Destroyed here, so its failure fails the test; the guard would only log it.
    std::mem::forget(machine);
    launcher.destroy(name).expect("destroy");
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "uid {uid} with group {group} connects to {sockets} and opens {}: {output:?}",
        log.display()
    );
}

/// Runs its closure when dropped, a panic's unwinding included.
struct Finally<F: FnMut()>(F);

impl<F: FnMut()> Drop for Finally<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// The probe of the test above, run by it as another uid: it connects to each socket of `ARCA_FC_PROBE_SOCKETS` and
/// opens `ARCA_FC_PROBE_LOG` as the launcher does, read only, without waiting and without following a link.
#[test]
#[ignore = "run by a_launcher_of_another_uid_in_the_jails_group_reaches_the_sockets as another uid"]
fn probe_connects_to_the_sockets_named() {
    use rustix::fs::{Mode, OFlags};
    let Ok(sockets) = std::env::var("ARCA_FC_PROBE_SOCKETS") else {
        eprintln!("set ARCA_FC_PROBE_SOCKETS to run");
        return;
    };
    for socket in sockets.split(':') {
        std::os::unix::net::UnixStream::connect(socket)
            .unwrap_or_else(|error| panic!("{socket}: {error}"));
    }
    let log = std::env::var("ARCA_FC_PROBE_LOG").expect("ARCA_FC_PROBE_LOG");
    rustix::fs::open(
        &log,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap_or_else(|error| panic!("{log}: {error}"));
}
