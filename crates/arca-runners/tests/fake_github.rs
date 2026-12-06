//! The pool against the fake GitHub and the fake launcher: scale sets, sessions, demand, one fresh machine per job,
//! the budget, warm runners, the state-leak test and the sign-in alert's state.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arca_runners::access::{AccessError, RegistrationAccess};
use arca_runners::config::PoolConfig;
use arca_runners::fake::{FakeGitHub, FakeLauncher, JobSpec};
use arca_runners::record::Recorder;
use arca_runners::scaleset::{Http, ScaleSetClient};
use arca_runners::signin::SignInReason;
use arca_runners::{Access, ActionsConnection, JobRef, MintRequest, Minted};
use arca_runners::{Pool, Secret, SignInBoard, Timing};
use serde_json::json;
use tokio::sync::watch;

/// Tests of one process start in the same millisecond: each scratch folder also takes the next number.
static SCRATCH: AtomicU64 = AtomicU64::new(0);

const TOKEN: &str = "fake-installation-token";
const LABEL: &str = "acme-4vcpu-ubuntu-2404";

struct Rig {
    github: FakeGitHub,
    launcher: Arc<FakeLauncher>,
    pool: Arc<Pool<RegistrationAccess, FakeLauncher>>,
    signin: SignInBoard,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    dir: std::path::PathBuf,
}

fn config(warm: u32, max: u32, budget_cpu: u32) -> PoolConfig {
    let config: PoolConfig = serde_json::from_value(json!({
        "name": "acme",
        "binding": "acme-org",
        "url": "https://github.com/acme",
        "runnerGroupId": 3,
        "budget": { "cpu": budget_cpu, "memory": "256GiB" },
        "project": "arcak-runners",
        "image": "arca-runner-image-ubuntu24-20261111-370/image",
        "classes": [
            { "labels": [LABEL], "cpu": 4, "memory": "16GiB", "warm": warm, "max": max },
            { "labels": ["acme-2vcpu-ubuntu-2404", "acme-small"], "cpu": 2, "memory": "8GiB", "max": 2 }
        ]
    }))
    .expect("a pool");
    config.check().expect("valid");
    config
}

async fn rig(config: PoolConfig, setup: impl FnOnce(&FakeGitHub, &FakeLauncher)) -> Rig {
    rig_timed(config, Timing::default(), setup).await
}

async fn rig_timed(
    config: PoolConfig,
    timing: Timing,
    setup: impl FnOnce(&FakeGitHub, &FakeLauncher),
) -> Rig {
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    let launcher = Arc::new(FakeLauncher::new(github.clone()));
    setup(&github, &launcher);
    let http = Http::new().expect("http");
    let access = Arc::new(
        RegistrationAccess::new(
            http.clone(),
            github.api_url(),
            config
                .url
                .as_deref()
                .expect("a pool with a token has its url"),
            Secret::new(TOKEN),
        )
        .expect("access"),
    );
    let client = Arc::new(ScaleSetClient::new(http, access, &config.binding));
    let signin = SignInBoard::new();
    let dir = std::env::temp_dir().join(format!(
        "arca-runners-test-{}-{}-{}",
        std::process::id(),
        arca_runners::time::now_ms(),
        SCRATCH.fetch_add(1, Ordering::Relaxed)
    ));
    let recorder = Recorder::open(dir.clone(), 7).expect("recorder");
    let pool = Pool::with_timing(
        config,
        client,
        Arc::clone(&launcher),
        signin.clone(),
        recorder,
        "node-a",
        timing,
    );
    let (stop, receiver) = watch::channel(false);
    let task = tokio::spawn(Arc::clone(&pool).run(receiver));
    Rig {
        github,
        launcher,
        pool,
        signin,
        stop,
        task,
        dir,
    }
}

impl Rig {
    async fn finish(self) {
        let _ = self.stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(10), self.task).await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }

    fn jobs_file(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.dir.join("jobs.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("a job line"))
            .collect()
    }
}

async fn until(what: &str, limit: Duration, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn job(name: &str, labels: &[&str], seconds: f64) -> JobSpec {
    JobSpec {
        name: name.to_string(),
        repo: "omni".to_string(),
        labels: labels.iter().map(|label| (*label).to_string()).collect(),
        seconds,
        ..JobSpec::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pool_makes_one_scale_set_per_class_with_the_persons_labels() {
    let rig = rig(config(0, 4, 32), |_, _| {}).await;
    until("both sessions", Duration::from_secs(10), || {
        rig.github.session_open(LABEL) && rig.github.session_open("acme-2vcpu-ubuntu-2404")
    })
    .await;
    let mut sets = rig.github.scale_sets();
    sets.sort();
    assert_eq!(
        sets,
        vec![
            (
                "acme-2vcpu-ubuntu-2404".to_string(),
                vec![
                    "acme-2vcpu-ubuntu-2404".to_string(),
                    "acme-small".to_string()
                ]
            ),
            (LABEL.to_string(), vec![LABEL.to_string()]),
        ]
    );
    // Nothing runs when the queue is empty and no class keeps warm runners.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(rig.launcher.created().is_empty());
    assert_eq!(rig.signin.read()["acme"].failing, None);
    // Every Actions service call named the API version; the polls told GitHub the class's capacity.
    let calls = rig.github.calls();
    assert!(
        calls
            .iter()
            .filter(|call| call.path.starts_with("/svc/"))
            .all(|call| call.query.contains("api-version=6.0-preview"))
    );
    assert!(
        calls
            .iter()
            .any(|call| call.path.starts_with("/queue/") && call.capacity == Some(4))
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_job_gets_a_fresh_machine_of_its_class_that_is_destroyed_after_it() {
    let rig = rig(config(0, 4, 32), |_, _| {}).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    for index in 0..3 {
        rig.github
            .queue_job(job(&format!("plugin-gate {index}"), &[LABEL], 0.2));
    }
    rig.github.queue_job(job("small", &["acme-small"], 0.1));
    until("four finished jobs", Duration::from_secs(20), || {
        rig.github.finished().len() == 4
    })
    .await;
    until("every machine gone", Duration::from_secs(10), || {
        rig.launcher.live().is_empty()
    })
    .await;

    let finished = rig.github.finished();
    assert!(
        finished.iter().all(|job| job.result == "succeeded"),
        "{finished:?}"
    );
    // Four jobs, four machines, four distinct runners: none reused.
    let created = rig.launcher.created();
    assert_eq!(created.len(), 4, "{created:?}");
    let mut runners: Vec<&str> = finished.iter().map(|job| job.runner.as_str()).collect();
    runners.sort_unstable();
    runners.dedup();
    assert_eq!(runners.len(), 4);
    // Each machine has its class's size.
    let small = created
        .iter()
        .find(|spec| spec.cpu == 2)
        .expect("a small machine");
    assert_eq!(small.memory_mib, 8 * 1024);
    assert_eq!(
        created
            .iter()
            .filter(|spec| spec.cpu == 4 && spec.memory_mib == 16 * 1024)
            .count(),
        3
    );
    // Every machine was destroyed, and a runner that ran its job is not removed by hand (GitHub removes it).
    assert_eq!(rig.launcher.destroyed().len(), 4);
    assert!(rig.github.removed_runners().is_empty());
    until("four job lines", Duration::from_secs(5), || {
        rig.jobs_file().len() == 4
    })
    .await;
    let lines = rig.jobs_file();
    for line in &lines {
        assert_eq!(line["result"], "succeeded");
        assert_eq!(line["launcher"], "fake");
        assert_eq!(line["repository"], "acme/omni");
        assert!(line["queueSeconds"].as_f64().is_some());
        assert!(
            line["logs"]
                .as_str()
                .is_some_and(|path| path.ends_with("logs.tar.gz"))
        );
    }
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_budget_caps_the_machines_and_the_queue_drains() {
    // A budget of 8 CPUs holds two 4-CPU machines at once.
    let rig = rig(config(0, 10, 8), |_, _| {}).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    for index in 0..6 {
        rig.github
            .queue_job(job(&format!("j{index}"), &[LABEL], 0.3));
    }
    until("six finished jobs", Duration::from_secs(30), || {
        rig.github.finished().len() == 6
    })
    .await;
    assert!(rig.launcher.peak() <= 2, "peak {}", rig.launcher.peak());
    assert_eq!(rig.launcher.created().len(), 6);
    // The capacity GitHub was told never passed what the budget holds.
    assert!(
        rig.github
            .calls()
            .iter()
            .filter_map(|call| call.capacity)
            .all(|capacity| capacity <= 2)
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warm_runner_waits_ready_and_is_replaced_after_its_job() {
    let rig = rig(config(1, 4, 32), |_, _| {}).await;
    until("a warm runner", Duration::from_secs(10), || {
        rig.pool.status().classes[0].idle == 1
    })
    .await;
    let warm = rig.launcher.created()[0].name.clone();
    rig.github.queue_job(job("fast", &[LABEL], 0.1));
    until("the job", Duration::from_secs(10), || {
        rig.github.finished().len() == 1
    })
    .await;
    // The warm machine took the job, and a new warm one is ready after it.
    assert_eq!(rig.github.finished()[0].runner, warm);
    until("the next warm runner", Duration::from_secs(10), || {
        let status = rig.pool.status();
        status.classes[0].idle == 1 && !rig.launcher.live().contains(&warm)
    })
    .await;
    assert!(
        rig.github.finished()[0].queue_ms < 2_000,
        "{:?}",
        rig.github.finished()
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_n_plus_one_finds_nothing_job_n_left() {
    let rig = rig(config(0, 1, 32), |_, _| {}).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    let markers: Vec<String> = [
        "/home/runner/marker",
        "/tmp/marker",
        "/opt/marker",
        "docker-image:leak-test",
    ]
    .iter()
    .map(|path| (*path).to_string())
    .collect();
    let mut writer = job("leak writer", &[LABEL], 0.1);
    writer.writes = markers.clone();
    let mut reader = job("leak reader", &[LABEL], 0.1);
    reader.absent = markers;
    rig.github.queue_job(writer);
    until("the writer", Duration::from_secs(10), || {
        rig.github.finished().len() == 1
    })
    .await;
    rig.github.queue_job(reader);
    until("the reader", Duration::from_secs(10), || {
        rig.github.finished().len() == 2
    })
    .await;
    let finished = rig.github.finished();
    assert_eq!(
        finished[1].result, "succeeded",
        "job N+1 found what job N left"
    );
    assert_ne!(finished[0].runner, finished[1].runner);
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leak_test_fails_on_a_machine_that_keeps_its_disk() {
    // The same test against the fixed-slot behaviour proves the test can see a leak.
    let rig = rig(config(0, 1, 32), |_, launcher| launcher.reuse_disks(true)).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    let mut writer = job("leak writer", &[LABEL], 0.1);
    writer.writes = vec!["/tmp/marker".to_string()];
    let mut reader = job("leak reader", &[LABEL], 0.1);
    reader.absent = vec!["/tmp/marker".to_string()];
    rig.github.queue_job(writer);
    until("the writer", Duration::from_secs(10), || {
        rig.github.finished().len() == 1
    })
    .await;
    rig.github.queue_job(reader);
    until("the reader", Duration::from_secs(10), || {
        rig.github.finished().len() == 2
    })
    .await;
    assert_eq!(rig.github.finished()[1].result, "failed");
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machines_left_by_an_earlier_run_are_removed_at_start() {
    let rig = rig(config(0, 4, 32), |_, launcher| {
        launcher.leave_machine("acme-0-deadbeef");
    })
    .await;
    until("the leftover gone", Duration::from_secs(10), || {
        rig.launcher.live().is_empty()
    })
    .await;
    assert_eq!(
        rig.launcher.destroyed(),
        vec!["acme-0-deadbeef".to_string()]
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_that_fails_to_start_is_retried_and_its_runner_never_lingers() {
    let rig = rig(config(0, 4, 32), |_, launcher| launcher.fail_creates(1)).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    rig.github.queue_job(job("after a failure", &[LABEL], 0.1));
    until("the job", Duration::from_secs(30), || {
        rig.github.finished().len() == 1
    })
    .await;
    assert_eq!(rig.github.finished()[0].result, "succeeded");
    until("the failure's line", Duration::from_secs(5), || {
        rig.jobs_file().iter().any(|line| {
            line["note"]
                .as_str()
                .is_some_and(|note| note.contains("could not be made"))
        })
    })
    .await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uninstalled_app_puts_the_pool_on_the_signin_board() {
    let rig = rig(config(0, 4, 32), |github, _| github.set_installed(false)).await;
    until("a sign-in failure", Duration::from_secs(10), || {
        rig.signin
            .read()
            .get("acme")
            .and_then(|state| state.failing)
            == Some(SignInReason::AppNotInstalled)
    })
    .await;
    // Reinstalled: the next try signs in and the state clears.
    rig.github.set_installed(true);
    until("signed in again", Duration::from_secs(20), || {
        rig.signin
            .read()
            .get("acme")
            .is_some_and(|state| state.failing.is_none())
    })
    .await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_key_puts_the_pool_on_the_signin_board() {
    let rig = rig(config(0, 4, 32), |github, _| {
        github.set_token("fake-other-token")
    })
    .await;
    until("a sign-in failure", Duration::from_secs(10), || {
        rig.signin
            .read()
            .get("acme")
            .and_then(|state| state.failing)
            == Some(SignInReason::BadCredentials)
    })
    .await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_closes_the_sessions_and_removes_idle_machines() {
    let rig = rig(config(1, 4, 32), |_, _| {}).await;
    until("a warm runner", Duration::from_secs(10), || {
        rig.pool.status().classes[0].idle == 1
    })
    .await;
    let github = rig.github.clone();
    let launcher = Arc::clone(&rig.launcher);
    let _ = rig.stop.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(10), rig.task).await;
    assert!(!github.session_open(LABEL));
    assert!(launcher.live().is_empty());
    // The idle runner never took a job, so it is removed from GitHub.
    assert_eq!(github.removed_runners().len(), 1);
    let _ = std::fs::remove_dir_all(&rig.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_idle_runner_is_replaced_and_a_busy_one_is_never_ended() {
    let timing = Timing {
        idle_max: Duration::from_millis(400),
        retire_retry: Duration::from_millis(100),
        ..Timing::default()
    };
    let rig = rig_timed(config(1, 4, 32), timing, |_, _| {}).await;
    until("a warm runner", Duration::from_secs(10), || {
        rig.pool.status().classes[0].idle == 1
    })
    .await;
    let first = rig.launcher.created()[0].name.clone();
    // Past its idle age the warm runner is taken off GitHub, its machine goes, and a fresh one waits instead.
    until(
        "the old warm runner replaced",
        Duration::from_secs(10),
        || rig.launcher.destroyed().contains(&first) && rig.pool.status().classes[0].idle == 1,
    )
    .await;
    assert!(
        rig.github.removed_runners().contains(&first),
        "{:?}",
        rig.github.removed_runners()
    );
    // It was taken off GitHub before its machine went, never after.
    assert!(
        !rig.launcher.destroyed_while_registered().contains(&first),
        "{:?}",
        rig.launcher.destroyed_while_registered()
    );
    // A job far longer than the idle age runs to its end on a warm runner.
    rig.github.queue_job(job("long", &[LABEL], 1.5));
    until("the long job", Duration::from_secs(15), || {
        rig.github.finished().len() == 1
    })
    .await;
    let finished = rig.github.finished();
    assert_eq!(finished[0].result, "succeeded", "{finished:?}");
    // GitHub refuses to remove a runner with a job, and the pool never tried to end it: the runner was not removed.
    assert!(!rig.github.removed_runners().contains(&finished[0].runner));
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_destroy_keeps_the_budget_and_is_tried_again() {
    let timing = Timing {
        backoff_base: Duration::from_millis(100),
        ..Timing::default()
    };
    // A budget of 4 CPUs holds one machine; its first two destroys fail.
    let rig = rig_timed(config(0, 4, 4), timing, |_, launcher| {
        launcher.fail_destroys(2)
    })
    .await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    rig.github.queue_job(job("first", &[LABEL], 0.1));
    rig.github.queue_job(job("second", &[LABEL], 0.1));
    until("both jobs", Duration::from_secs(20), || {
        rig.github.finished().len() == 2
    })
    .await;
    until("every machine gone", Duration::from_secs(10), || {
        rig.launcher.live().is_empty()
    })
    .await;
    // The machine that would not go kept its share: no second machine existed beside it.
    assert_eq!(rig.launcher.peak(), 1);
    assert_eq!(rig.launcher.destroyed().len(), 2);
    until("two job lines", Duration::from_secs(5), || {
        rig.jobs_file().len() == 2
    })
    .await;
    assert!(rig.jobs_file().iter().any(|line| {
        line["note"]
            .as_str()
            .is_some_and(|note| note.contains("could not be destroyed"))
    }));
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_the_pool_does_not_know_is_swept_while_it_runs() {
    let timing = Timing {
        sweep_every: Duration::from_millis(200),
        ..Timing::default()
    };
    let rig = rig_timed(config(0, 4, 32), timing, |_, _| {}).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    rig.launcher.leave_machine("acme-0-0badf00d");
    until("the unknown machine gone", Duration::from_secs(5), || {
        rig.launcher.live().is_empty()
    })
    .await;
    assert!(
        rig.launcher
            .destroyed()
            .contains(&"acme-0-0badf00d".to_string())
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_read_of_a_busy_runner_does_not_end_its_job() {
    let timing = Timing {
        watch_retry: Duration::from_millis(50),
        ..Timing::default()
    };
    let rig = rig_timed(config(0, 4, 32), timing, |_, _| {}).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    rig.github.queue_job(job("long", &[LABEL], 2.0));
    until("the job running", Duration::from_secs(10), || {
        rig.pool.status().classes[0].busy == 1
    })
    .await;
    // Incus restarts or stalls: the next reads of the runner fail. The job runs on to its end.
    rig.launcher.fail_watches(3);
    until("the long job", Duration::from_secs(15), || {
        rig.github.finished().len() == 1
    })
    .await;
    let finished = rig.github.finished();
    assert_eq!(finished[0].result, "succeeded", "{finished:?}");
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mint_refusal_stays_on_the_board_while_the_listener_still_polls() {
    let rig = rig(config(0, 4, 32), |_, _| {}).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    // The App loses its permission after the listener connected: its polls still work, its mints do not.
    rig.github.refuse_mints(true);
    rig.github.queue_job(job("refused", &[LABEL], 0.1));
    until("a sign-in failure", Duration::from_secs(10), || {
        rig.signin
            .read()
            .get("acme")
            .and_then(|state| state.failing)
            == Some(SignInReason::Forbidden)
    })
    .await;
    // The polls that work meanwhile do not clear it.
    tokio::time::sleep(Duration::from_secs(1)).await;
    rig.pool.signin().ok("acme");
    assert_eq!(
        rig.signin.read()["acme"].failing,
        Some(SignInReason::Forbidden)
    );
    // A mint that works does.
    rig.github.refuse_mints(false);
    until("signed in again", Duration::from_secs(20), || {
        rig.signin
            .read()
            .get("acme")
            .is_some_and(|state| state.failing.is_none())
    })
    .await;
    rig.finish().await;
}

/// [`RegistrationAccess`] that counts the connections the client drops.
struct Counting {
    inner: RegistrationAccess,
    forgotten: AtomicU32,
}

impl Access for Counting {
    async fn actions_connection(&self, binding: &str) -> Result<ActionsConnection, AccessError> {
        self.inner.actions_connection(binding).await
    }

    async fn mint(&self, request: MintRequest) -> Result<Minted, AccessError> {
        self.inner.mint(request).await
    }

    async fn attach_job(&self, mint_id: u64, job: JobRef) {
        self.inner.attach_job(mint_id, job).await;
    }

    fn forget_connection(&self, binding: &str) {
        self.forgotten.fetch_add(1, Ordering::Relaxed);
        self.inner.forget_connection(binding);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_connection_is_dropped_by_its_holder_too() {
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    let http = Http::new().expect("http");
    let access = Arc::new(Counting {
        inner: RegistrationAccess::new(
            http.clone(),
            github.api_url(),
            "https://github.com/acme",
            Secret::new(TOKEN),
        )
        .expect("access"),
        forgotten: AtomicU32::new(0),
    });
    let client = ScaleSetClient::new(http, Arc::clone(&access), "acme-org");
    assert!(
        client
            .get_scale_set(3, "acme")
            .await
            .expect("a read")
            .is_none()
    );
    assert_eq!(access.forgotten.load(Ordering::Relaxed), 0);
    // The cached connection stops working: the client asks for a new one, and tells the holder to drop its own.
    github.expire_admin_tokens();
    assert!(
        client
            .get_scale_set(3, "acme")
            .await
            .expect("a read")
            .is_none()
    );
    assert_eq!(access.forgotten.load(Ordering::Relaxed), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_runner_survives_a_long_run_of_failed_reads() {
    let timing = Timing {
        watch_retry: Duration::from_millis(50),
        ..Timing::default()
    };
    let rig = rig_timed(config(0, 4, 32), timing, |_, _| {}).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    rig.github.queue_job(job("long", &[LABEL], 1.0));
    until("the job running", Duration::from_secs(10), || {
        rig.pool.status().classes[0].busy == 1
    })
    .await;
    // Far more failed reads than a runner without a job is given up after.
    rig.launcher.fail_watches(150);
    until("the long job", Duration::from_secs(30), || {
        rig.github.finished().len() == 1
    })
    .await;
    let finished = rig.github.finished();
    assert_eq!(finished[0].result, "succeeded", "{finished:?}");
    // The pool never tried to give it up: it did not even ask GitHub to remove it.
    let removals: Vec<String> = rig
        .github
        .calls()
        .into_iter()
        .filter(|call| call.method == "DELETE" && call.path.contains("/agents/"))
        .map(|call| call.path)
        .collect();
    assert!(removals.is_empty(), "{removals:?}");
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_runner_is_given_up_after_the_bound_and_taken_off_github_first() {
    let timing = Timing {
        watch_retry: Duration::from_millis(50),
        ..Timing::default()
    };
    let rig = rig_timed(config(1, 4, 32), timing, |_, _| {}).await;
    until("a warm runner", Duration::from_secs(10), || {
        rig.pool.status().classes[0].idle == 1
    })
    .await;
    let first = rig.launcher.live()[0].clone();
    // One failure short of the bound: the runner stays.
    rig.launcher.fail_watches(59);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(rig.launcher.live().contains(&first), "given up too early");
    // Reads that never work again: the runner is given up, removed from GitHub before its machine goes.
    rig.launcher.fail_watches(100_000);
    until("the idle runner given up", Duration::from_secs(20), || {
        !rig.launcher.live().contains(&first)
    })
    .await;
    assert!(!rig.github.runner_registered(&first));
    assert!(
        !rig.launcher.destroyed_while_registered().contains(&first),
        "{:?}",
        rig.launcher.destroyed_while_registered()
    );
    rig.launcher.fail_watches(0);
    until("a fresh warm runner", Duration::from_secs(15), || {
        rig.pool.status().classes[0].idle == 1
    })
    .await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runner_github_just_handed_a_job_is_kept_at_the_bound() {
    let timing = Timing {
        watch_retry: Duration::from_millis(50),
        ..Timing::default()
    };
    // One machine at most, so the failed reads are all this runner's.
    let rig = rig_timed(config(1, 1, 32), timing, |_, _| {}).await;
    until("a warm runner", Duration::from_secs(10), || {
        rig.pool.status().classes[0].idle == 1
    })
    .await;
    let first = rig.launcher.live()[0].clone();
    // GitHub hands the warm runner a job and the pool never hears JobStarted: it still counts the runner idle.
    rig.github.hold_started(true);
    rig.launcher.fail_watches(150);
    rig.github.queue_job(job("handed", &[LABEL], 0.5));
    until(
        "the job handed to the warm runner",
        Duration::from_secs(3),
        || rig.github.runner_holds_job(&first),
    )
    .await;
    assert_eq!(
        rig.pool.status().classes[0].busy,
        0,
        "the pool must not know of the job"
    );
    until("the handed job", Duration::from_secs(30), || {
        rig.github.finished().len() == 1
    })
    .await;
    let finished = rig.github.finished();
    assert_eq!(finished[0].result, "succeeded", "{finished:?}");
    assert_eq!(finished[0].runner, first);
    assert!(
        !rig.launcher.destroyed_while_registered().contains(&first),
        "{:?}",
        rig.launcher.destroyed_while_registered()
    );
    // GitHub refused the removal at the 60th and the 120th failure; the count restarted after each.
    let refused = rig
        .github
        .calls()
        .into_iter()
        .filter(|call| {
            call.method == "DELETE" && call.path.contains("/agents/") && call.status == 400
        })
        .count();
    assert!((1..=3).contains(&refused), "refused removals: {refused}");
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runner_that_refuses_its_configuration_is_a_failure_the_class_waits_on() {
    let timing = Timing {
        backoff_base: Duration::from_millis(500),
        ..Timing::default()
    };
    let rig = rig_timed(config(1, 1, 32), timing, |_, launcher| {
        launcher.refuse_configurations(Some(2));
    })
    .await;
    until("the refused runner's line", Duration::from_secs(20), || {
        !rig.jobs_file().is_empty()
    })
    .await;
    let recorded = Instant::now();
    let line = rig.jobs_file()[0].clone();
    let name = line["runner"].as_str().expect("a runner").to_string();
    assert_eq!(line["runnerExit"], 2, "{line}");
    assert_eq!(
        line["note"], "the runner exited 2 before it took a job",
        "{line}"
    );
    assert!(line["logs"].is_string(), "its logs are kept: {line}");
    assert_eq!(line["repository"], "", "no job: {line}");
    assert!(rig.launcher.live().is_empty(), "its machine is gone");
    // It never took a job, so its runner is taken off GitHub.
    until("the runner removed", Duration::from_secs(5), || {
        rig.github.removed_runners().contains(&name)
    })
    .await;
    // The class waits before the next machine: one machine during the pause, a second after it.
    assert_eq!(rig.launcher.created().len(), 1);
    until("the next try", Duration::from_secs(10), || {
        rig.launcher.created().len() >= 2
    })
    .await;
    assert!(
        recorded.elapsed() >= Duration::from_millis(800),
        "the class waited {:?}",
        recorded.elapsed()
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_class_the_launcher_cannot_make_yet_takes_no_job_until_it_can() {
    let rig = rig(config(0, 4, 32), |_, launcher| {
        launcher.class_ready_as(4, 16 * 1024, false);
    })
    .await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    rig.github
        .queue_job(job("waits for its class", &[LABEL], 0.1));
    rig.github.queue_job(job("small", &["acme-small"], 0.1));
    until("the small class's job", Duration::from_secs(20), || {
        rig.github.finished().len() == 1
    })
    .await;
    assert_eq!(
        rig.pool.capacity(0),
        0,
        "no room counted for a class not ready"
    );
    assert!(
        rig.launcher.created().iter().all(|spec| spec.cpu == 2),
        "no machine of the class not ready: {:?}",
        rig.launcher.created()
    );
    rig.launcher.class_ready_as(4, 16 * 1024, true);
    until(
        "the class's job once it is ready",
        Duration::from_secs(30),
        || rig.github.finished().len() == 2,
    )
    .await;
    assert!(rig.pool.capacity(0) > 0);
    rig.finish().await;
}
