//! The pool against the fake GitHub and the fake launcher: scale sets, sessions, demand, one fresh machine per job,
//! the budget, warm runners, the state-leak test and the sign-in alert's state.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arca_runners::access::{AccessError, RegistrationAccess};
use arca_runners::config::PoolConfig;
use arca_runners::fake::{FakeGitHub, FakeLauncher, JobSpec};
use arca_runners::record::{MACHINE_RECORD_V, MachineRecord, Recorder};
use arca_runners::scaleset::{Auth, Http, JobMessage, Message, ScaleSetClient, Session};
use arca_runners::signin::SignInReason;
use arca_runners::{Access, ActionsConnection, JobRef, MintRequest, Minted};
use arca_runners::{Launcher as _, Pool, Secret, SignInBoard, Timing};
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
    start(github, scratch(), config, timing, setup)
}

fn scratch() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "arca-runners-test-{}-{}-{}",
        std::process::id(),
        arca_runners::time::now_ms(),
        SCRATCH.fetch_add(1, Ordering::Relaxed)
    ))
}

/// The client a pool of `config` calls GitHub with.
fn client(github: &FakeGitHub, config: &PoolConfig) -> ScaleSetClient<RegistrationAccess> {
    let http = Http::new().expect("http");
    let access = RegistrationAccess::new(
        http.clone(),
        github.api_url(),
        config
            .url
            .as_deref()
            .expect("a pool with a token has its url"),
        Secret::new(TOKEN),
    )
    .expect("access");
    ScaleSetClient::new(http, Arc::new(access), &config.binding)
}

/// A pool on `github` that keeps its records in `dir`. Needs a tokio runtime, which holds everything it runs.
fn start(
    github: FakeGitHub,
    dir: std::path::PathBuf,
    config: PoolConfig,
    timing: Timing,
    setup: impl FnOnce(&FakeGitHub, &FakeLauncher),
) -> Rig {
    let launcher = Arc::new(FakeLauncher::new(github.clone()));
    setup(&github, &launcher);
    start_with(github, launcher, dir, config, timing)
}

/// A pool on `github` with the machines of `launcher`, as a daemon that starts again finds them.
fn start_with(
    github: FakeGitHub,
    launcher: Arc<FakeLauncher>,
    dir: std::path::PathBuf,
    config: PoolConfig,
    timing: Timing,
) -> Rig {
    let client = Arc::new(client(&github, &config));
    let signin = SignInBoard::new();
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

    /// Each open session on record: its scale set's folder and the file as text.
    fn saved_sessions(&self) -> Vec<(String, String)> {
        saved_sessions(&self.dir)
    }

    fn jobs_file(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.dir.join("jobs.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("a job line"))
            .collect()
    }
}

fn saved_sessions(dir: &std::path::Path) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = std::fs::read_dir(dir.join("sessions"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|set| {
            let text = std::fs::read_to_string(set.path().join("session.json")).ok()?;
            Some((set.file_name().to_string_lossy().into_owned(), text))
        })
        .collect();
    found.sort();
    found
}

/// How the calls that open a session on any scale set were answered, in order.
fn session_opens(github: &FakeGitHub) -> Vec<u16> {
    github
        .calls()
        .iter()
        .filter(|call| call.method == "POST" && call.path.ends_with("/sessions"))
        .map(|call| call.status)
        .collect()
}

/// A pool of one class.
fn one_class() -> PoolConfig {
    let mut config = config(0, 4, 32);
    config.classes.truncate(1);
    config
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
    // Long enough that each job's start is read before its runner exits, with every record written to a busy disk.
    for index in 0..3 {
        rig.github
            .queue_job(job(&format!("plugin-gate {index}"), &[LABEL], 3.0));
    }
    rig.github.queue_job(job("small", &["acme-small"], 3.0));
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
    // Nor did GitHub ever hand the set more than the two jobs it had room for.
    assert_eq!(rig.github.peak_held(), 2);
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
async fn a_machine_without_a_record_is_ended() {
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
async fn an_open_session_is_on_record_without_its_token_until_it_is_closed() {
    let rig = rig(config(0, 4, 32), |_, _| {}).await;
    until("both sessions on record", Duration::from_secs(10), || {
        rig.saved_sessions().len() == 2
    })
    .await;
    let open = rig.github.session_id(LABEL).expect("an open session");
    let saved: Vec<serde_json::Value> = rig
        .saved_sessions()
        .iter()
        .map(|(_, text)| serde_json::from_str(text).expect("json"))
        .collect();
    let ours = saved
        .iter()
        .find(|saved| saved["sessionId"] == open.as_str())
        .expect("the open session is on record");
    assert_eq!(
        ours.as_object().expect("object").keys().collect::<Vec<_>>(),
        ["scaleSetId", "sessionId"],
        "the ids and nothing else"
    );
    let (github, dir) = (rig.github.clone(), rig.dir.clone());
    let _ = rig.stop.send(true);
    tokio::time::timeout(Duration::from_secs(10), rig.task)
        .await
        .expect("stopped in time")
        .expect("no panic");
    assert!(!github.session_open(LABEL));
    assert!(!github.session_open("acme-2vcpu-ubuntu-2404"));
    assert!(saved_sessions(&dir).is_empty(), "closed and forgotten");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_refresh_closes_the_session() {
    let rig = rig(one_class(), |_, _| {}).await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    let first = rig.github.session_id(LABEL).expect("open");
    // The poll's token expires, and GitHub fails the refresh.
    rig.github.fail_calls("PATCH", "/sessions/", Some(500), 1);
    rig.github.expire_queue_tokens();
    // At once, not by the next try, which comes four seconds later.
    until("the session closed", Duration::from_secs(2), || {
        !rig.github.session_open(LABEL)
    })
    .await;
    until("another session", Duration::from_secs(20), || {
        rig.github.session_id(LABEL).is_some_and(|now| now != first)
    })
    .await;
    assert_eq!(
        session_opens(&rig.github),
        [200, 200],
        "the listener never met its own old session"
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_after_a_refresh_closes_the_session() {
    // Each call that is made again after a refresh fails for good the second time.
    for (method, path) in [("POST", "/acquirejobs"), ("DELETE", "/queue/")] {
        let rig = rig(one_class(), |github, _| {
            github.fail_calls(method, path, Some(401), 1);
            github.fail_calls(method, path, Some(500), 1);
        })
        .await;
        until("the session", Duration::from_secs(10), || {
            rig.github.session_open(LABEL)
        })
        .await;
        let first = rig.github.session_id(LABEL).expect("open");
        rig.github.queue_job(job("after", &[LABEL], 0.1));
        until("the session closed", Duration::from_secs(2), || {
            !rig.github.session_open(LABEL)
        })
        .await;
        until("another session", Duration::from_secs(20), || {
            rig.github.session_id(LABEL).is_some_and(|now| now != first)
        })
        .await;
        assert!(
            rig.github
                .calls()
                .iter()
                .any(|call| call.method == "PATCH" && call.path.contains("/sessions/")),
            "{path}: the token was refreshed"
        );
        assert_eq!(session_opens(&rig.github), [200, 200], "{path}");
        rig.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_after_a_crash_closes_the_old_session_before_it_opens_one() {
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    let dir = scratch();
    // The first run ends as a killed process does: nothing of it runs on, and nothing is closed.
    let crashed = tokio::runtime::Runtime::new().expect("runtime");
    {
        let (github, dir) = (github.clone(), dir.clone());
        crashed.spawn(async move {
            let _rig = start(github, dir, one_class(), Timing::default(), |_, _| {});
            std::future::pending::<()>().await;
        });
    }
    until("the session on record", Duration::from_secs(10), || {
        saved_sessions(&dir).len() == 1
    })
    .await;
    crashed.shutdown_background();
    let left = github.session_id(LABEL).expect("the crash left it open");

    let rig = start(
        github.clone(),
        dir,
        one_class(),
        Timing::default(),
        |_, _| {},
    );
    until("a new session", Duration::from_secs(10), || {
        github.session_id(LABEL).is_some_and(|now| now != left)
    })
    .await;
    assert_eq!(session_opens(&github), [200, 200], "no 409 on the way");
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recorded_session_github_ended_already_does_not_hold_the_start_up() {
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    let config = one_class();
    let set = client(&github, &config)
        .create_scale_set(3, LABEL, &config.classes[0].labels)
        .await
        .expect("a scale set");
    let dir = scratch();
    Recorder::open(dir.clone(), 7)
        .expect("recorder")
        .save_session(&arca_runners::record::SavedSession {
            scale_set_id: set.id,
            session_id: "gone".to_string(),
        })
        .expect("save");
    github.fail_calls("DELETE", "/sessions/gone", Some(404), 1);
    let rig = start(github.clone(), dir, config, Timing::default(), |_, _| {});
    until("the new session on record", Duration::from_secs(10), || {
        rig.saved_sessions()
            .iter()
            .any(|(_, text)| !text.contains("gone"))
    })
    .await;
    assert_eq!(session_opens(&github), [200]);
    assert!(
        github
            .calls()
            .iter()
            .any(|call| call.path.ends_with("/sessions/gone") && call.status == 404)
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_another_node_holds_is_tried_again_after_each_pause() {
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    let config = one_class();
    let other = client(&github, &config);
    let set = other
        .create_scale_set(3, LABEL, &config.classes[0].labels)
        .await
        .expect("a scale set");
    let held = other
        .create_session(set.id, "node-b")
        .await
        .expect("a session");
    let timing = Timing {
        conflict: [10, 20, 30, 40, 50].map(Duration::from_millis),
        ..Timing::default()
    };
    let rig = start(github.clone(), scratch(), config, timing, |_, _| {});
    // More refusals than there are pauses: the last pause is used again.
    until("seven refusals", Duration::from_secs(10), || {
        session_opens(&github)
            .iter()
            .filter(|&&status| status == 409)
            .count()
            >= 7
    })
    .await;
    assert_eq!(
        github.session_id(LABEL),
        Some(held.session_id.clone()),
        "another node's session is never closed"
    );
    other
        .delete_session(set.id, &held.session_id)
        .await
        .expect("closed");
    until("our session", Duration::from_secs(10), || {
        github.session_open(LABEL)
    })
    .await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_does_not_wait_for_a_github_that_never_answers() {
    let timing = Timing {
        close: Duration::from_millis(200),
        ..Timing::default()
    };
    let rig = rig_timed(one_class(), timing, |github, _| {
        github.fail_calls("DELETE", "/sessions/", None, usize::MAX);
    })
    .await;
    until("the session on record", Duration::from_secs(10), || {
        rig.saved_sessions().len() == 1
    })
    .await;
    let stopping = Instant::now();
    let _ = rig.stop.send(true);
    tokio::time::timeout(Duration::from_secs(10), rig.task)
        .await
        .expect("stopped in time")
        .expect("no panic");
    assert!(
        stopping.elapsed() < Duration::from_secs(3),
        "{:?}",
        stopping.elapsed()
    );
    assert_eq!(
        saved_sessions(&rig.dir).len(),
        1,
        "still on record: the next start closes it"
    );
    let _ = std::fs::remove_dir_all(&rig.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_while_a_session_opens_waits_a_little_and_no_longer() {
    let rig = rig(one_class(), |github, _| {
        github.fail_calls("POST", "/sessions", None, 1);
    })
    .await;
    until("the scale set", Duration::from_secs(10), || {
        !rig.github.scale_sets().is_empty()
    })
    .await;
    // The call that opens the session follows at once, and is never answered.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stopping = Instant::now();
    let _ = rig.stop.send(true);
    tokio::time::timeout(Duration::from_secs(10), rig.task)
        .await
        .expect("stopped in time")
        .expect("no panic");
    let took = stopping.elapsed();
    assert!(took > Duration::from_secs(3), "it was given time: {took:?}");
    assert!(took < Duration::from_secs(8), "{took:?}");
    let _ = std::fs::remove_dir_all(&rig.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_opens_during_a_stop_is_closed_with_no_poll_and_no_machine() {
    // A warm runner is wanted, so a listener that went on to its queue would make a machine at once.
    let mut config = config(1, 4, 32);
    config.classes.truncate(1);
    let rig = rig(config, |github, _| github.hold_session_opens(true)).await;
    until("the session opening", Duration::from_secs(10), || {
        rig.github.held_session_opens() == 1
    })
    .await;
    // The stop is there before GitHub answers, and the answer comes well inside the time the stop gives it.
    let stopping = Instant::now();
    let _ = rig.stop.send(true);
    rig.github.hold_session_opens(false);
    tokio::time::timeout(Duration::from_secs(10), rig.task)
        .await
        .expect("stopped in time")
        .expect("no panic");
    assert!(
        stopping.elapsed() < Duration::from_secs(3),
        "{:?}",
        stopping.elapsed()
    );
    let calls = rig.github.calls();
    assert_eq!(session_opens(&rig.github), [200], "it did open");
    assert!(
        calls
            .iter()
            .any(|call| call.method == "DELETE" && call.path.contains("/sessions/")),
        "{calls:?}"
    );
    assert!(!rig.github.session_open(LABEL));
    assert!(saved_sessions(&rig.dir).is_empty(), "closed and forgotten");
    assert!(
        !calls
            .iter()
            .any(|call| call.method == "GET" && call.path.starts_with("/queue/")),
        "no message was asked for: {calls:?}"
    );
    assert!(rig.launcher.created().is_empty(), "no machine was made");
    assert!(rig.github.minted().is_empty(), "nor a runner for one");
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

/// A scale set with an open session, polled by hand where the pool would hide what the fake does.
struct ByHand {
    github: FakeGitHub,
    client: ScaleSetClient<RegistrationAccess>,
    set: u64,
    session: Session,
    runners: u32,
}

impl ByHand {
    async fn open(github: &FakeGitHub, name: &str, labels: &[&str]) -> Self {
        let client = client(github, &one_class());
        let labels: Vec<String> = labels.iter().map(|label| (*label).to_string()).collect();
        let set = client
            .create_scale_set(3, name, &labels)
            .await
            .expect("a scale set")
            .id;
        let session = client
            .create_session(set, "node-a")
            .await
            .expect("a session");
        Self {
            github: github.clone(),
            client,
            set,
            session,
            runners: 0,
        }
    }

    /// One poll that tells `capacity`, from the start of the queue.
    async fn poll(&self, capacity: u32) -> Option<Message> {
        self.client
            .get_message(&self.session, 0, capacity)
            .await
            .expect("a poll")
    }

    /// The set's jobs that are offered, assigned (the running ones too) and running.
    async fn counts(&mut self) -> (i64, i64, i64) {
        self.session = self
            .client
            .refresh_session(self.set, &self.session)
            .await
            .expect("a refresh");
        let statistics = self.session.statistics.expect("statistics");
        (
            statistics.total_available_jobs,
            statistics.total_assigned_jobs,
            statistics.total_running_jobs,
        )
    }

    async fn acquire(&self, ids: &[i64]) {
        let taken = self
            .client
            .acquire_jobs(self.set, &self.session, ids)
            .await
            .expect("acquired");
        assert_eq!(taken, ids);
    }

    /// A new runner of the set comes online and takes an assigned job: its name.
    async fn start_runner(&mut self) -> String {
        self.runners += 1;
        let minted = self
            .client
            .access()
            .mint(MintRequest {
                binding: self.client.binding().to_string(),
                scale_set_id: self.set,
                runner_name: format!("acme-{}-{}", self.set, self.runners),
                labels: Vec::new(),
                work_folder: arca_runners::config::work_folder().to_string(),
                caller: "test".to_string(),
            })
            .await
            .expect("a runner");
        let name = self
            .github
            .runner_online(minted.encoded_jit_config.expose())
            .expect("online");
        assert!(self.github.runner_holds_job(&name), "{name} took no job");
        name
    }
}

/// A fake that answers a poll with nothing at once.
async fn by_hand() -> FakeGitHub {
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    github.poll_time(Duration::ZERO);
    github
}

fn queue(github: &FakeGitHub, jobs: usize, label: &str) -> Vec<i64> {
    (0..jobs)
        .map(|index| github.queue_job(job(&format!("j{index}"), &[label], 0.1)))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_job_is_offered_beyond_the_capacity_of_the_last_poll() {
    let github = by_hand().await;
    let mut set = ByHand::open(&github, LABEL, &[LABEL]).await;
    let jobs = queue(&github, 5, LABEL);
    set.poll(2).await.expect("an offer");
    assert_eq!(github.capacity_of(LABEL), Some(2));
    assert_eq!(set.counts().await, (2, 0, 0));

    // Assigned and running jobs take room as offered ones do.
    set.acquire(&jobs[..2]).await;
    let first = set.start_runner().await;
    set.poll(2).await;
    assert_eq!(set.counts().await, (0, 2, 1));

    // A finished job makes room, which the next poll fills.
    github.finish(&first, "succeeded");
    assert_eq!(set.counts().await, (0, 1, 0));
    set.poll(2).await;
    assert_eq!(set.counts().await, (1, 1, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_job_is_offered_before_the_first_poll() {
    let github = by_hand().await;
    let mut set = ByHand::open(&github, LABEL, &[LABEL]).await;
    queue(&github, 1, LABEL);
    assert_eq!(github.capacity_of(LABEL), None);
    assert_eq!(set.counts().await, (0, 0, 0));

    // A poll that tells no capacity makes no room either.
    let without = Http::new()
        .expect("http")
        .send(
            "GET",
            &set.session.message_queue_url,
            Auth::Bearer(&set.session.message_queue_access_token),
            None,
            &[],
        )
        .await
        .expect("a poll");
    assert_eq!(without.status, 202);
    assert_eq!(github.capacity_of(LABEL), None);

    // A poll counts when it arrives, not when it is answered: the waiting job is in this one's answer, and one queued
    // while the next is held is in that one's.
    github.poll_time(Duration::from_secs(60));
    let limit = Duration::from_secs(10);
    let message = tokio::time::timeout(limit, set.poll(2))
        .await
        .expect("answered at once")
        .expect("an offer");
    assert_eq!(message.available.len(), 1);
    set.client
        .delete_message(&set.session, message.message_id)
        .await
        .expect("deleted");
    let held = set.poll(3);
    let queued = async {
        until("the held poll", limit, || {
            github.capacity_of(LABEL) == Some(3)
        })
        .await;
        queue(&github, 1, LABEL);
    };
    let (message, ()) = tokio::time::timeout(limit, async { tokio::join!(held, queued) })
        .await
        .expect("answered once the job is there");
    assert_eq!(message.expect("an offer").available.len(), 1);

    // The capacity is the open session's: it goes with the session, and a new one starts with none.
    set.client
        .delete_session(set.set, &set.session.session_id)
        .await
        .expect("closed");
    assert_eq!(github.capacity_of(LABEL), None);
    set.session = set
        .client
        .create_session(set.set, "node-a")
        .await
        .expect("a session");
    assert_eq!(github.capacity_of(LABEL), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_set_with_more_room_gets_the_job() {
    const SHARED: &str = "acme-shared";
    let github = by_hand().await;
    // The set with less room has the lower id, so the first match is not the answer.
    let mut small = ByHand::open(&github, "acme-low", &["acme-low", SHARED]).await;
    let mut big = ByHand::open(&github, "acme-high", &["acme-high", SHARED]).await;
    assert!(small.set < big.set);
    small.poll(1).await;
    big.poll(3).await;
    // Room 1 and 3, then 1 and 2, then 1 and 1 where the lower id wins, then 0 and 1.
    for (low, high) in [(0, 1), (0, 2), (1, 2), (1, 3)] {
        queue(&github, 1, SHARED);
        assert_eq!((small.counts().await.0, big.counts().await.0), (low, high));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lower_capacity_takes_nothing_back() {
    let github = by_hand().await;
    let mut set = ByHand::open(&github, LABEL, &[LABEL]).await;
    set.poll(3).await;
    let jobs = queue(&github, 4, LABEL);
    assert_eq!(set.counts().await, (3, 0, 0));
    set.poll(1).await;
    assert_eq!(set.counts().await, (3, 0, 0), "the offers stay");
    set.acquire(&jobs[..3]).await;
    let mut runners = Vec::new();
    for _ in 0..3 {
        runners.push(set.start_runner().await);
    }
    set.poll(1).await;
    assert_eq!(set.counts().await, (0, 3, 3), "the jobs stay");

    // With two and then one still running there is no room under a capacity of one.
    for (runner, left) in runners.iter().zip([2, 1, 0]) {
        github.finish(runner, "succeeded");
        set.poll(1).await;
        let offered = i64::from(left == 0);
        assert_eq!(set.counts().await, (offered, left, left), "{left} left");
    }
    let finished = github.finished();
    assert_eq!(finished.len(), 3);
    assert!(
        finished.iter().all(|job| job.result == "succeeded"),
        "{finished:?}"
    );
}

/// Runs a pool on a runtime of its own: `shutdown_background` on it ends the pool as a killed daemon ends, with
/// nothing of it run on and nothing closed. Its machines stay with `launcher`.
fn run_apart(
    github: &FakeGitHub,
    launcher: &Arc<FakeLauncher>,
    dir: &std::path::Path,
    config: PoolConfig,
) -> tokio::runtime::Runtime {
    let apart = tokio::runtime::Runtime::new().expect("runtime");
    let (github, launcher, dir) = (github.clone(), Arc::clone(launcher), dir.to_path_buf());
    apart.spawn(async move {
        let _rig = start_with(github, launcher, dir, config, Timing::default());
        std::future::pending::<()>().await;
    });
    apart
}

/// A fake GitHub, a launcher and a folder that outlive the daemons a test starts on them.
async fn host() -> (FakeGitHub, Arc<FakeLauncher>, std::path::PathBuf) {
    let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
    let launcher = Arc::new(FakeLauncher::new(github.clone()));
    (github, launcher, scratch())
}

fn machine_records(dir: &std::path::Path) -> Vec<MachineRecord> {
    Recorder::open(dir.to_path_buf(), 7)
        .expect("recorder")
        .machines()
        .expect("records")
        .machines
}

/// How many machines are on record with their job.
fn jobs_on_record(dir: &std::path::Path) -> usize {
    machine_records(dir)
        .iter()
        .filter(|record| record.job.is_some())
        .count()
}

fn record_file(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    dir.join("machines").join(format!("{name}.json"))
}

/// A first daemon that ran one job of `seconds` of the class `label` until the job was on record, then was killed:
/// the machine's name.
async fn killed_during_a_job(
    github: &FakeGitHub,
    launcher: &Arc<FakeLauncher>,
    dir: &std::path::Path,
    config: PoolConfig,
    label: &str,
    seconds: f64,
) -> String {
    let first = run_apart(github, launcher, dir, config);
    until("the session", Duration::from_secs(10), || {
        github.session_open(label)
    })
    .await;
    github.queue_job(job("long", &[label], seconds));
    until("the job on record", Duration::from_secs(10), || {
        jobs_on_record(dir) == 1
    })
    .await;
    first.shutdown_background();
    machine_records(dir)[0].name.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_during_a_job_does_not_end_it() {
    let (github, launcher, dir) = host().await;
    let name = killed_during_a_job(&github, &launcher, &dir, one_class(), LABEL, 2.0).await;

    let rig = start_with(
        github.clone(),
        Arc::clone(&launcher),
        dir,
        one_class(),
        Timing::default(),
    );
    until("the machine taken up", Duration::from_secs(5), || {
        rig.pool.status().classes[0].busy == 1
    })
    .await;
    assert_eq!(rig.pool.status().cpu_used, 4);
    assert_eq!(rig.pool.status().memory_used_mib, 16 * 1024);
    assert!(github.finished().is_empty(), "the job still runs");
    assert!(launcher.destroyed().is_empty(), "nothing was ended");
    until("the job", Duration::from_secs(15), || {
        github.finished().len() == 1
    })
    .await;
    assert_eq!(github.finished()[0].result, "succeeded");
    assert_eq!(github.finished()[0].runner, name);
    until("the budget back", Duration::from_secs(10), || {
        let status = rig.pool.status();
        (status.cpu_used, status.memory_used_mib) == (0, 0)
    })
    .await;
    assert_eq!(launcher.destroyed(), std::slice::from_ref(&name));
    assert_eq!(launcher.destroyed_while_registered(), Vec::<String>::new());
    assert_eq!(launcher.created().len(), 1, "no second machine for the job");
    let lines = rig.jobs_file();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["runner"], name.as_str());
    assert_eq!(lines[0]["repository"], "acme/omni");
    assert_eq!(lines[0]["result"], "succeeded");
    assert_eq!(lines[0]["note"], serde_json::Value::Null);
    assert!(machine_records(&rig.dir).is_empty(), "forgotten");
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_that_finished_while_arca_was_away_is_recorded() {
    let (github, launcher, dir) = host().await;
    let name = killed_during_a_job(&github, &launcher, &dir, one_class(), LABEL, 1.0).await;
    // The machine runs its job to the end with no daemon there.
    until(
        "the job's end while Arca is away",
        Duration::from_secs(10),
        || launcher.runner_exited(&name, Duration::ZERO).expect("read") == Some(0),
    )
    .await;
    assert_eq!(github.finished()[0].result, "succeeded");

    let rig = start_with(
        github,
        Arc::clone(&launcher),
        dir,
        one_class(),
        Timing::default(),
    );
    until("the job's line", Duration::from_secs(20), || {
        !rig.jobs_file().is_empty()
    })
    .await;
    let line = rig.jobs_file()[0].clone();
    assert_eq!(line["runner"], name.as_str());
    assert_eq!(line["repository"], "acme/omni");
    assert_eq!(line["result"], "succeeded", "{line}");
    assert_eq!(line["runnerExit"], 0);
    until("the budget back", Duration::from_secs(10), || {
        rig.pool.status().cpu_used == 0
    })
    .await;
    assert_eq!(launcher.destroyed(), [name]);
    assert_eq!(rig.jobs_file().len(), 1);
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_that_started_unseen_is_not_ended() {
    let (github, launcher, dir) = host().await;
    github.hold_started(true);
    let first = run_apart(&github, &launcher, &dir, one_class());
    until("the session", Duration::from_secs(10), || {
        github.session_open(LABEL)
    })
    .await;
    github.queue_job(job("unseen", &[LABEL], 2.0));
    until("the job on its runner", Duration::from_secs(10), || {
        launcher
            .live()
            .iter()
            .any(|name| github.runner_holds_job(name))
    })
    .await;
    first.shutdown_background();
    let records = machine_records(&dir);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].job, None, "no JobStarted came");
    let name = records[0].name.clone();

    let rig = start_with(
        github.clone(),
        Arc::clone(&launcher),
        dir,
        one_class(),
        Timing::default(),
    );
    until("the removal refused", Duration::from_secs(5), || {
        github.calls().iter().any(|call| {
            call.method == "DELETE" && call.path.contains("/agents/") && call.status == 400
        })
    })
    .await;
    assert_eq!(launcher.created().len(), 1, "no second machine for the job");
    assert!(launcher.destroyed().is_empty(), "nothing was ended");
    until("the job", Duration::from_secs(15), || {
        github.finished().len() == 1
    })
    .await;
    assert_eq!(github.finished()[0].result, "succeeded");
    assert_eq!(github.finished()[0].runner, name);
    // Nothing told the pool of this job, so it may make a spare machine while GitHub still counts it: the budget then
    // holds that one alone, the machine taken up having given its share back once.
    until("the machine gone", Duration::from_secs(20), || {
        launcher.destroyed().contains(&name)
            && rig.pool.status().cpu_used as usize == 4 * launcher.live().len()
    })
    .await;
    assert_eq!(launcher.destroyed(), [name]);
    assert_eq!(launcher.destroyed_while_registered(), Vec::<String>::new());
    rig.finish().await;
}

/// One class that keeps one runner waiting.
fn one_warm_class() -> PoolConfig {
    let mut config = config(1, 1, 32);
    config.classes.truncate(1);
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_runner_left_by_a_restart_is_removed_first_then_its_machine() {
    let (github, launcher, dir) = host().await;
    let first = run_apart(&github, &launcher, &dir, one_warm_class());
    until("a warm runner watched", Duration::from_secs(10), || {
        launcher.watches() > 0
    })
    .await;
    first.shutdown_background();
    let name = machine_records(&dir)[0].name.clone();
    assert!(github.runner_registered(&name));

    let rig = start_with(
        github.clone(),
        Arc::clone(&launcher),
        dir,
        one_warm_class(),
        Timing::default(),
    );
    until("the old machine gone", Duration::from_secs(10), || {
        launcher.destroyed().contains(&name)
    })
    .await;
    assert!(github.removed_runners().contains(&name));
    assert_eq!(launcher.destroyed_while_registered(), Vec::<String>::new());
    until("a fresh warm runner", Duration::from_secs(10), || {
        rig.pool.status().classes[0].idle == 1 && !launcher.live().contains(&name)
    })
    .await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_without_a_machine_leaves_a_job_line_and_no_runner() {
    let (github, launcher, dir) = host().await;
    let first = run_apart(&github, &launcher, &dir, one_warm_class());
    until("a warm runner watched", Duration::from_secs(10), || {
        launcher.watches() > 0
    })
    .await;
    first.shutdown_background();
    let idle = machine_records(&dir)[0].clone();
    // Gone with the host's reboot: the runner is still on GitHub.
    launcher.lose_machine(&idle.name);
    assert!(github.runner_registered(&idle.name));
    // And one whose job was on record.
    Recorder::open(dir.clone(), 7)
        .expect("recorder")
        .save_machine(&MachineRecord {
            name: "acme-0-0000beef".to_string(),
            runner_id: 999_999,
            job: Some(JobMessage {
                owner_name: "acme".to_string(),
                repository_name: "omni".to_string(),
                job_display_name: "build".to_string(),
                ..JobMessage::default()
            }),
            ..idle.clone()
        })
        .expect("a record");

    let rig = start_with(
        github.clone(),
        Arc::clone(&launcher),
        dir,
        one_class(),
        Timing::default(),
    );
    until("both job lines", Duration::from_secs(10), || {
        rig.jobs_file().len() == 2 && machine_records(&rig.dir).is_empty()
    })
    .await;
    let lines = rig.jobs_file();
    for line in &lines {
        assert_eq!(line["note"], "the machine was gone when Arca started");
        assert_eq!(line["class"], LABEL);
    }
    let of = |name: &str| {
        lines
            .iter()
            .find(|line| line["runner"] == name)
            .expect("its line")
    };
    assert_eq!(of("acme-0-0000beef")["repository"], "acme/omni");
    assert_eq!(of("acme-0-0000beef")["jobName"], "build");
    assert_eq!(of(&idle.name)["repository"], "");
    assert!(!github.runner_registered(&idle.name));
    assert!(launcher.destroyed().is_empty());
    assert_eq!(rig.pool.status().cpu_used, 0);
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_record_costs_one_machine() {
    let (github, launcher, dir) = host().await;
    let first = run_apart(&github, &launcher, &dir, one_class());
    until("the session", Duration::from_secs(10), || {
        github.session_open(LABEL)
    })
    .await;
    github.queue_job(job("one", &[LABEL], 2.0));
    github.queue_job(job("two", &[LABEL], 2.0));
    until("both jobs on record", Duration::from_secs(10), || {
        jobs_on_record(&dir) == 2
    })
    .await;
    first.shutdown_background();
    let records = machine_records(&dir);
    let (damaged, good) = (records[0].name.clone(), records[1].name.clone());
    let file = record_file(&dir, &damaged);
    let text = std::fs::read(&file).expect("the record");
    std::fs::write(&file, &text[..text.len() / 2]).expect("cut short");

    let rig = start_with(
        github.clone(),
        Arc::clone(&launcher),
        dir,
        one_class(),
        Timing::default(),
    );
    until("the other job", Duration::from_secs(15), || {
        github.finished().len() == 1
    })
    .await;
    assert_eq!(github.finished()[0].runner, good);
    assert_eq!(github.finished()[0].result, "succeeded");
    until("the good machine gone", Duration::from_secs(10), || {
        launcher.destroyed().contains(&good)
    })
    .await;
    assert!(launcher.destroyed().contains(&damaged));
    assert_eq!(launcher.destroyed_while_registered(), [damaged]);
    assert!(!file.exists(), "the damaged record is forgotten");
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_capacity_after_a_restart_counts_the_machines_taken_up() {
    // A budget of 8 CPUs holds two machines of the class, whose max is well above that.
    let two = || {
        let mut config = config(0, 10, 8);
        config.classes.truncate(1);
        config
    };
    let (github, launcher, dir) = host().await;
    let name = killed_during_a_job(&github, &launcher, &dir, two(), LABEL, 3.0).await;
    // A pool that asked GitHub for jobs before it had taken its machines up would have the time to here.
    launcher.slow_places(Duration::from_millis(500));
    let before = github.calls().len();

    let rig = start_with(
        github.clone(),
        Arc::clone(&launcher),
        dir,
        two(),
        Timing::default(),
    );
    let first_capacity = || {
        let calls = github.calls().split_off(before);
        let opened = calls.iter().position(|call| {
            call.method == "POST" && call.path.ends_with("/sessions") && call.status == 200
        })?;
        calls[opened..]
            .iter()
            .find(|call| {
                call.method == "GET" && call.path.starts_with("/queue/") && call.status != 401
            })?
            .capacity
    };
    until("the first poll", Duration::from_secs(10), || {
        first_capacity().is_some()
    })
    .await;
    assert_eq!(first_capacity(), Some(2), "the one taken up and one more");
    assert_eq!(launcher.created().len(), 1, "no second machine for the job");
    until("the job", Duration::from_secs(15), || {
        github.finished().len() == 1
    })
    .await;
    assert_eq!(github.finished()[0].runner, name);
    assert_eq!(github.finished()[0].result, "succeeded");
    assert_eq!(launcher.created().len(), 1);
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_of_a_class_that_is_gone_runs_to_its_end() {
    const SMALL: &str = "acme-2vcpu-ubuntu-2404";
    let (github, launcher, dir) = host().await;
    let name = killed_during_a_job(&github, &launcher, &dir, config(0, 4, 32), SMALL, 2.0).await;

    // The config no longer has the small class.
    let rig = start_with(
        github.clone(),
        Arc::clone(&launcher),
        dir,
        one_class(),
        Timing::default(),
    );
    until("the machine taken up", Duration::from_secs(5), || {
        rig.pool.status().cpu_used == 2
    })
    .await;
    let status = rig.pool.status();
    assert_eq!(status.memory_used_mib, 8 * 1024);
    assert_eq!(status.classes.len(), 1);
    assert_eq!(status.classes[0].busy, 0, "in no class's status");
    until("the job", Duration::from_secs(15), || {
        github.finished().len() == 1
    })
    .await;
    assert_eq!(github.finished()[0].result, "succeeded");
    until("the budget back", Duration::from_secs(10), || {
        let status = rig.pool.status();
        (status.cpu_used, status.memory_used_mib) == (0, 0)
    })
    .await;
    assert_eq!(launcher.destroyed(), std::slice::from_ref(&name));
    let lines = rig.jobs_file();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["runner"], name.as_str());
    assert_eq!(lines[0]["class"], SMALL);
    assert_eq!(lines[0]["repository"], "acme/omni");
    assert!(machine_records(&rig.dir).is_empty());
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_record_is_on_disk_before_the_runner_starts() {
    let (github, launcher, dir) = host().await;
    launcher.read_records_in(dir.clone());
    let rig = start_with(
        github,
        Arc::clone(&launcher),
        dir,
        one_class(),
        Timing::default(),
    );
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    rig.github.queue_job(job("build", &[LABEL], 0.2));
    until("the job", Duration::from_secs(10), || {
        rig.github.finished().len() == 1
    })
    .await;
    let seen = launcher.records_at_start();
    assert_eq!(seen.len(), 1, "{seen:?}");
    let (name, text) = &seen[0];
    let text = text.as_deref().expect("on record at the runner's start");
    let record: MachineRecord = serde_json::from_str(text).expect("a record");
    assert_eq!(record.v, MACHINE_RECORD_V);
    assert_eq!(&record.name, name);
    assert_eq!(record.scale_set, LABEL);
    assert_eq!((record.cpu, record.memory_mib), (4, 16 * 1024));
    assert!(record.runner_id > 0);
    assert!(record.runner_start_ms >= record.created_ms);
    assert_eq!(record.job, None);
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_job_is_on_disk_before_the_message_is_deleted() {
    // The one scale set has the id 1, and its third message says the job started: the fake never answers its delete.
    let rig = rig(one_class(), |github, _| {
        github.fail_calls("DELETE", "/queue/1/3", None, 1);
    })
    .await;
    until("the session", Duration::from_secs(10), || {
        rig.github.session_open(LABEL)
    })
    .await;
    rig.github.queue_job(job("build", &[LABEL], 30.0));
    until("the job on record", Duration::from_secs(10), || {
        jobs_on_record(&rig.dir) == 1
    })
    .await;
    let deletes: Vec<String> = rig
        .github
        .calls()
        .into_iter()
        .filter(|call| call.method == "DELETE" && call.path.starts_with("/queue/"))
        .map(|call| call.path)
        .collect();
    assert_eq!(
        deletes,
        ["/queue/1/1", "/queue/1/2"],
        "the started job's message is not deleted yet"
    );
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_launcher_that_cannot_take_up_keeps_no_record() {
    let (github, launcher, dir) = host().await;
    launcher.cannot_take_up();
    let first = run_apart(&github, &launcher, &dir, one_class());
    until("the session", Duration::from_secs(10), || {
        github.session_open(LABEL)
    })
    .await;
    github.queue_job(job("lost", &[LABEL], 30.0));
    until("the job watched", Duration::from_secs(10), || {
        launcher.watches() > 0
    })
    .await;
    assert!(machine_records(&dir).is_empty());
    first.shutdown_background();
    let name = launcher.live()[0].clone();

    let rig = start_with(
        github,
        Arc::clone(&launcher),
        dir,
        one_class(),
        Timing::default(),
    );
    until("the machine ended", Duration::from_secs(10), || {
        launcher.destroyed().contains(&name)
    })
    .await;
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runner_that_never_started_is_not_read_in_a_hot_loop() {
    // A daemon that ended between the record and the runner's start: the guest says "not exited" at once.
    let (github, launcher, dir) = host().await;
    let name = "acme-0-0000f00d";
    Recorder::open(dir.clone(), 7)
        .expect("recorder")
        .save_machine(&MachineRecord {
            v: MACHINE_RECORD_V,
            name: name.to_string(),
            scale_set: LABEL.to_string(),
            cpu: 4,
            memory_mib: 16 * 1024,
            slot: 0,
            root: std::path::PathBuf::from("/srv/acme")
                .join(name)
                .join("root"),
            created_ms: arca_runners::time::now_ms(),
            runner_start_ms: arca_runners::time::now_ms(),
            runner_id: 999,
            mint_id: 1,
            job: None,
        })
        .expect("a record");
    launcher.leave_machine(name);
    launcher.answer_watches_at_once();
    // GitHub does not remove the runner at once, so it is watched meanwhile.
    github.fail_calls("DELETE", "/agents/999", Some(500), 1);
    let timing = Timing {
        retire_retry: Duration::from_millis(1500),
        ..Timing::default()
    };
    let rig = start_with(github, Arc::clone(&launcher), dir, one_class(), timing);
    until("the runner watched", Duration::from_secs(5), || {
        launcher.watches() > 0
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let reads = launcher.watches();
    assert!(reads < 30, "{reads} reads in a second");
    until("the machine ended", Duration::from_secs(10), || {
        launcher.live().is_empty()
    })
    .await;
    rig.finish().await;
}
