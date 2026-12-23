//! The runner pools as a kernel task: each pool of the node config's `runners` key runs on its own thread's runtime,
//! signs in with the kernel's GitHub signer (its binding names a signer connection), makes its machines with the Incus
//! launcher or the Firecracker one (its `launcher`), keeps its records under `<stateDir>/runners/<pool>/`, and puts its sign-in state on a board the alerts
//! read. `docs/RUNNERS.md` has the design.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arca_alerts::eval::{RunnerQueueUse, RunnerSignInUse, Timed};
use arca_runners::firecracker::FirecrackerLauncher;
use arca_runners::firecracker::helper::{Command, ExecHelper, Helper as _};
use arca_runners::incus::{IncusLauncher, NetworkPlan};
use arca_runners::record::Recorder;
use arca_runners::scaleset::{Http, ScaleSetClient};
use arca_runners::{
    Access, AccessError, ActionsConnection, AnyLauncher, JobRef, Launcher, LauncherKind,
    MintRequest, Minted, Pool, PoolConfig, Secret, SignInBoard, SignInReason,
};

use crate::config::NodeConfig;
use crate::github_app::{JobRef as SignerJobRef, MintRefused, MintRequest as SignerMintRequest};
use crate::github_signer::{Mode, Signer, Status};
use crate::handlers::ReleaseVersion as Version;

/// The alert input of a tick: one row per pool, with why it cannot sign in. No board, no rows.
pub fn alert_input(board: Option<&SignInBoard>, now_ms: u64) -> Timed<Vec<RunnerSignInUse>> {
    let value = board
        .map(|board| {
            board
                .read()
                .into_iter()
                .map(|(pool, state)| RunnerSignInUse {
                    pool,
                    reason: state.failing.map(|reason| reason.as_str().to_string()),
                })
                .collect()
        })
        .unwrap_or_default();
    Timed { at: now_ms, value }
}

/// The queue input of a tick: one row per class whose jobs have waited too long. No board, no rows.
pub fn queue_input(board: Option<&SignInBoard>, now_ms: u64) -> Timed<Vec<RunnerQueueUse>> {
    let value = board
        .map(|board| {
            board
                .queue()
                .over(now_ms)
                .into_iter()
                .map(|wait| RunnerQueueUse {
                    pool: wait.pool,
                    class: wait.class,
                    limit: wait.limit,
                })
                .collect()
        })
        .unwrap_or_default();
    Timed { at: now_ms, value }
}

/// [`arca_runners::Access`] over the kernel's GitHub signer: the pool's binding is a signer binding, its Actions
/// service connection and every runner configuration come from the signer's App, and every mint is in the signer's
/// audit log. The pool never holds the App's key or an installation token.
#[derive(Clone)]
pub struct SignerAccess {
    signer: Signer,
}

impl SignerAccess {
    pub fn new(signer: Signer) -> Self {
        Self { signer }
    }
}

/// What the pool should do with a signer's refusal. Refusals that a person must act on in GitHub or in Arca are
/// sign-in failures, with the reason the alert shows.
pub fn access_error(refused: MintRefused) -> AccessError {
    // A refusal the signer decided from its own record (no GitHub answer behind it) has no status.
    let reason = |reason| AccessError::SignIn { reason, status: 0 };
    match refused {
        MintRefused::UnknownBinding => AccessError::NoCredential,
        MintRefused::NotInstalled | MintRefused::Revoked { .. } => {
            reason(SignInReason::AppNotInstalled)
        }
        MintRefused::Suspended { .. } => reason(SignInReason::Forbidden),
        MintRefused::GitHub {
            status: Some(401), ..
        } => AccessError::SignIn {
            reason: SignInReason::BadCredentials,
            status: 401,
        },
        MintRefused::GitHub {
            status: Some(403), ..
        } => AccessError::SignIn {
            reason: SignInReason::Forbidden,
            status: 403,
        },
        MintRefused::GitHub {
            status: Some(status),
            why,
            ..
        } => AccessError::GitHub {
            status,
            message: why,
        },
        MintRefused::GitHub {
            status: None, why, ..
        } => AccessError::Network(why),
        other => AccessError::Refused(other.message()),
    }
}

impl Access for SignerAccess {
    async fn actions_connection(&self, binding: &str) -> Result<ActionsConnection, AccessError> {
        let connection = self
            .signer
            .actions_connection(binding)
            .await
            .map_err(access_error)?;
        Ok(ActionsConnection {
            service_url: connection.service_url,
            admin_token: Secret::new(connection.admin_token.expose()),
            expires_at_ms: connection.expires_at,
        })
    }

    async fn mint(&self, request: MintRequest) -> Result<Minted, AccessError> {
        let minted = self
            .signer
            .mint(SignerMintRequest {
                binding: request.binding,
                runner_name: request.runner_name,
                labels: request.labels,
                work_folder: Some(request.work_folder),
                scale_set_id: Some(request.scale_set_id),
                job: None,
                caller: request.caller,
            })
            .await
            .map_err(access_error)?;
        Ok(Minted {
            mint_id: minted.mint_id,
            runner_id: minted.runner_id,
            runner_name: minted.runner_name,
            encoded_jit_config: Secret::new(minted.encoded_jit_config.expose()),
        })
    }

    async fn attach_job(&self, mint_id: u64, job: JobRef) {
        self.signer.attach_job(
            mint_id,
            &SignerJobRef {
                repo: job.repo,
                run_id: job.run_id,
                job_id: job.job_id.and_then(|id| id.parse().ok()),
                job_name: job.job_name,
                workflow_ref: job.workflow_ref,
            },
        );
    }

    /// Each session's sign-in (the pool's start included) brings an App connection's runner group up to date first,
    /// so a group Arca left open to no repository is opened with no owner step (issue 328): once for the classes that
    /// start together, at most once in ten minutes, within the signer's sign-in deadline. A sync that fails or runs out
    /// of time keeps the group as recorded, and says so in the log.
    async fn runner_group(&self, binding: &str) -> Result<Option<u64>, AccessError> {
        let info = self
            .signer
            .binding(binding)
            .map_err(|_| AccessError::NoCredential)?;
        if info.mode == Mode::App
            && info.status == Status::Active
            && let Err(why) = self.signer.sync_for_sign_in(binding).await
        {
            eprintln!(
                "arca: runners: connection {binding}: the runner group was not brought up to date: {why}"
            );
        }
        Ok(self
            .signer
            .binding(binding)
            .map_or(info.runner_group_id, |now| now.runner_group_id))
    }

    fn forget_connection(&self, binding: &str) {
        self.signer.forget_actions_connection(binding);
    }
}

/// How long the kernel's stop waits for the pools. A listener needs at most nine seconds of it: four for a call under
/// way, five to close its session.
pub const STOP_WAIT: Duration = Duration::from_secs(12);

/// The node's running pools. The kernel keeps it while it serves, and ends it with [`RunnerPools::stop`]: dropping it
/// tells the pools to stop too, but nobody waits for them to close their sessions.
pub struct RunnerPools {
    stop: tokio::sync::watch::Sender<bool>,
    /// Closed, with nothing sent, once every pool has stopped.
    done: tokio::sync::oneshot::Receiver<()>,
}

impl RunnerPools {
    /// Stops the pools and waits for them, `limit` at most: each closes its GitHub sessions first, then destroys the
    /// machines without a job. `false` when they were not done in time: what is left is cleaned up at the next start.
    pub async fn stop(self, limit: Duration) -> bool {
        let _ = self.stop.send(true);
        let done = tokio::time::timeout(limit, self.done).await.is_ok();
        if !done {
            eprintln!(
                "arca: runners: the pools did not stop in {} s; the next start cleans up what is left",
                limit.as_secs_f64()
            );
        }
        done
    }
}

/// Starts the node's pools on a thread of their own, with the signer's App as their credential, the Incus launcher for
/// their machines and their sign-in state on `board`. A node with no pools starts nothing.
pub fn spawn(
    cfg: &NodeConfig,
    owner: &str,
    signer: Signer,
    board: SignInBoard,
) -> Result<Option<RunnerPools>, String> {
    let Some(runners) = cfg
        .runners
        .as_ref()
        .filter(|runners| !runners.pools.is_empty())
    else {
        return Ok(None);
    };
    let socket = cfg.incus.as_ref().map(|incus| incus.socket.clone());
    let (service_cidr, reserved) = (
        cfg.kernel.service_cidr.clone(),
        cfg.kernel.reserved_cidrs.clone(),
    );
    let records = cfg.state_dir.join("runners");
    start_pools(
        runners.pools.clone(),
        records.clone(),
        Arc::new(SignerAccess::new(signer)),
        board,
        owner,
        move |pool| {
            if pool.launcher == LauncherKind::Firecracker {
                return firecracker_launcher(pool, &records)
                    .map(|launcher| Arc::new(AnyLauncher::Firecracker(launcher)));
            }
            let socket = socket.as_deref().ok_or_else(|| {
                format!(
                    "pool {} needs Incus, but this node runs without Incus",
                    pool.name
                )
            })?;
            // The host's routes as they are at this pool's start: a new bridge keeps clear of them, and an existing one
            // that a route now meets stops the pool.
            let routes = std::fs::read_to_string(arca_netproject::routes::ROUTES)
                .map(|table| arca_netproject::routes::routed_networks(&table))
                .map_err(|error| {
                    format!(
                        "the routing table {} could not be read: {error}",
                        arca_netproject::routes::ROUTES
                    )
                })?;
            let plan = NetworkPlan {
                bridge: pool.network.clone(),
                service_cidr: service_cidr.clone(),
                reserved: reserved.clone(),
                routes,
            };
            incus_launcher(pool, socket, &plan)
                .map(|launcher| Arc::new(AnyLauncher::Incus(Box::new(launcher))))
        },
    )
    .map(Some)
}

/// Starts `pools` on a thread of their own: each signs in through `access`, makes its machines with the launcher
/// `launcher` gives it, and keeps its records under `<records>/<pool>/`. A pool that cannot start is logged and the
/// others run.
pub fn start_pools<A, L, F>(
    pools: Vec<PoolConfig>,
    records: PathBuf,
    access: Arc<A>,
    board: SignInBoard,
    owner: &str,
    launcher: F,
) -> Result<RunnerPools, String>
where
    A: Access,
    L: Launcher,
    F: Fn(&PoolConfig) -> Result<Arc<L>, String> + Send + 'static,
{
    let owner = owner.to_string();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("arca-runners")
        .enable_all()
        .build()
        .map_err(|error| format!("the runner pools' runtime could not start: {error}"))?;
    let (keep, stop) = tokio::sync::watch::channel(false);
    let (running, done) = tokio::sync::oneshot::channel::<()>();
    std::thread::Builder::new()
        .name("arca-runners".to_string())
        .spawn(move || {
            runtime.block_on(async move {
                let mut tasks = Vec::new();
                for pool in pools {
                    let started = launcher(&pool).and_then(|launcher| {
                        start_pool(&pool, launcher, &access, &records, &board, &owner)
                    });
                    match started {
                        Ok(pool) => tasks.push(tokio::spawn(pool.run(stop.clone()))),
                        Err(why) => {
                            eprintln!("arca: runners: pool {} does not start: {why}", pool.name)
                        }
                    }
                }
                for task in tasks {
                    let _ = task.await;
                }
                // Before the runtime goes, which waits for the reads of the machines that still run a job.
                drop(running);
            });
        })
        .map_err(|error| format!("the runner pools' thread could not start: {error}"))?;
    Ok(RunnerPools { stop: keep, done })
}

/// The Incus launcher of one pool: a virtual machine per job, cloned from the pool's `image`.
fn incus_launcher(
    pool: &PoolConfig,
    socket: &Path,
    plan: &NetworkPlan,
) -> Result<IncusLauncher, String> {
    IncusLauncher::new(
        socket.to_path_buf(),
        &pool.project,
        &pool.name,
        &pool.image,
        pool.profiles.clone(),
        pool.storage_pool.clone(),
        plan,
    )
    .map_err(|error| error.to_string())
}

/// The Firecracker launcher of one pool: a microVM per job, restored from its class's snapshot, which the launcher
/// makes at this start when the store has none (a boot of the class's size, a minute or two). The microVMs on record
/// in the pool's folder under `records` go on running; records that cannot be read at all stop the pool before any
/// microVM is ended.
fn firecracker_launcher(pool: &PoolConfig, records: &Path) -> Result<FirecrackerLauncher, String> {
    use arca_runners::firecracker::{Place, Waits};

    let config = pool
        .firecracker
        .as_ref()
        .ok_or("the pool has no firecracker section")?;
    let helper = ExecHelper::new(config.helper.clone()).map_err(|error| error.to_string())?;
    let classes: Vec<(u32, u64)> = pool
        .classes
        .iter()
        .map(|class| (class.cpu, class.memory))
        .collect();
    let recorder = Recorder::open(records.join(&pool.name), pool.log_days)
        .map_err(|error| format!("its folder could not be made: {error}"))?;
    let kept: Vec<(String, Place)> = recorder
        .machines()
        .map_err(|error| format!("its machine records could not be read: {error}"))?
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
    FirecrackerLauncher::with_kept(
        Box::new(helper),
        &pool.name,
        config,
        &classes,
        Waits::default(),
        &kept,
    )
    .map_err(|error| error.to_string())
}

/// Sweeps retired Firecracker pools and, on Incus hosts, removes retired Incus pool networks. The Incus sweep
/// also removes the own bridge of a pool that now names an existing network.
pub fn remove_gone_pools(cfg: &NodeConfig) -> Result<(), String> {
    remove_gone_pools_with(cfg, arca_runners::incus::remove_gone_pools)
}

fn remove_gone_pools_with(
    cfg: &NodeConfig,
    sweep_incus: impl FnOnce(&Path, &[&str], &[&str]) -> Vec<String>,
) -> Result<(), String> {
    let configured: Vec<&PoolConfig> = cfg
        .runners
        .iter()
        .flat_map(|runners| runners.pools.iter())
        .collect();
    if let Some(incus) = &cfg.incus
        && (!matches!(incus.socket.try_exists(), Ok(false))
            || configured
                .iter()
                .any(|pool| pool.launcher == LauncherKind::Incus))
    {
        let pools: Vec<&str> = configured.iter().map(|pool| pool.name.as_str()).collect();
        // A pool that names a network uses no bridge of its own: one left from before it named it is swept.
        let own: Vec<&str> = configured
            .iter()
            .filter(|pool| pool.network.is_none() && pool.launcher == LauncherKind::Incus)
            .map(|pool| pool.name.as_str())
            .collect();
        for line in sweep_incus(&incus.socket, &pools, &own) {
            eprintln!("arca: runners: {line}");
        }
    }
    let firecracker = firecracker_pools(cfg)
        .map(|(name, helper)| (name.to_owned(), helper.to_vec()))
        .collect();
    reconcile_firecracker(&cfg.state_dir, firecracker, |program, command| {
        ExecHelper::new(program.to_vec())?.run(command).map(|_| ())
    })
}

pub(crate) fn firecracker_pools(cfg: &NodeConfig) -> impl Iterator<Item = (&str, &[String])> {
    cfg.runners
        .iter()
        .flat_map(|runners| &runners.pools)
        .filter(|pool| pool.launcher == LauncherKind::Firecracker)
        .filter_map(|pool| {
            Some((
                pool.name.as_str(),
                pool.firecracker.as_ref()?.helper.as_slice(),
            ))
        })
        .chain(
            cfg.cx
                .iter()
                .flat_map(|cx| cx.pools.iter())
                .map(|(name, pool)| (name.as_str(), pool.backend.helper.as_slice())),
        )
        .chain(
            cfg.workloads
                .iter()
                .flat_map(|cfg| cfg.app.iter().chain(&cfg.function))
                .map(|pool| (pool.name.as_str(), pool.settings.helper.as_slice())),
        )
        // Its services would be stopped as a gone pool's if it were not named.
        .chain(
            cfg.gpu_services
                .iter()
                .map(|pool| (pool.name.as_str(), pool.helper.as_slice())),
        )
}

/// How long a root helper may take to say its version. One that does not answer is of an unknown release, and the start
/// goes on.
const HELPER_WAIT: Duration = Duration::from_secs(5);

/// Says in the log, once for each root helper the config names, when it is of an older release than this Arca. Only root
/// replaces the helper, so an upgrade of Arca leaves the old one, and nothing else would say so.
pub fn say_older_helpers(cfg: &NodeConfig) {
    let helpers: BTreeSet<_> = firecracker_pools(cfg).map(|(_, helper)| helper).collect();
    for helper in helpers {
        if let Some(line) = older_helper(helper, env!("CARGO_PKG_VERSION"), HELPER_WAIT) {
            eprintln!("arca: {line}");
        }
    }
}

/// The line for one helper, or nothing when it is not older than `arca`, or did not say within `wait` (`sudo` refused,
/// say).
fn older_helper(helper: &[String], arca: &str, wait: Duration) -> Option<String> {
    // Both streams: a version is on the first, a refusal on the second.
    let (status, said) =
        crate::handlers::ask_helper(helper, &["--version".to_string()], true, wait)?;
    let said = String::from_utf8_lossy(&said);
    let is = if status.success() {
        let is = said
            .lines()
            .find_map(|line| line.trim().strip_prefix("arca-fc-helper "))?;
        if Version::parse(is)? >= Version::parse(arca)? {
            return None;
        }
        is.to_string()
    } else if said
        .lines()
        .any(|line| line.starts_with("arca-fc-helper: refused: "))
    {
        // One from before the helper knew this question.
        "of a release that does not say its version".to_string()
    } else {
        return None;
    };
    Some(format!(
        "the root helper `{}` is {is}, older than this Arca, {arca}. To replace it, as root, with the install.sh of this \
         release: sh install.sh --fc-helper --version {arca} (docs/RUNNERS.md, \"Install or update the root helper\")",
        helper.join(" ")
    ))
}

/// Remembers how to reach the helper even after the last Firecracker pool is removed.
fn reconcile_firecracker(
    state_dir: &Path,
    configured: Vec<(String, Vec<String>)>,
    run: impl Fn(&[String], &Command) -> Result<(), arca_runners::LaunchError>,
) -> Result<(), String> {
    let path = state_dir.join("runner-firecracker-helpers.json");
    let mut saved: BTreeSet<Vec<String>> = match fs::read(&path) {
        Ok(file) => {
            serde_json::from_slice(&file).map_err(|error| format!("{}: {error}", path.display()))?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let (pools, helpers): (Vec<_>, BTreeSet<_>) = configured.into_iter().unzip();
    let save = |helpers: &BTreeSet<Vec<String>>| {
        let temp = path.with_extension("tmp");
        let bytes = serde_json::to_vec(helpers).map_err(|error| error.to_string())?;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)
            .and_then(|mut file| {
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&temp, &path))
            .and_then(|()| fs::File::open(state_dir)?.sync_all())
            .map_err(|error| format!("{}: {error}", path.display()))
    };
    if !helpers.is_subset(&saved) {
        saved.extend(helpers.iter().cloned());
        save(&saved)?;
    }
    let command = Command::Reconcile { pools };
    let remaining: BTreeSet<_> = saved
        .iter()
        .filter(|program| match run(program, &command) {
            Ok(()) => helpers.contains(*program),
            Err(error) => {
                eprintln!("arca: runners: Firecracker cleanup: {error}");
                true
            }
        })
        .cloned()
        .collect();
    if remaining != saved {
        save(&remaining)?;
    }
    Ok(())
}

fn start_pool<A: Access, L: Launcher>(
    pool: &PoolConfig,
    launcher: Arc<L>,
    access: &Arc<A>,
    records: &Path,
    board: &SignInBoard,
    owner: &str,
) -> Result<Arc<Pool<A, L>>, String> {
    let http = Http::new()?;
    let client = Arc::new(ScaleSetClient::new(http, Arc::clone(access), &pool.binding));
    let recorder = Recorder::open(records.join(&pool.name), pool.log_days)
        .map_err(|error| format!("its folder could not be made: {error}"))?;
    let place = match pool.launcher {
        LauncherKind::Incus => format!("in project {}", pool.project),
        LauncherKind::Firecracker => "as Firecracker microVMs".to_string(),
    };
    eprintln!(
        "arca: runners: pool {}: {} class(es) {place}, budget {} CPUs and {} MiB",
        pool.name,
        pool.classes.len(),
        pool.budget.cpu,
        pool.budget.memory
    );
    Ok(Pool::new(
        pool.clone(),
        client,
        launcher,
        board.clone(),
        recorder,
        owner,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arca_runners::access::RegistrationAccess;
    use arca_runners::fake::{FakeGitHub, FakeLauncher, JobSpec};
    use serde_json::json;
    use std::time::Instant;

    const TOKEN: &str = "fake-installation-token";
    const LABEL: &str = "acme-4vcpu-ubuntu-2404";

    struct CleanupDir(PathBuf);

    impl CleanupDir {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("arca-runners-{tag}-{}", std::process::id()));
            fs::create_dir(&dir).expect("test directory");
            Self(dir)
        }

        fn node(&self, pools: Option<Vec<serde_json::Value>>) -> NodeConfig {
            serde_json::from_value(json!({
                "stateDir": self.0,
                "incus": {"socket": self.0.join("incus.sock")},
                "listen": {"unix": self.0.join("arca.sock")},
                "tokens": {"hashDir": self.0.join("tokens")},
                "kernel": {"droiddProjects": ["droid"]},
                "runners": pools.map(|pools| json!({"pools": pools})),
            }))
            .expect("node config")
        }
    }

    impl Drop for CleanupDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn firecracker_pool() -> serde_json::Value {
        json!({
            "name": "example", "binding": "example", "launcher": "firecracker",
            "budget": {"cpu": 2, "memory": "2GiB"},
            "classes": [{"labels": ["example"], "cpu": 2, "memory": "2GiB", "max": 1}],
            "firecracker": {
                "kernel": "vmlinux", "rootfs": "root.ext4",
                "subnet": format!("{}/24", std::net::Ipv4Addr::new(10, 0, 0, 0)),
                "helper": ["true"]
            }
        })
    }

    #[test]
    fn cleanup_skips_incus_without_a_socket_or_incus_pools() {
        let dir = CleanupDir::new("no-incus");
        for pools in [None, Some(vec![firecracker_pool()])] {
            let cfg = dir.node(pools);
            assert!(!cfg.incus.as_ref().unwrap().socket.exists());
            remove_gone_pools_with(&cfg, |_, _, _| panic!("Incus sweep attempted"))
                .expect("runner cleanup");
        }
    }

    #[test]
    fn cleanup_never_sweeps_incus_on_an_incus_free_node() {
        let dir = CleanupDir::new("firecracker-only");
        let mut cfg = dir.node(Some(vec![firecracker_pool()]));
        let old_socket = cfg.incus.take().unwrap().socket;
        fs::write(old_socket, []).expect("leftover Incus socket path");
        remove_gone_pools_with(&cfg, |_, _, _| panic!("Incus sweep attempted"))
            .expect("Firecracker cleanup");
    }

    #[test]
    fn cleanup_sweeps_incus_with_a_socket_but_without_incus_pools() {
        let dir = CleanupDir::new("incus-socket");
        for (pools, names) in [
            (vec![], vec![]),
            (vec![firecracker_pool()], vec!["example"]),
        ] {
            let cfg = dir.node(Some(pools));
            fs::write(&cfg.incus.as_ref().unwrap().socket, []).expect("Incus socket path");
            assert_incus_sweep(&cfg, &names, &[]);
        }
    }

    #[test]
    fn cleanup_sweeps_incus_with_an_incus_pool_but_without_a_socket() {
        let dir = CleanupDir::new("incus-pool");
        let cfg = dir.node(Some(vec![json!({
            "name": "example", "binding": "example", "launcher": "incus",
            "budget": {"cpu": 2, "memory": "2GiB"},
            "classes": [{"labels": ["example"], "cpu": 2, "memory": "2GiB", "max": 1}],
            "project": "runners", "image": "runner/image",
        })]));
        assert!(!cfg.incus.as_ref().unwrap().socket.exists());
        assert_incus_sweep(&cfg, &["example"], &["example"]);
    }

    fn assert_incus_sweep(cfg: &NodeConfig, expected_pools: &[&str], expected_own: &[&str]) {
        let mut calls = 0;
        remove_gone_pools_with(cfg, |socket, pools, own| {
            calls += 1;
            assert_eq!(socket, cfg.incus.as_ref().unwrap().socket);
            assert_eq!(pools, expected_pools);
            assert_eq!(own, expected_own);
            Vec::new()
        })
        .expect("runner cleanup");
        assert_eq!(calls, 1, "Incus sweep calls for {expected_pools:?}");
    }

    #[test]
    fn only_a_root_helper_that_is_older_than_this_arca_is_named() {
        let line = |script: &str| {
            let helper = ["sh", "-c", script, "helper"].map(str::to_string);
            older_helper(&helper, "0.152.0", HELPER_WAIT)
        };
        let older = line("[ \"$*\" = --version ] && echo arca-fc-helper 0.151.9").expect("older");
        assert!(
            older.contains("is 0.151.9, older than this Arca, 0.152.0"),
            "{older}"
        );
        assert!(
            older.contains("sh install.sh --fc-helper --version 0.152.0"),
            "{older}"
        );
        // What every helper from before `--version` answers.
        let unknown = line(
            "echo 'arca-fc-helper: refused: \"--version\" with 0 argument(s) is not a command of the helper' >&2; exit 2",
        )
        .expect("older");
        assert!(unknown.contains("does not say its version"), "{unknown}");
        for silent in [
            "echo arca-fc-helper 0.152.0",
            "echo arca-fc-helper 0.153.0",
            "echo arca-fc-helper soon",
            "echo Automagik Arca 0.1.0",
            "true",
            "echo 'sudo: a password is required' >&2; exit 1",
        ] {
            assert_eq!(line(silent), None, "{silent}");
        }
        assert_eq!(
            older_helper(&["/nowhere/helper".to_string()], "0.152.0", HELPER_WAIT),
            None
        );
        assert_eq!(older_helper(&[], "0.152.0", HELPER_WAIT), None);
    }

    #[test]
    fn a_root_helper_that_never_answers_does_not_hold_up_the_start() {
        for script in ["sleep 20", "echo arca-fc-helper 0.1.0; sleep 20"] {
            let helper = ["sh", "-c", script, "helper"].map(str::to_string);
            let asked = std::time::Instant::now();
            assert_eq!(
                older_helper(&helper, "0.152.0", Duration::from_millis(200)),
                None,
                "{script}"
            );
            assert!(asked.elapsed() < Duration::from_secs(10), "{script}");
        }
    }

    #[test]
    fn removing_the_last_firecracker_pool_keeps_its_helper_until_cleanup_succeeds() {
        let dir =
            std::env::temp_dir().join(format!("arca-runners-retirement-{}", std::process::id()));
        fs::create_dir(&dir).expect("test directory");
        let helper = vec!["example-helper".to_string()];
        let configured = vec![("original".to_string(), helper.clone())];
        reconcile_firecracker(&dir, configured, |program, command| {
            assert_eq!(program, helper);
            assert_eq!(
                command,
                &Command::Reconcile {
                    pools: vec!["original".to_string()]
                }
            );
            Ok(())
        })
        .expect("remember helper");
        reconcile_firecracker(&dir, vec![], |program, command| {
            assert_eq!(program, helper);
            assert_eq!(command, &Command::Reconcile { pools: vec![] });
            Err(arca_runners::LaunchError("jail remains".to_string()))
        })
        .expect("keep trying on restart");
        let called = std::cell::Cell::new(false);
        reconcile_firecracker(&dir, vec![], |program, command| {
            called.set(true);
            assert_eq!(program, helper);
            assert_eq!(command, &Command::Reconcile { pools: vec![] });
            Ok(())
        })
        .expect("retired");
        assert!(called.get());
        reconcile_firecracker(&dir, vec![], |_, _| panic!("the helper was released"))
            .expect("nothing to retire");
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    async fn until(what: &str, mut check: impl FnMut() -> bool) {
        let start = Instant::now();
        while !check() {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_task_runs_each_pool_with_its_launcher_and_records_its_jobs() {
        let github = FakeGitHub::start(TOKEN).await.expect("fake GitHub");
        let access = Arc::new(
            RegistrationAccess::new(
                Http::new().expect("http"),
                github.api_url(),
                "https://github.com/acme",
                Secret::new(TOKEN),
            )
            .expect("access"),
        );
        let pool = |name: &str, label: &str| -> PoolConfig {
            serde_json::from_value(json!({
                "name": name,
                "binding": "acme-org",
                "url": "https://github.com/acme",
                "runnerGroupId": 3,
                "budget": { "cpu": 8, "memory": "32GiB" },
                "project": "arcak-runners",
                "image": "arca-runner-image-ubuntu24-20261111-370/image",
                "classes": [{ "labels": [label], "cpu": 4, "memory": "16GiB", "max": 2 }]
            }))
            .expect("a pool")
        };
        let dir = std::env::temp_dir().join(format!(
            "arca-runners-task-{}-{}",
            std::process::id(),
            arca_runners::time::now_ms()
        ));
        let launcher = Arc::new(FakeLauncher::new(github.clone()));
        let made = Arc::clone(&launcher);
        let board = SignInBoard::new();
        let running = start_pools(
            vec![pool("broken", "acme-other"), pool("acme", LABEL)],
            dir.join("runners"),
            access,
            board.clone(),
            "node-a",
            move |pool: &PoolConfig| {
                if pool.name == "broken" {
                    Err("no launcher for it".to_string())
                } else {
                    Ok(Arc::clone(&made))
                }
            },
        )
        .expect("the task starts");
        until("the session", || github.session_open(LABEL)).await;
        github.queue_job(JobSpec {
            name: "build".to_string(),
            repo: "omni".to_string(),
            labels: vec![LABEL.to_string()],
            seconds: 0.1,
            ..JobSpec::default()
        });
        until("the job", || github.finished().len() == 1).await;
        assert_eq!(github.finished()[0].result, "succeeded");
        let jobs = dir.join("runners/acme/jobs.jsonl");
        until("the job's record", || {
            std::fs::read_to_string(&jobs).is_ok_and(|text| text.contains("\"build\""))
        })
        .await;
        assert!(
            board
                .read()
                .get("acme")
                .is_some_and(|state| state.failing.is_none()),
            "the pool signed in"
        );
        // The pool whose launcher could not be made did not start, and did not stop the other.
        assert!(!dir.join("runners/broken").exists());
        assert!(running.stop(STOP_WAIT).await, "stopped in time");
        assert!(!github.session_open(LABEL), "its session is closed");
        assert!(launcher.live().is_empty(), "no machine is left");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn records_that_cannot_be_read_stop_the_pool_before_it_ends_anything() {
        let dir = CleanupDir::new("unread-records");
        let records = dir.0.join("runners");
        // A root helper that notes each command and lists two jails.
        let asked = dir.0.join("asked");
        let script = r#"echo "$@" >> "$0"
            case "$1" in list) echo '["example-0-0000000a","example-0-0000000b"]';; *) echo '{}';; esac"#;
        let mut pool = firecracker_pool();
        pool["firecracker"]["helper"] = json!(["sh", "-c", script, asked]);
        let pool: PoolConfig = serde_json::from_value(pool).expect("a pool");
        let folder = records.join("example/machines");
        fs::create_dir_all(records.join("example")).expect("the pool's folder");
        fs::write(&folder, "no folder").expect("a plain file");

        let why = firecracker_launcher(&pool, &records)
            .err()
            .expect("the pool does not start");
        assert!(why.contains("machine records"), "{why}");
        assert!(!asked.exists(), "the helper was asked nothing");

        // Records that can be read keep their jails, and the others are ended.
        fs::remove_file(&folder).expect("remove");
        Recorder::open(records.join("example"), 7)
            .expect("recorder")
            .save_machine(&arca_runners::record::MachineRecord {
                v: arca_runners::record::MACHINE_RECORD_V,
                name: "example-0-0000000a".to_string(),
                scale_set: "example".to_string(),
                cpu: 2,
                memory_mib: 2048,
                slot: 0,
                root: PathBuf::from("/srv/acme/example-0-0000000a/root"),
                created_ms: 1,
                runner_start_ms: 2,
                runner_id: 3,
                mint_id: 4,
                job: None,
            })
            .expect("a record");
        // The helper's empty answer to the next command ends the launcher's start, after the jails.
        assert!(firecracker_launcher(&pool, &records).is_err());
        let asked = fs::read_to_string(&asked).expect("the commands");
        let ended: Vec<&str> = asked
            .lines()
            .filter(|line| line.starts_with("end "))
            .collect();
        assert_eq!(ended, ["end example example-0-0000000b"], "{asked}");
    }

    #[tokio::test]
    async fn a_stop_gives_up_on_pools_that_do_not_end() {
        let (stop, asked) = tokio::sync::watch::channel(false);
        let (running, done) = tokio::sync::oneshot::channel::<()>();
        let pools = RunnerPools { stop, done };
        assert!(!pools.stop(Duration::from_millis(50)).await);
        assert!(*asked.borrow(), "they were told to stop");
        drop(running);
    }

    #[test]
    fn a_signer_refusal_a_person_must_act_on_is_a_signin_failure() {
        let reason = |refused| access_error(refused).signin();
        assert_eq!(
            reason(MintRefused::UnknownBinding),
            Some(SignInReason::NoCredential)
        );
        assert_eq!(
            reason(MintRefused::NotInstalled),
            Some(SignInReason::AppNotInstalled)
        );
        assert_eq!(
            reason(MintRefused::Revoked {
                why: "uninstalled".to_string()
            }),
            Some(SignInReason::AppNotInstalled)
        );
        assert_eq!(
            reason(MintRefused::Suspended {
                why: "suspended".to_string()
            }),
            Some(SignInReason::Forbidden)
        );
        let github = |status| MintRefused::GitHub {
            status,
            why: "no".to_string(),
            retry: false,
        };
        assert_eq!(
            reason(github(Some(401))),
            Some(SignInReason::BadCredentials)
        );
        assert_eq!(reason(github(Some(403))), Some(SignInReason::Forbidden));
        // GitHub's own trouble and a network failure keep the last sign-in state.
        assert_eq!(reason(github(Some(502))), None);
        assert_eq!(reason(github(None)), None);
        // A refusal of the request itself is the pool's settings, not its sign-in.
        assert_eq!(
            reason(MintRefused::ScaleSetOutsideGroup {
                scale_set: 1,
                scale_set_group: Some(2),
                group: Some(3),
            }),
            None
        );
        assert_eq!(
            reason(MintRefused::LabelsNotAllowed { allowed: vec![] }),
            None
        );
    }

    #[test]
    fn a_board_becomes_one_row_per_pool() {
        let board = SignInBoard::new();
        board.ok("a");
        board.failing("b", arca_runners::SignInReason::AppNotInstalled);
        let input = alert_input(Some(&board), 5);
        assert_eq!(input.at, 5);
        assert_eq!(input.value.len(), 2);
        assert_eq!(input.value[1].reason.as_deref(), Some("app-not-installed"));
        assert!(alert_input(None, 5).value.is_empty());
    }

    #[test]
    fn a_waiting_class_becomes_a_row_and_no_board_is_known_and_empty() {
        let now = 10 * arca_runners::queue::QUEUE_WAIT_MS;
        let none = Timed {
            at: now,
            value: Vec::new(),
        };
        assert_eq!(queue_input(None, now), none);
        let board = SignInBoard::new();
        assert_eq!(queue_input(Some(&board), now), none);
        // A clone is what a pool holds: what it puts on the board reaches the ticker's.
        board
            .clone()
            .queue()
            .waiting("acme", "small", "budget-cpu", 0, now);
        assert_eq!(
            queue_input(Some(&board), now).value,
            [RunnerQueueUse {
                pool: "acme".to_string(),
                class: "small".to_string(),
                limit: "budget-cpu".to_string(),
            }]
        );
    }
}
