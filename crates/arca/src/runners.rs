//! The runner pools as a kernel task: each pool of the node config's `runners` key runs on its own thread's runtime,
//! signs in with the kernel's GitHub signer (its binding names a signer connection), makes its machines with the Incus
//! launcher or the Firecracker one (its `launcher`), keeps its records under `<stateDir>/runners/<pool>/`, and puts its sign-in state on a board the alerts
//! read. `docs/RUNNERS.md` has the design.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use arca_alerts::eval::{RunnerSignInUse, Timed};
use arca_runners::firecracker::helper::{ExecHelper, Helper};
use arca_runners::firecracker::{FirecrackerLauncher, end_leftovers};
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

/// The node's running pools. [`RunnerPools::stop`], or dropping it, stops them: the kernel keeps it while it serves.
pub struct RunnerPools {
    stop: tokio::sync::watch::Sender<bool>,
    thread: std::thread::JoinHandle<()>,
}

impl RunnerPools {
    /// Stops the pools (each closes its sessions and destroys its machines) and waits for them.
    pub fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.thread.join();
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
    let socket = cfg.incus.socket.clone();
    let firecracker = firecracker_launchers(&runners.pools, |program: &[String]| {
        ExecHelper::new(program.to_vec())
            .map(|helper| Box::new(helper) as Box<dyn Helper>)
            .map_err(|error| error.to_string())
    });
    let (service_cidr, reserved) = (
        cfg.kernel.service_cidr.clone(),
        cfg.kernel.reserved_cidrs.clone(),
    );
    start_pools(
        runners.pools.clone(),
        cfg.state_dir.join("runners"),
        Arc::new(SignerAccess::new(signer)),
        board,
        owner,
        move |pool| {
            if pool.launcher == LauncherKind::Firecracker {
                return firecracker(pool)
                    .map(|launcher| Arc::new(AnyLauncher::Firecracker(launcher)));
            }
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
            incus_launcher(pool, &socket, &plan)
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
    let thread = std::thread::Builder::new()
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
            });
        })
        .map_err(|error| format!("the runner pools' thread could not start: {error}"))?;
    Ok(RunnerPools { stop: keep, thread })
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

/// What makes the launcher of each of the node's Firecracker pools, `pools` being all of the node's pools, and
/// `helper` what runs a pool's root helper from its command line ([`ExecHelper`] on a node, a fake in the tests).
///
/// Its first call, before it makes any launcher, ends every jail on the host ([`end_leftovers`]) through each of the
/// pools' helpers: the pools start one after another, so no pool's snapshot maker or job starts while a jail of an
/// earlier run, of any pool, still runs as one of its users. While one could not be ended, or the host's jails could not
/// all be listed, no Firecracker pool starts.
pub fn firecracker_launchers<H>(
    pools: &[PoolConfig],
    helper: H,
) -> impl Fn(&PoolConfig) -> Result<FirecrackerLauncher, String> + Send + 'static
where
    H: Fn(&[String]) -> Result<Box<dyn Helper>, String> + Send + 'static,
{
    // Each Firecracker pool's place among the node's: its jails' users are drawn from a range of its own.
    let index: BTreeMap<String, u32> = pools
        .iter()
        .filter(|pool| pool.launcher == LauncherKind::Firecracker)
        .zip(0u32..)
        .map(|(pool, index)| (pool.name.clone(), index))
        .collect();
    let names: Vec<String> = index.keys().cloned().collect();
    let programs: BTreeSet<Vec<String>> = pools
        .iter()
        .filter(|pool| pool.launcher == LauncherKind::Firecracker)
        .filter_map(|pool| pool.firecracker.as_ref())
        .map(|config| config.helper.clone())
        .collect();
    let swept: OnceLock<Result<(), String>> = OnceLock::new();
    move |pool| {
        swept
            .get_or_init(|| {
                for program in &programs {
                    let gone = end_leftovers(helper(program)?.as_ref(), &names)
                        .map_err(|error| error.to_string())?;
                    for pool in gone {
                        eprintln!(
                            "arca: runners: pool {pool} is gone from the config: its jails are ended and its network rules deleted"
                        );
                    }
                }
                Ok(())
            })
            .clone()?;
        let config = pool
            .firecracker
            .as_ref()
            .ok_or("the pool has no firecracker section")?;
        firecracker_launcher(
            pool,
            index.get(&pool.name).copied().unwrap_or(0),
            helper(&config.helper)?,
        )
    }
}

/// The Firecracker launcher of one pool: a microVM per job, restored from its class's snapshot, which the launcher
/// makes at this start when the store has none (a boot of the class's size, a minute or two).
fn firecracker_launcher(
    pool: &PoolConfig,
    index: u32,
    helper: Box<dyn Helper>,
) -> Result<FirecrackerLauncher, String> {
    let config = pool
        .firecracker
        .as_ref()
        .ok_or("the pool has no firecracker section")?;
    let classes: Vec<(u32, u64)> = pool
        .classes
        .iter()
        .map(|class| (class.cpu, class.memory))
        .collect();
    if index >= arca_runners::firecracker::helper::POOLS {
        return Err(format!(
            "a node runs at most {} Firecracker pools",
            arca_runners::firecracker::helper::POOLS
        ));
    }
    FirecrackerLauncher::new(helper, &pool.name, index, config, &classes)
        .map_err(|error| error.to_string())
}

/// Deletes the network ACL and the own bridge of every pool that is gone from the node's config (a pool's are made at
/// its start and reused at the next), and the own bridge of a pool that now names a network, logging each one. A node with no pool at all still runs it: its last pool may
/// just have gone.
pub fn remove_gone_pools(cfg: &NodeConfig) {
    let configured: Vec<&PoolConfig> = cfg
        .runners
        .iter()
        .flat_map(|runners| runners.pools.iter())
        .collect();
    let pools: Vec<&str> = configured.iter().map(|pool| pool.name.as_str()).collect();
    // A pool that names a network uses no bridge of its own: one left from before it named it is swept.
    let own: Vec<&str> = configured
        .iter()
        .filter(|pool| pool.network.is_none() && pool.launcher == LauncherKind::Incus)
        .map(|pool| pool.name.as_str())
        .collect();
    for line in arca_runners::incus::remove_gone_pools(&cfg.incus.socket, &pools, &own) {
        eprintln!("arca: runners: {line}");
    }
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
    use std::time::{Duration, Instant};

    const TOKEN: &str = "fake-installation-token";
    const LABEL: &str = "acme-4vcpu-ubuntu-2404";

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
        tokio::task::spawn_blocking(move || running.stop())
            .await
            .expect("stopped");
        assert!(!github.session_open(LABEL), "its session is closed");
        assert!(launcher.live().is_empty(), "no machine is left");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn every_jail_left_on_the_host_ends_before_any_firecracker_pool_starts() {
        use arca_runners::firecracker::fake::FakeHelper;
        use arca_runners::firecracker::helper::{Command, Subnet};
        let dir = std::path::PathBuf::from("/tmp").join(format!(
            "afr-{}-{}",
            std::process::id(),
            arca_runners::time::now_ms()
        ));
        let helper = FakeHelper::new(&dir);
        // Left by the run before: alpha was the first Firecracker pool then, and gamma is gone from the config now.
        for (pool, name) in [("alpha", "alpha-0-00000b01"), ("gamma", "gamma-0-00000b02")] {
            helper
                .run(&Command::JailBoot {
                    pool: pool.to_string(),
                    name: name.to_string(),
                    key: "0123456789abcdef".to_string(),
                    kernel: "vmlinux".to_string(),
                    rootfs: "rootfs.ext4".to_string(),
                    subnet: Subnet::parse("10.217.0.0/24").expect("subnet"),
                    slot: 0,
                    users: 0,
                })
                .expect("a jail left");
        }
        let pool = |name: &str, subnet: &str| -> PoolConfig {
            serde_json::from_value(json!({
                "name": name,
                "binding": "acme-org",
                "launcher": "firecracker",
                "budget": { "cpu": 8, "memory": "32GiB" },
                "firecracker": {
                    "kernel": "vmlinux-6.18.65",
                    "rootfs": "rootfs-ubuntu24.ext4",
                    "subnet": subnet,
                    "dns": ["192.0.2.53"],
                },
                "classes": [{ "labels": [LABEL], "cpu": 2, "memory": "4GiB", "max": 2 }]
            }))
            .expect("a pool")
        };
        // beta now comes first: it has alpha's old index, so its users are the ones alpha's jail still runs as.
        let pools = vec![
            pool("beta", "10.218.0.0/24"),
            pool("alpha", "10.217.0.0/24"),
        ];
        let made = helper.clone();
        let launchers = firecracker_launchers(&pools, move |_: &[String]| {
            Ok(Box::new(made.clone()) as Box<dyn Helper>)
        });
        let beta = launchers(&pools[0]).expect("beta's launcher");
        let commands = helper.commands();
        let started = commands
            .iter()
            .position(|command| matches!(command, Command::NetUp { .. }))
            .expect("beta's network");
        let before = &commands[..started];
        for left in ["alpha-0-00000b01", "gamma-0-00000b02"] {
            assert!(
                before
                    .iter()
                    .any(|command| matches!(command, Command::End { name, .. } if name == left)),
                "{left} is ended before any pool starts"
            );
        }
        assert!(
            before
                .iter()
                .any(|command| matches!(command, Command::NetDown { pool } if pool == "gamma")),
            "the removed pool's rules are deleted"
        );
        let alpha = launchers(&pools[1]).expect("alpha's launcher");
        let sweeps = helper
            .commands()
            .iter()
            .filter(|command| matches!(command, Command::Pools))
            .count();
        assert_eq!(sweeps, 1, "the host is swept once, at the first pool");
        drop((beta, alpha));
        let _ = std::fs::remove_dir_all(dir);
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
}
