//! Node-local Fractal-CX sessions backed by Firecracker and the lifecycle journal.

pub mod firecracker;
pub mod handle;
pub mod http;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arca_fc_agent::{CxNetwork, CxPolicy, CxStart, Request, cx_secret_name};
use arca_kernel::identity::{NodeId, NodeKey};
use arca_mvm_engine::LaunchError;
use arca_mvm_engine::drain::{DrainRouter, SERVICE_DRAIN_TIMEOUT};
use arca_mvm_engine::journal::{FileJournalStore, InstanceState, Journal, JournalRecord};
use arca_mvm_engine::pool::{AdmissionRequest, PoolAdmission, PoolBudget};
use arca_mvm_engine::reconcile::ReconcileSchedule;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use firecracker::Firecracker;
use http::{Events, Lifecycle, LifecycleState};

const SPAWN_SCHEMA: &str = "alex.fractal_cx.spawn.v1";
const MAX_TTL_S: u64 = 86_400;
pub const DAEMON_TOKEN_SECRET: &str = "ALEX_DAEMON_TOKEN";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    #[serde(rename = "cx", alias = "Cx")]
    Cx,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub vcpus: u32,
    pub mem_mib: u32,
    pub scratch_mib: u32,
    pub idle_ttl_s: u64,
    pub max_ttl_s: u64,
}

fn spawn_schema() -> String {
    SPAWN_SCHEMA.into()
}

fn cx_role() -> Role {
    Role::Cx
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnRequest {
    #[serde(default = "spawn_schema")]
    pub schema: String,
    pub tenant_id: String,
    pub pool: Option<String>,
    #[serde(default = "cx_role")]
    pub role: Role,
    pub person_key_hmac: String,
    pub session_id: String,
    pub idempotency_key: String,
    pub rootfs_ref: String,
    pub gen_id: String,
    pub gen_sha256: String,
    pub resources: Resources,
    #[serde(default)]
    pub network_policy: CxNetwork,
    #[serde(default)]
    pub secret_names: Vec<String>,
}

impl SpawnRequest {
    pub fn validate(&self) -> Result<(), Error> {
        let r = self.resources;
        let key_ok = self
            .person_key_hmac
            .strip_prefix("hmac:")
            .is_some_and(|key| (32..=128).contains(&key.len()) && lower_hex(key));
        let short = |text: &str| !text.trim().is_empty() && text.len() <= 256;
        let names: BTreeSet<_> = self.secret_names.iter().collect();
        if self.schema != SPAWN_SCHEMA
            || !label(&self.tenant_id)
            || !key_ok
            || !short(&self.session_id)
            || !short(&self.idempotency_key)
            || !pinned_ref(&self.rootfs_ref)
            || !generation(&self.gen_id)
            || !sha256_ref(&self.gen_sha256)
            || r.vcpus == 0
            || r.mem_mib < 64
            || r.scratch_mib == 0
            || r.idle_ttl_s == 0
            || r.idle_ttl_s > r.max_ttl_s
            || r.max_ttl_s > MAX_TTL_S
            || names.len() != self.secret_names.len()
            || names.len() > 64
            || !names
                .iter()
                .all(|name| cx_secret_name(name) && name.as_str() != DAEMON_TOKEN_SECRET)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

pub(crate) fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn sha256_ref(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && lower_hex(hex))
}

pub(crate) fn pinned_ref(s: &str) -> bool {
    // A catalog ID may also be pinned by the approved class mapping.
    s.len() <= 512
        && (label(s)
            || s.rsplit_once('@').is_some_and(|(name, hash)| {
                !name.is_empty()
                    && !name
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                    && sha256_ref(hash)
            }))
}

pub(crate) fn generation(s: &str) -> bool {
    s.strip_prefix("gen-").is_some_and(|digits| {
        (4..=32).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

#[derive(Clone, Serialize)]
pub struct SpawnResponse {
    pub vm_id: String,
    pub boot_id: String,
    pub handle: String,
    pub session_handle: String,
    pub node_id: NodeId,
    pub pool: String,
    pub state: &'static str,
    pub expires_at_ms: u64,
    pub expires_at: String,
    pub endpoint: String,
    pub daemon_token: String,
    pub boot_ms: u64,
}

#[derive(Serialize)]
pub struct TouchResponse {
    pub vm_id: String,
    pub expires_at: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Budget {
    pub max_instances: u32,
    pub max_cpu: u32,
    pub max_memory_mib: u64,
    pub idle_ttl_seconds: u64,
    pub max_lifetime_seconds: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolStatus {
    pub pool: String,
    pub budget: Budget,
    pub live_slots: u32,
    pub instances: usize,
    pub slots: usize,
    pub cpu_milli: u64,
    pub memory_mib: u64,
}

/// Read-only capacity for the fleet publisher.
pub struct FleetPool {
    pub status: PoolStatus,
    pub classes: Vec<FleetClass>,
}

pub struct FleetClass {
    pub key: arca_mvm_engine::class::ClassKey,
    pub image: String,
    pub cpus: u32,
    pub ram_mib: u32,
    pub running: u64,
}

impl Budget {
    pub fn valid(self) -> bool {
        (self.max_instances == 0 || (self.max_cpu > 0 && self.max_memory_mib > 0))
            && self.idle_ttl_seconds > 0
            && self.idle_ttl_seconds <= self.max_lifetime_seconds
            && self.max_lifetime_seconds <= MAX_TTL_S
    }

    fn admission(self, backend: &Firecracker) -> Result<PoolAdmission, LaunchError> {
        if !self.valid() {
            return Err(LaunchError("invalid CX pool budget".into()));
        }
        PoolAdmission::new(
            &backend.pool,
            PoolBudget {
                max_instances: self.max_instances,
                max_cpu: u64::from(self.max_cpu) * 1000,
                max_memory_mib: self.max_memory_mib,
                idle_ttl_s: self.idle_ttl_seconds,
                max_lifetime_s: self.max_lifetime_seconds,
                max_slots: backend.live_slots,
            },
            backend.subnet,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Forbidden,
    Capacity,
    InProgress,
    SessionLost,
    Unavailable,
}

pub type SecretSource =
    dyn Fn(&str, &[String]) -> Result<BTreeMap<String, String>, LaunchError> + Send + Sync;

struct Session {
    response: SpawnResponse,
    generation: u64,
    key: [u8; 32],
    spec: [u8; 32],
    root: PathBuf,
    max_exp_ms: u64,
    max_deadline: Instant,
    idle_deadline: Instant,
    idle_limit_s: u64,
    ram_mib: u32,
    published: bool,
}

impl Session {
    fn expired(&self, now_ms: u64, instant: Instant) -> bool {
        self.response.expires_at_ms <= now_ms || self.idle_deadline <= instant
    }
}

struct PoolState {
    journal: Journal<FileJournalStore>,
    sessions: BTreeMap<String, Session>,
    requests: BTreeMap<[u8; 32], String>,
    starting: BTreeSet<[u8; 32]>,
    budget: Budget,
    admission: PoolAdmission,
    reconcile: ReconcileSchedule,
}

struct Pool {
    backend: Firecracker,
    state: Mutex<PoolState>,
    events: Arc<Events>,
    reaping: Arc<AtomicBool>,
}

pub struct Manager {
    cluster: String,
    key: NodeKey,
    peers: BTreeMap<NodeId, [u8; 32]>,
    pools: BTreeMap<String, Arc<Pool>>,
    secrets: Arc<SecretSource>,
    drain: Option<Arc<dyn DrainRouter + Send + Sync>>,
    events: Arc<Events>,
}

impl Manager {
    pub fn open(
        state_dir: &Path,
        cluster: String,
        key: NodeKey,
        peers: Vec<[u8; 32]>,
        backends: Vec<(Firecracker, Budget)>,
        secrets: Arc<SecretSource>,
    ) -> Result<Self, LaunchError> {
        if !label(&cluster) || backends.is_empty() {
            return Err(LaunchError(
                "CX requires a cluster ID and at least one pool".into(),
            ));
        }
        let mut pools = BTreeMap::new();
        let events = Arc::new(Events::new());
        for (backend, default_budget) in backends {
            let name = &backend.pool;
            if pools.contains_key(name) {
                return Err(LaunchError("duplicate CX pool".into()));
            }
            let dir = state_dir.join(name);
            std::fs::create_dir_all(dir.join("journal")).map_err(io_error)?;
            let budget = match std::fs::read(dir.join("budget.json")) {
                Ok(bytes) => {
                    serde_json::from_slice(&bytes).map_err(|e| LaunchError(e.to_string()))?
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => default_budget,
                Err(e) => return Err(io_error(e)),
            };
            let admission = budget.admission(&backend)?;
            let store = FileJournalStore::open(dir.join("journal")).map_err(io_error)?;
            let mut journal = Journal::open(store)?;
            // Session routing state and daemon tokens are ephemeral. Sweep reservations and
            // orphan build jails before opening the pool after a restart.
            let active = journal
                .active_records()
                .map(|record| record.generation)
                .collect::<Vec<_>>();
            for generation in active {
                journal.destroy(generation, |record| backend.end(&record.jail))?;
            }
            arca_mvm_engine::reconcile::reconcile(
                &mut journal,
                &[],
                backend.helper.as_ref(),
                &admission,
            )?;
            backend.net_up()?;
            pools.insert(
                name.clone(),
                Arc::new(Pool {
                    backend,
                    events: events.clone(),
                    reaping: Arc::new(AtomicBool::new(false)),
                    state: Mutex::new(PoolState {
                        journal,
                        admission,
                        budget,
                        sessions: BTreeMap::new(),
                        requests: BTreeMap::new(),
                        starting: BTreeSet::new(),
                        reconcile: ReconcileSchedule::default(),
                    }),
                }),
            );
        }
        Ok(Self {
            cluster,
            key,
            peers: peers
                .into_iter()
                .map(|key| (NodeId::of_public(&key), key))
                .collect(),
            pools,
            secrets,
            drain: None,
            events,
        })
    }

    pub fn with_drain_router(mut self, router: Arc<dyn DrainRouter + Send + Sync>) -> Self {
        self.drain = Some(router);
        self
    }

    pub fn set_budget(
        &self,
        state_dir: &Path,
        name: &str,
        budget: Budget,
    ) -> Result<PoolStatus, Error> {
        let pool = self.pools.get(name).ok_or(Error::Invalid)?;
        let admission = budget
            .admission(&pool.backend)
            .map_err(|_| Error::Invalid)?;
        let mut state = lock(&pool.state);
        write_budget(&state_dir.join(name), budget).map_err(|_| Error::Unavailable)?;
        state.budget = budget;
        state.admission = admission;
        Ok(pool.status(&state))
    }

    pub fn status(&self, tenant: Option<&str>, name: &str) -> Result<PoolStatus, Error> {
        let pool = self.pool_for(tenant, name)?;
        Ok(pool.status(&lock(&pool.state)))
    }

    /// Read the available pool journals and snapshot caches without waiting on a guest operation.
    pub fn fleet_pools(&self) -> Vec<FleetPool> {
        self.pools
            .values()
            .filter_map(|pool| {
                let state = pool.state.try_lock().ok()?;
                let mut classes = pool.backend.fleet_classes();
                for row in &mut classes {
                    row.running = state
                        .journal
                        .active_records()
                        .filter(|entry| {
                            entry.class_key == row.key && entry.state == InstanceState::Running
                        })
                        .count() as u64;
                }
                Some(FleetPool {
                    status: pool.status(&state),
                    classes,
                })
            })
            .collect()
    }

    fn pool_for(&self, tenant: Option<&str>, name: &str) -> Result<&Arc<Pool>, Error> {
        self.pools
            .get(name)
            .filter(|pool| tenant.is_none_or(|tenant| pool.backend.config.tenant == tenant))
            .ok_or(Error::Forbidden)
    }

    fn select_pool(&self, request: &SpawnRequest) -> Result<&Arc<Pool>, Error> {
        let tenant = Some(request.tenant_id.as_str());
        if let Some(name) = &request.pool {
            return self.pool_for(tenant, name);
        }
        let mut matching = self
            .pools
            .values()
            .filter(|pool| pool.backend.config.tenant == request.tenant_id);
        let selected = matching.next().ok_or(Error::Forbidden)?;
        if matching.next().is_some() {
            return Err(Error::Invalid);
        }
        Ok(selected)
    }

    pub async fn spawn(self: &Arc<Self>, request: SpawnRequest) -> Result<SpawnResponse, Error> {
        let manager = Arc::clone(self);
        let (sender, receiver) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let result = manager.start(request, || sender.is_closed());
            // If delivery loses the race with cancellation, dropping Started schedules cleanup.
            let _ = sender.send(result);
        });
        let started = receiver.await.map_err(|_| Error::Unavailable)??;
        started.publish()
    }

    /// Used by synchronous tool handlers already running on the blocking executor.
    pub fn spawn_blocking(&self, request: SpawnRequest) -> Result<SpawnResponse, Error> {
        self.start(request, || false)?.publish()
    }

    fn start(&self, request: SpawnRequest, cancelled: impl Fn() -> bool) -> Result<Started, Error> {
        request.validate()?;
        let pool = self.select_pool(&request)?.clone();
        let index = pool.backend.catalog_index(&request).ok_or(Error::Invalid)?;
        let spec = Sha256::digest(serde_json::to_vec(&request).map_err(|_| Error::Invalid)?).into();
        let key: [u8; 32] = Sha256::digest(request.idempotency_key.as_bytes()).into();
        {
            let mut state = lock(&pool.state);
            if let Some(id) = state.requests.get(&key) {
                let session = &state.sessions[id];
                if session.spec != spec {
                    return Err(Error::Invalid);
                }
                ensure_live(&state, session, now_ms())?;
                return Ok(Started::Existing(Box::new(session.response.clone())));
            }
            if !state.starting.insert(key) {
                return Err(Error::InProgress);
            }
        }
        let _starting = StartClaim { pool: &pool, key };
        let class = pool
            .backend
            .class(index, &cancelled)
            .map_err(|error| launch_failed("prepare class", error))?;
        if cancelled() {
            return Err(Error::Unavailable);
        }
        let id = format!("cx-{}", random_hex::<16>()?);
        let jail = format!("{}-{id}", pool.backend.pool);
        let r = request.resources;
        let (record, budget) = {
            let mut state = lock(&pool.state);
            let PoolState {
                journal,
                admission,
                budget,
                ..
            } = &mut *state;
            let generation = admission
                .admit(
                    journal,
                    AdmissionRequest {
                        instance_id: id.clone(),
                        class_key: class.key,
                        jail,
                        cpu_milli: r.vcpus * 1000,
                        memory_mib: u64::from(r.mem_mib),
                        volume: None,
                    },
                )
                .map_err(|_| Error::Capacity)?;
            (
                journal
                    .get(generation)
                    .expect("reservation just recorded")
                    .clone(),
                *budget,
            )
        };
        let generation = record.generation;
        let slot = record.slot.expect("CX always reserves a slot");
        let begun = now_ms();
        let boot = Instant::now();
        let pending = Pending {
            pool: pool.clone(),
            generation,
            id: id.clone(),
            armed: true,
        };
        let finish = (|| {
            let created = pool.step(generation, InstanceState::Creating, &cancelled)?;
            let root = pool
                .backend
                .create(&created.jail, index, &class, slot)
                .map_err(|error| launch_failed("create restore jail", error))?;
            pool.step(generation, InstanceState::Restoring, &cancelled)?;
            pool.backend
                .restore(&root, slot)
                .map_err(|error| launch_failed("load snapshot", error))?;
            pool.step(generation, InstanceState::Identifying, &cancelled)?;
            pool.backend
                .identify(&root, &id, slot)
                .map_err(|error| launch_failed("identify guest", error))?;
            if cancelled() {
                return Err(Error::Unavailable);
            }
            let mut secrets = (self.secrets)(&request.tenant_id, &request.secret_names)
                .map_err(|error| launch_failed("resolve secrets", error))?;
            if secrets.len() != request.secret_names.len()
                || !request
                    .secret_names
                    .iter()
                    .all(|name| secrets.contains_key(name))
            {
                return Err(Error::Unavailable);
            }
            let daemon_token = URL_SAFE_NO_PAD.encode(random::<32>()?);
            secrets.insert(DAEMON_TOKEN_SECRET.into(), daemon_token.clone());
            let start = Request::CxStart(CxStart {
                policy: CxPolicy {
                    network: request.network_policy,
                    scratch_mib: r.scratch_mib,
                },
                secrets,
            });
            pool.backend
                .agent(&root, &start)
                .map_err(|error| launch_failed("start guest", error))?;
            if !pool.backend.ready(&root, slot, &cancelled) {
                return Err(Error::Unavailable);
            }
            let now = now_ms();
            let idle_limit_s = r.idle_ttl_s.min(budget.idle_ttl_seconds);
            let lifetime = Duration::from_secs(r.max_ttl_s.min(budget.max_lifetime_seconds));
            let max_exp_ms = begun + millis(lifetime);
            let max_deadline = boot + lifetime;
            let ready = Instant::now();
            if max_exp_ms <= now || max_deadline <= ready {
                return Err(Error::SessionLost);
            }
            let idle_deadline = (ready + Duration::from_secs(idle_limit_s)).min(max_deadline);
            let expires_at_ms = (now + millis(idle_deadline - ready)).min(max_exp_ms);
            let handle = handle::issue(
                &handle::Payload {
                    cluster_id: self.cluster.clone(),
                    node_id: self.key.id(),
                    pool: pool.backend.pool.clone(),
                    instance_id: id.clone(),
                    tenant: request.tenant_id,
                    exp_ms: max_exp_ms,
                },
                &self.key,
            )
            .map_err(|_| Error::Unavailable)?;
            let response = SpawnResponse {
                vm_id: id.clone(),
                boot_id: id.clone(),
                session_handle: handle.clone(),
                handle,
                node_id: self.key.id(),
                pool: pool.backend.pool.clone(),
                state: "ready",
                expires_at_ms,
                expires_at: timestamp(expires_at_ms),
                endpoint: format!("http://{}", pool.backend.endpoint(slot)),
                daemon_token,
                boot_ms: millis(boot.elapsed()),
            };
            let mut state = lock(&pool.state);
            state
                .journal
                .advance(generation, InstanceState::Running, |_| Ok(()))
                .map_err(|_| Error::Unavailable)?;
            state
                .journal
                .touch(generation, now / 1000)
                .map_err(|_| Error::Unavailable)?;
            state.requests.insert(key, id.clone());
            state.sessions.insert(
                id,
                Session {
                    response,
                    generation,
                    key,
                    spec,
                    root,
                    max_exp_ms,
                    max_deadline,
                    idle_deadline,
                    idle_limit_s,
                    ram_mib: r.mem_mib,
                    published: false,
                },
            );
            Ok(())
        })();
        match finish {
            Ok(()) => Ok(Started::New(pending)),
            Err(error) => {
                pending.destroy();
                Err(error)
            }
        }
    }

    fn route(
        &self,
        vm_id: &str,
        handle: &str,
        tenant: Option<&str>,
        now: u64,
    ) -> Result<&Arc<Pool>, Error> {
        let payload = handle::validate(handle, now, |node| {
            if node == self.key.id() {
                Some(self.key.public())
            } else {
                self.peers.get(&node).copied()
            }
        })
        .map_err(|err| match err {
            handle::HandleError::Expired => Error::SessionLost,
            _ => Error::Forbidden,
        })?;
        if payload.cluster_id != self.cluster
            || payload.instance_id != vm_id
            || tenant.is_some_and(|tenant| payload.tenant != tenant)
        {
            return Err(Error::Forbidden);
        }
        if payload.node_id != self.key.id() {
            return Err(Error::SessionLost);
        }
        self.pool_for(Some(&payload.tenant), &payload.pool)
            .map_err(|_| Error::SessionLost)
    }

    pub fn touch(
        &self,
        vm_id: &str,
        handle: &str,
        tenant: Option<&str>,
        idle_ttl_s: u64,
    ) -> Result<TouchResponse, Error> {
        if idle_ttl_s == 0 || idle_ttl_s > MAX_TTL_S {
            return Err(Error::Invalid);
        }
        let pool = self.route(vm_id, handle, tenant, now_ms())?;
        let root = {
            let state = lock(&pool.state);
            let session = state.sessions.get(vm_id).ok_or(Error::SessionLost)?;
            ensure_live(&state, session, now_ms())?;
            session.root.clone()
        };
        if !pool.backend.healthy(&root) {
            return Err(Error::SessionLost);
        }
        let mut state = lock(&pool.state);
        let now = now_ms();
        let session = state.sessions.get(vm_id).ok_or(Error::SessionLost)?;
        ensure_live(&state, session, now)?;
        let generation = session.generation;
        let requested = idle_ttl_s.min(session.idle_limit_s);
        let instant = Instant::now();
        let idle_deadline = session
            .idle_deadline
            .max(instant + Duration::from_secs(requested))
            .min(session.max_deadline);
        let expires_at_ms = (now + millis(idle_deadline.saturating_duration_since(instant)))
            .min(session.max_exp_ms);
        let expires_at = timestamp(expires_at_ms);
        state
            .journal
            .touch(generation, now / 1000)
            .map_err(|_| Error::SessionLost)?;
        let session = state
            .sessions
            .get_mut(vm_id)
            .expect("session unchanged under lock");
        session.idle_deadline = idle_deadline;
        session.response.expires_at_ms = expires_at_ms;
        session.response.expires_at.clone_from(&expires_at);
        Ok(TouchResponse {
            vm_id: vm_id.into(),
            expires_at_ms,
            expires_at,
        })
    }

    pub fn close(
        &self,
        vm_id: &str,
        handle: Option<&str>,
        tenant: Option<&str>,
        owner: bool,
    ) -> Result<(), Error> {
        let pool = if let Some(handle) = handle {
            self.route(vm_id, handle, tenant, now_ms())?
        } else if owner {
            self.pools
                .values()
                .find(|pool| {
                    tenant.is_none_or(|tenant| tenant == pool.backend.config.tenant)
                        && lock(&pool.state)
                            .sessions
                            .get(vm_id)
                            .is_some_and(|s| s.published)
                })
                .ok_or(Error::SessionLost)?
        } else {
            return Err(Error::Forbidden);
        };
        let generation = lock(&pool.state)
            .sessions
            .get(vm_id)
            .filter(|s| s.published)
            .map(|session| session.generation)
            .ok_or(Error::SessionLost)?;
        pool.drain(generation, self.drain.as_deref())
    }

    pub fn maintain(self: &Arc<Self>) {
        for pool in self.pools.values() {
            let pool = Arc::downgrade(pool);
            let router = self.drain.clone();
            tokio::spawn(async move {
                let mut ticking = tokio::time::interval(Duration::from_millis(50));
                ticking.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut next_reap = Instant::now();
                loop {
                    ticking.tick().await;
                    let Some(pool) = pool.upgrade() else { break };
                    pool.events.publish();
                    if Instant::now() >= next_reap {
                        next_reap = Instant::now() + Duration::from_secs(1);
                        let router = router.clone();
                        let reaping = pool.reaping.clone();
                        drop(schedule_reap(&reaping, move || pool.reap(router)));
                    }
                }
            });
        }
    }
}

fn schedule_reap(
    reaping: &Arc<AtomicBool>,
    reap: impl FnOnce() + Send + 'static,
) -> Option<tokio::task::JoinHandle<()>> {
    reaping
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()?;
    let guard = ReapGuard(reaping.clone());
    Some(tokio::task::spawn_blocking(move || {
        let _guard = guard;
        reap();
    }))
}

struct ReapGuard(Arc<AtomicBool>);

impl Drop for ReapGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Pool {
    fn status(&self, state: &PoolState) -> PoolStatus {
        let usage = state.admission.usage(&state.journal);
        PoolStatus {
            pool: self.backend.pool.clone(),
            budget: state.budget,
            live_slots: self.backend.live_slots,
            instances: usage.instances,
            slots: usage.slots,
            cpu_milli: usage.cpu_milli,
            memory_mib: usage.memory_mib,
        }
    }

    fn step(
        &self,
        generation: u64,
        step: InstanceState,
        cancelled: impl Fn() -> bool,
    ) -> Result<JournalRecord, Error> {
        if cancelled() {
            return Err(Error::Unavailable);
        }
        lock(&self.state)
            .journal
            .begin_step(generation, step)
            .map_err(|_| Error::Unavailable)
    }

    fn destroy(&self, generation: u64, id: &str) -> Result<(), Error> {
        let mut state = lock(&self.state);
        state
            .journal
            .destroy(generation, |record| self.backend.end(&record.jail))
            .map_err(|_| Error::Unavailable)?;
        self.forget(&mut state, id);
        Ok(())
    }

    fn drain(
        &self,
        generation: u64,
        router: Option<&(dyn DrainRouter + Send + Sync)>,
    ) -> Result<(), Error> {
        let (record, root) = {
            let mut state = lock(&self.state);
            let journal = &mut state.journal;
            let record = journal.get(generation).ok_or(Error::SessionLost)?.clone();
            if journal.is_in_flight(generation) {
                return Err(Error::InProgress);
            }
            if record.state == InstanceState::Destroying {
                drop(state);
                return self.destroy(generation, &record.instance_id);
            }
            let record = journal
                .begin_step(generation, InstanceState::Draining)
                .map_err(|_| Error::SessionLost)?;
            let session = &state.sessions[&record.instance_id];
            self.events
                .push(lifecycle(session, LifecycleState::Draining, &self.backend));
            (record, session.root.clone())
        };
        // Keep the drain intent in flight while the router waits. The state lock
        // is free for admission, touch and cleanup of other generations.
        if let Some(router) = router {
            let until = Instant::now() + SERVICE_DRAIN_TIMEOUT;
            if router.set_weight(&record, 0).is_ok() {
                while Instant::now() < until
                    && router
                        .active_streams(&record)
                        .is_ok_and(|streams| streams > 0)
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        let _ = self.backend.agent(&root, &Request::CxStop {});
        self.destroy(generation, &record.instance_id)
    }

    fn reconcile(&self) {
        // A class build owns one of the reserved slots until it ends. An
        // inventory sweep during its boot would mistake that jail for an orphan.
        let Ok(_building) = self.backend.building.try_lock() else {
            return;
        };
        let mut state = lock(&self.state);
        let PoolState {
            journal,
            admission,
            reconcile,
            ..
        } = &mut *state;
        if reconcile
            .tick(
                Instant::now(),
                journal,
                || Ok(Vec::new()),
                self.backend.helper.as_ref(),
                admission,
            )
            .is_ok_and(|result| result.is_none())
        {
            return;
        }
        let gone = state
            .sessions
            .iter()
            .filter(|(_, session)| {
                state
                    .journal
                    .get(session.generation)
                    .is_none_or(|record| record.state == InstanceState::Gone)
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in gone {
            self.forget(&mut state, &id);
        }
    }

    fn forget(&self, state: &mut PoolState, id: &str) {
        if let Some(session) = state.sessions.remove(id) {
            state.requests.remove(&session.key);
            if session.published {
                self.events.push(lifecycle(
                    &session,
                    LifecycleState::Destroyed,
                    &self.backend,
                ));
            }
        }
    }

    fn reap(&self, router: Option<Arc<dyn DrainRouter + Send + Sync>>) {
        self.reconcile();
        let (expired, failed) = {
            let state = lock(&self.state);
            let now = now_ms();
            let instant = Instant::now();
            let expired = state
                .sessions
                .values()
                .filter(|session| {
                    session.published
                        && session.expired(now, instant)
                        && state
                            .journal
                            .get(session.generation)
                            .is_some_and(|record| record.state == InstanceState::Running)
                })
                .map(|session| session.generation)
                .collect::<Vec<_>>();
            let failed = state
                .journal
                .active_records()
                .filter(|record| record.state == InstanceState::Destroying)
                .map(|record| (record.generation, record.instance_id.clone()))
                .collect::<Vec<_>>();
            (expired, failed)
        };
        for (generation, id) in failed {
            let _ = self.destroy(generation, &id);
        }
        // Keep the tick in flight through all helper calls, including expired drains.
        for generation in expired {
            let _ = self.drain(generation, router.as_deref());
        }
    }
}

fn lifecycle(session: &Session, state: LifecycleState, backend: &Firecracker) -> Lifecycle {
    Lifecycle {
        node_id: session.response.node_id,
        pool: backend.pool.clone(),
        instance_id: session.response.vm_id.clone(),
        state,
        boot_ms: session.response.boot_ms,
        ram_mib: session.ram_mib,
        at_ms: now_ms(),
    }
}

fn ensure_live(state: &PoolState, session: &Session, now: u64) -> Result<(), Error> {
    if !session.published {
        return Err(Error::InProgress);
    }
    if session.expired(now, Instant::now())
        || !state
            .journal
            .get(session.generation)
            .is_some_and(|record| record.state == InstanceState::Running)
    {
        return Err(Error::SessionLost);
    }
    Ok(())
}

struct StartClaim<'a> {
    pool: &'a Pool,
    key: [u8; 32],
}
impl Drop for StartClaim<'_> {
    fn drop(&mut self) {
        lock(&self.pool.state).starting.remove(&self.key);
    }
}

enum Started {
    Existing(Box<SpawnResponse>),
    New(Pending),
}
impl Started {
    fn publish(self) -> Result<SpawnResponse, Error> {
        match self {
            Self::Existing(response) => Ok(*response),
            Self::New(mut pending) => {
                let mut state = lock(&pending.pool.state);
                let session = state
                    .sessions
                    .get_mut(&pending.id)
                    .ok_or(Error::SessionLost)?;
                session.published = true;
                pending.pool.events.push(lifecycle(
                    session,
                    LifecycleState::Running,
                    &pending.pool.backend,
                ));
                pending.armed = false;
                Ok(session.response.clone())
            }
        }
    }
}

struct Pending {
    pool: Arc<Pool>,
    generation: u64,
    id: String,
    armed: bool,
}

impl Pending {
    fn destroy(mut self) {
        self.armed = false;
        let _ = self.pool.destroy(self.generation, &self.id);
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        if self.armed {
            let pool = self.pool.clone();
            let generation = self.generation;
            let id = self.id.clone();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn_blocking(move || {
                    let _ = pool.destroy(generation, &id);
                });
            } else {
                let _ = pool.destroy(generation, &id);
            }
        }
    }
}

fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn launch_failed(stage: &str, error: LaunchError) -> Error {
    // Helper stderr and guest responses can contain paths or request data.
    let cause = match error.0.as_str() {
        "CX spawn cancelled" => return Error::Unavailable,
        "CX class snapshot missing" => "class snapshot missing",
        "invalid class key reply" | "invalid class digest reply" => "invalid class key reply",
        "restored CX supervisor did not become ready" => "guest supervisor timed out",
        "CX guest exchange failed" => "guest exchange failed",
        "CX secret is not configured" => "secret is not configured",
        "could not open CX secret" => "secret file could not be opened",
        "could not read CX secret"
        | "CX secret must be a private regular file"
        | "CX secret exceeds its size limit" => "secret file failed validation or read",
        message if message.starts_with("the root helper") => "root helper failed",
        message if message.starts_with("Firecracker") => "Firecracker API failed",
        _ => "backend error",
    };
    eprintln!("arca-cx: {stage}: {cause}");
    Error::Unavailable
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Unavailable)?;
    Ok(bytes)
}
fn random_hex<const N: usize>() -> Result<String, Error> {
    Ok(random::<N>()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, millis)
}
fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}
fn timestamp(ms: u64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms as i64)
        .expect("bounded lease date")
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}
fn io_error(error: std::io::Error) -> LaunchError {
    LaunchError(error.to_string())
}
fn write_budget(dir: &Path, budget: Budget) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let part = dir.join("budget.part");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&part)?;
    serde_json::to_writer(&mut file, &budget)?;
    file.flush()?;
    file.sync_all()?;
    std::fs::rename(part, dir.join("budget.json"))?;
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    #[tokio::test]
    async fn a_blocked_reap_skips_the_next_tick_and_releases_its_guard() {
        let reaping = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let (entered, in_helper) = tokio::sync::oneshot::channel();
        let (release, blocked) = mpsc::channel();
        let observed = calls.clone();
        let first = schedule_reap(&reaping, move || {
            observed.fetch_add(1, Ordering::Relaxed);
            entered.send(()).unwrap();
            blocked.recv_timeout(Duration::from_secs(3)).unwrap();
        })
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), in_helper)
            .await
            .unwrap()
            .unwrap();

        let observed = calls.clone();
        assert!(
            schedule_reap(&reaping, move || {
                observed.fetch_add(1, Ordering::Relaxed);
            })
            .is_none()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        release.send(()).unwrap();
        first.await.unwrap();

        let observed = calls.clone();
        schedule_reap(&reaping, move || {
            observed.fetch_add(1, Ordering::Relaxed);
        })
        .unwrap()
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn a_panicking_reap_releases_its_guard() {
        let reaping = Arc::new(AtomicBool::new(false));
        let failed = schedule_reap(&reaping, || panic!("fixture reap failure")).unwrap();
        assert!(failed.await.unwrap_err().is_panic());
        schedule_reap(&reaping, || {}).unwrap().await.unwrap();
    }
}
