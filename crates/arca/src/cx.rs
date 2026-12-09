//! Node configuration and authorization for Fractal-CX pools.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use arca_api::Scope;
use arca_cx::firecracker::{Firecracker, PoolConfig};
use arca_cx::http::Access;
use arca_cx::{Budget, Error, Manager, SpawnRequest};
use arca_kernel::identity::NodeKey;
use arca_mcp::{CallError, Caller, TokenStore, ToolHandler};
use arca_runners::LaunchError;
use arca_runners::firecracker::helper::{ExecHelper, Subnet, pool_tag};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::NodeConfig;
use crate::kernel::Kernel;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub cluster_id: String,
    pub pools: BTreeMap<String, ConfiguredPool>,
    /// Trusted peer kernel public keys in lowercase hexadecimal.
    #[serde(default)]
    pub peer_public_keys: Vec<String>,
    /// Tenant ID, then secret name, then a private file readable by this node.
    #[serde(default)]
    pub secret_files: BTreeMap<String, BTreeMap<String, PathBuf>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfiguredPool {
    pub backend: PoolConfig,
    pub budget: Budget,
}

impl Config {
    fn peer_keys(&self) -> Result<Vec<[u8; 32]>, String> {
        self.peer_public_keys
            .iter()
            .map(|key| {
                arca_fc_agent::unhex(key)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or_else(|| "invalid peer public key".into())
            })
            .collect()
    }

    pub(crate) fn check(&self, cfg: &NodeConfig) -> Result<(), String> {
        if self.pools.is_empty()
            || self.cluster_id.is_empty()
            || self.cluster_id.len() > 64
            || !self
                .cluster_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        {
            return Err("CX needs a cluster ID and at least one pool".into());
        }
        self.peer_keys()?;
        if self
            .secret_files
            .values()
            .flat_map(|files| files.iter())
            .any(|(name, path)| !path.is_absolute() || !arca_fc_agent::cx_secret_name(name))
        {
            return Err("CX secret files need an absolute path and valid secret name".into());
        }

        let mut names = BTreeSet::new();
        let mut ranges = BTreeSet::new();
        let mut subnets = Vec::new();
        let mut tags = BTreeSet::new();
        for runner in cfg.runners.iter().flat_map(|runners| &runners.pools) {
            names.insert(runner.name.as_str());
            if let Some(fc) = &runner.firecracker {
                ranges.insert(fc.uid_range);
                tags.insert(pool_tag(&runner.name));
                subnets.push(Subnet::parse(&fc.subnet)?);
            }
        }
        for (name, pool) in &self.pools {
            let backend = &pool.backend;
            let subnet = Subnet::parse(&backend.subnet)?;
            if !names.insert(name)
                || !ranges.insert(backend.uid_range)
                || !tags.insert(pool_tag(name))
                || subnets.iter().any(|other| overlaps(subnet, *other))
            {
                return Err(
                    "CX pool names, UID ranges, tap names and subnets must be disjoint".into(),
                );
            }
            if !pool.budget.valid() {
                return Err("invalid CX budget".into());
            }
            let helper = ExecHelper::new(backend.helper.clone()).map_err(|error| error.0)?;
            Firecracker::new(name.clone(), backend.clone(), Arc::new(helper))
                .map_err(|error| error.0)?;
            subnets.push(subnet);
        }
        Ok(())
    }
}

fn overlaps(a: Subnet, b: Subnet) -> bool {
    let mask = u32::MAX << (32 - a.prefix.min(b.prefix));
    u32::from(a.base) & mask == u32::from(b.base) & mask
}

pub(crate) fn open(cfg: &NodeConfig, key: NodeKey) -> Result<Option<Arc<Manager>>, String> {
    let Some(config) = &cfg.cx else {
        return Ok(None);
    };
    let backends = config
        .pools
        .iter()
        .map(|(name, pool)| {
            let helper = Arc::new(ExecHelper::new(pool.backend.helper.clone())?);
            Ok((
                Firecracker::new(name.clone(), pool.backend.clone(), helper)?,
                pool.budget,
            ))
        })
        .collect::<Result<Vec<_>, LaunchError>>()
        .map_err(|error| error.0)?;
    let files = config.secret_files.clone();
    let secrets = Arc::new(move |tenant: &str, names: &[String]| {
        names
            .iter()
            .map(|name| {
                let path = files
                    .get(tenant)
                    .and_then(|paths| paths.get(name))
                    .ok_or_else(|| LaunchError("CX secret is not configured".into()))?;
                Ok((name.clone(), read_secret(path)?))
            })
            .collect()
    });
    Manager::open(
        &cfg.state_dir.join("cx"),
        config.cluster_id.clone(),
        key,
        config.peer_keys()?,
        backends,
        secrets,
    )
    .map(|manager| Some(Arc::new(manager)))
    .map_err(|error| error.0)
}

pub(crate) fn read_secret(path: &Path) -> Result<String, LaunchError> {
    use rustix::fs::{Mode, OFlags, open};
    use std::os::unix::fs::MetadataExt as _;
    const LIMIT: u64 = 64 * 1024;
    let denied = |_| LaunchError("could not read CX secret".into());
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| LaunchError("could not open CX secret".into()))?;
    let file = File::from(fd);
    let metadata = file.metadata().map_err(denied)?;
    if !metadata.is_file() || metadata.mode() & 0o077 != 0 || metadata.len() > LIMIT {
        return Err(LaunchError(
            "CX secret must be a private regular file".into(),
        ));
    }
    let mut value = String::new();
    file.take(LIMIT + 1)
        .read_to_string(&mut value)
        .map_err(denied)?;
    if value.len() as u64 > LIMIT {
        return Err(LaunchError("CX secret exceeds its size limit".into()));
    }
    Ok(value)
}

fn owner(caller: &Caller) -> bool {
    caller.scope == Scope::Admin
        && caller.limits.tenant.is_none()
        && caller.limits.services.is_none()
}

pub(crate) fn router(manager: Arc<Manager>, tokens: TokenStore) -> axum::Router {
    arca_cx::http::router(
        manager,
        Arc::new(move |headers| {
            let caller = tokens.lookup(arca_mcp::http::bearer(headers)?)?;
            let admits = |name| {
                arca_api::verb(name).is_some_and(|verb| caller.admits(verb))
                    && caller.limits.services.is_none()
            };
            Some(Access {
                owner: owner(&caller),
                tenant: caller.limits.tenant.clone(),
                spawn: admits("cx_open"),
                touch: admits("cx_open"),
                close: admits("cx_close"),
                events: admits("pool_status"),
            })
        }),
    )
}

fn budget_args(args: &Value) -> Result<(&str, Budget), CallError> {
    let name = args["pool"].as_str().ok_or_else(invalid)?;
    let mut object = args.as_object().ok_or_else(invalid)?.clone();
    object.remove("pool");
    object.remove("approval");
    let budget: Budget = serde_json::from_value(Value::Object(object)).map_err(|_| invalid())?;
    if !budget.valid() {
        return Err(invalid());
    }
    Ok((name, budget))
}

pub(crate) fn check_pool_set(
    cfg: Option<&NodeConfig>,
    caller: &Caller,
    args: &Value,
) -> Result<(), CallError> {
    if caller.scope < Scope::Operator
        || caller.limits.tenant.is_some()
        || caller.limits.services.is_some()
    {
        return Err(forbidden("pool_set"));
    }
    let (pool, _) = budget_args(args)?;
    if !cfg
        .and_then(|cfg| cfg.cx.as_ref())
        .is_some_and(|cfg| cfg.pools.contains_key(pool))
    {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn handlers(
    manager: Option<Arc<Manager>>,
    cfg: &NodeConfig,
    kernel: Arc<Mutex<Kernel>>,
) -> impl Iterator<Item = (&'static str, Arc<dyn ToolHandler>)> {
    let cfg = Arc::new(cfg.clone());
    ["pool_set", "pool_status", "cx_open", "cx_close"]
        .into_iter()
        .map(move |verb| {
            (
                verb,
                Arc::new(Handler {
                    verb,
                    manager: manager.clone(),
                    cfg: cfg.clone(),
                    kernel: kernel.clone(),
                }) as Arc<dyn ToolHandler>,
            )
        })
}

struct Handler {
    verb: &'static str,
    manager: Option<Arc<Manager>>,
    cfg: Arc<NodeConfig>,
    kernel: Arc<Mutex<Kernel>>,
}

impl ToolHandler for Handler {
    fn call(&self, args: Value, caller: &Caller) -> Result<Value, CallError> {
        let manager = self
            .manager
            .as_ref()
            .ok_or_else(|| refusal("unavailable", "CX is disabled on this node"))?;
        if caller.limits.services.is_some() {
            return Err(forbidden(self.verb));
        }
        let tenant = caller.limits.tenant.as_deref();
        let encode = |_| refusal("unavailable", "CX response encoding failed");
        match self.verb {
            "pool_set" => {
                check_pool_set(Some(&self.cfg), caller, &args)?;
                let (pool, budget) = budget_args(&args)?;
                let approved = args
                    .get("approval")
                    .and_then(Value::as_str)
                    .is_some_and(|grant| {
                        self.kernel.lock().is_ok_and(|mut kernel| {
                            kernel.consume_action_grant("pool_set", &args, grant)
                        })
                    });
                if !approved {
                    return Err(refusal(
                        "ApprovalRequired",
                        "The owner must approve this pool budget",
                    ));
                }
                serde_json::to_value(
                    manager
                        .set_budget(&self.cfg.state_dir.join("cx"), pool, budget)
                        .map_err(to_error)?,
                )
                .map_err(encode)
            }
            "pool_status" => {
                let pool = args["pool"].as_str().ok_or_else(invalid)?;
                serde_json::to_value(manager.status(tenant, pool).map_err(to_error)?)
                    .map_err(encode)
            }
            "cx_open" => {
                let request: SpawnRequest = serde_json::from_value(args).map_err(|_| invalid())?;
                if tenant.map_or_else(|| !owner(caller), |tenant| tenant != request.tenant_id) {
                    return Err(forbidden(self.verb));
                }
                serde_json::to_value(manager.spawn_blocking(request).map_err(to_error)?)
                    .map_err(encode)
            }
            "cx_close" => {
                let id = args["vm_id"].as_str().ok_or_else(invalid)?;
                if tenant.is_none() && !owner(caller) {
                    return Err(forbidden(self.verb));
                }
                manager
                    .close(id, args["handle"].as_str(), tenant, owner(caller))
                    .map_err(to_error)?;
                Ok(json!({"vm_id": id, "state": "destroyed"}))
            }
            _ => Err(CallError::NotFound),
        }
    }
}

fn invalid() -> CallError {
    CallError::Invalid("invalid CX arguments".into())
}
fn forbidden(verb: &str) -> CallError {
    CallError::Forbidden { verb: verb.into() }
}
fn refusal(code: &str, message: &str) -> CallError {
    CallError::Refused {
        code: code.into(),
        message: message.into(),
    }
}
fn to_error(error: Error) -> CallError {
    match error {
        Error::Invalid => invalid(),
        Error::Forbidden => refusal(
            "forbidden",
            "The CX pool or session is outside the caller's scope",
        ),
        Error::Capacity => refusal("capacity", "The CX pool has no capacity for the session"),
        Error::InProgress => refusal("in_progress", "The CX operation is in progress"),
        Error::SessionLost => refusal("session_lost", "The pinned CX session is unavailable"),
        Error::Unavailable => refusal("unavailable", "The CX operation failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arca_api::limits::ServiceLimit;
    use arca_approval::{ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier, SshSigVerifier};
    use arca_mcp::Limits;
    use arca_providers::incus::{Family, IncusProvider};
    use arca_reconcile::PluginSet;
    use arca_runners::firecracker::fake::FakeHelper;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::action_proposal::{ActionKind, action_args_digest};

    const POOL: &str = "cx-test";
    const TENANT: &str = "abcdefgh";

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Rig {
        handlers: BTreeMap<&'static str, Arc<dyn ToolHandler>>,
        helper: FakeHelper,
        dir: Scratch,
    }

    impl Rig {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            // Keep the full fake jail socket path within the Unix socket limit.
            let path = std::env::temp_dir().join(format!(
                "cx-{:x}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            let dir = Scratch(path);
            let path = &dir.0;
            let cfg: NodeConfig = serde_json::from_value(json!({
                "stateDir": path,
                "listen": {"unix": path.join("arca.sock")},
                "tokens": {"hashDir": path.join("tokens")},
                "kernel": {"droiddProjects": []},
                "cx": {
                    "clusterId": "fixture",
                    "pools": {
                        (POOL): {
                            "backend": {
                                "tenant": TENANT,
                                "subnet": format!("{}/28", Ipv4Addr::new(172, 16, 0, 0)),
                                "uidRange": 17,
                                "dns": ["192.0.2.53"],
                                "kernel": "vmlinux",
                                "helper": ["fake"],
                                "classes": [{
                                    "rootfsRef": "cx-fixture",
                                    "genId": "gen-0001",
                                    "genSha256": format!("sha256:{}", "a".repeat(64)),
                                    "rootfs": "rootfs.ext4",
                                    "vcpus": 1,
                                    "ramMib": 128,
                                    "maxScratchMib": 32,
                                }],
                            },
                            "budget": {
                                "maxInstances": 1, "maxCpu": 1, "maxMemoryMib": 128,
                                "idleTtlSeconds": 30, "maxLifetimeSeconds": 60,
                            },
                        },
                    },
                },
            }))
            .unwrap();
            let pool = &cfg.cx.as_ref().unwrap().pools[POOL];
            let helper = FakeHelper::new(path);
            let backend =
                Firecracker::new(POOL.into(), pool.backend.clone(), Arc::new(helper.clone()))
                    .unwrap()
                    .with_health_probe(Arc::new(|_| true));
            let key_path = path.join("node.key");
            let manager = Manager::open(
                &path.join("cx"),
                "fixture".into(),
                NodeKey::load_or_create(&key_path).unwrap(),
                vec![],
                vec![(backend, pool.budget)],
                Arc::new(|_, _| Ok(BTreeMap::new())),
            )
            .unwrap();
            let verifier = ApprovalVerifier::new(
                "fixture".into(),
                OwnerKeys::new(
                    SshSigVerifier::new(vec![]),
                    PasskeyVerifier::refusing(arca_approval::ApprovalRefusal::NoVerifier),
                ),
                FileNonces::open(&path.join("nonces")).unwrap(),
            );
            let kernel = Kernel::open(
                path,
                NodeKey::load_or_create(&key_path).unwrap(),
                PluginSet::new(),
                verifier,
                "fixture".into(),
                None,
                |retained| {
                    Ok(Box::new(
                        IncusProvider::new(
                            path.join("unused-incus.sock"),
                            Family {
                                projects: vec![arca_netproject::PROJECT.into()],
                                ..Family::default()
                            },
                            path.join("secrets"),
                            retained,
                        )
                        .unwrap(),
                    ))
                },
                0,
            )
            .unwrap();
            Self {
                handlers: handlers(Some(Arc::new(manager)), &cfg, Arc::new(Mutex::new(kernel)))
                    .collect(),
                helper,
                dir,
            }
        }
    }

    fn operator(tenant: Option<&str>, services: Option<ServiceLimit>) -> Caller {
        Caller {
            token_id: "fixture".into(),
            scope: Scope::Operator,
            tools: None,
            limits: Limits {
                tenant: tenant.map(str::to_owned),
                services,
                ..Limits::default()
            },
        }
    }

    #[test]
    fn cx_tools_enforce_tenant_scope_and_require_a_handle_to_close() {
        let rig = Rig::new();
        let args = json!({
            "pool": POOL, "tenant_id": TENANT, "session_id": "fixture-session",
            "person_key_hmac": format!("hmac:{}", "c".repeat(64)),
            "idempotency_key": "fixture", "rootfs_ref": "cx-fixture", "gen_id": "gen-0001",
            "gen_sha256": format!("sha256:{}", "a".repeat(64)),
            "resources": {"vcpus": 1, "mem_mib": 128, "scratch_mib": 16, "idle_ttl_s": 30, "max_ttl_s": 60},
            "network_policy": "airgapped",
        });

        let commands = rig.helper.commands();
        let foreign = operator(Some("ijklmnop"), None);
        assert_eq!(
            rig.handlers["cx_open"].call(args.clone(), &foreign),
            Err(forbidden("cx_open"))
        );
        assert_eq!(rig.helper.commands(), commands);

        let tenant = operator(Some(TENANT), None);
        let session = rig.handlers["cx_open"].call(args, &tenant).unwrap();
        let vm_id = session["vm_id"].as_str().unwrap();
        let commands = rig.helper.commands();
        assert!(matches!(
            rig.handlers["cx_close"].call(json!({"vm_id": vm_id}), &tenant),
            Err(CallError::Refused { code, .. }) if code == "forbidden"
        ));
        assert_eq!(rig.helper.commands(), commands);
        assert_eq!(rig.helper.jails().len(), 1);
        rig.handlers["cx_close"]
            .call(
                json!({"vm_id": vm_id, "handle": session["handle"]}),
                &tenant,
            )
            .unwrap();
        assert!(rig.helper.jails().is_empty());
    }

    #[test]
    fn pool_set_requires_approval_and_refuses_limited_operators() {
        let rig = Rig::new();
        let args = json!({
            "pool": POOL, "maxInstances": 2, "maxCpu": 2, "maxMemoryMib": 256,
            "idleTtlSeconds": 45, "maxLifetimeSeconds": 90,
        });
        assert!(matches!(
            rig.handlers["pool_set"].call(args.clone(), &operator(None, None)),
            Err(CallError::Refused { code, .. }) if code == "ApprovalRequired"
        ));
        for limited in [
            operator(Some(TENANT), None),
            operator(None, Some(ServiceLimit::parse("fixture").unwrap())),
        ] {
            assert_eq!(
                rig.handlers["pool_set"].call(args.clone(), &limited),
                Err(forbidden("pool_set"))
            );
        }
        assert!(!rig.dir.0.join("cx").join(POOL).join("budget.json").exists());
    }

    #[test]
    fn the_pool_card_shows_and_binds_every_budget_field() {
        let args = json!({
            "pool": "cx-test", "maxInstances": 3, "maxCpu": 4,
            "maxMemoryMib": 512, "idleTtlSeconds": 300, "maxLifetimeSeconds": 1200,
        });
        let kind = ActionKind::PoolSet;
        assert!(kind.passkey_only());
        let prepared = kind.prepare(&args, None).unwrap();
        assert_eq!(prepared, args);
        let rows = kind.details(&prepared);
        for (label, shown) in [
            ("Pool", "cx-test"),
            ("Maximum instances", "3"),
            ("Maximum vCPUs", "4"),
            ("Maximum memory (MiB)", "512"),
            ("Idle TTL (seconds)", "300"),
            ("Maximum lifetime (seconds)", "1200"),
        ] {
            assert!(
                rows.iter()
                    .any(|row| row.label == label && row.value == shown)
            );
        }
        let digest = action_args_digest("pool_set", &prepared);
        for field in [
            "maxInstances",
            "maxCpu",
            "maxMemoryMib",
            "idleTtlSeconds",
            "maxLifetimeSeconds",
        ] {
            let mut modified = prepared.clone();
            modified[field] = json!(prepared[field].as_u64().unwrap() + 1);
            assert_ne!(digest, action_args_digest("pool_set", &modified));
        }
    }
}
