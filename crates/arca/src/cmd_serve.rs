//! `serve --config <file>`: the Arca MCP server on the unix socket, and on the loopback, tailnet and proxy addresses and
//! the services socket when the config names them.
//! The server runs until SIGTERM or SIGINT, then removes its own socket and exits 0.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use arca_alerts::Engine;
use arca_alerts::checks::CheckTargets;
use arca_alerts::rules::{self, Probes, RulesError};
use arca_api::verbs;
use arca_approval::{
    ApprovalRefusal, ApprovalVerifier, FileNonces, FileSignCounts, ForeignPasskeys, OwnerKeys,
    PASSKEY_COUNTS_FILE, PasskeyLine, PasskeyVerifier, PeerPasskeys, STATE_PASSKEYS_FILE,
    SignerLine, SshSigVerifier, TEST_PASSKEYS_ENV, load_passkeys, load_signers,
    load_state_passkeys, passkeys_trust, peer_file_name, signers_trust,
};
use arca_incus::{ProjectFamily, UnixIncus};
use arca_kernel::KernelError;
use arca_kernel::identity::NodeKey;
use arca_kernel::plugin::Provider;
use arca_mcp::{
    Server, TokenStore, TokenStoreError, serve_loopback, serve_proxy, serve_services,
    serve_tailnet, serve_unix_bound,
};
use arca_metrics::ProbeTarget;
use arca_providers::ReadOnlyIncusProvider;
use arca_providers::incus::{Family, IncusProvider, RetainedSet};
use arca_reconcile::PluginSet;
use arca_store::Store;
use serde_json::Value;
use tokio::signal::unix::{SignalKind, signal};

use crate::adoptions::AdoptionRecord;
use crate::config::{self, NodeConfig};
use crate::console::ConsoleToken;
use crate::handlers::{
    ActionExecutor, ActionSlot, AlertsExport, AlertsHandler, AlertsPublished, ApprovalStatus,
    Clock, JournalListHandler, MetricsExport, MetricsHandler, OntologyQuery, OsUpdateHandler,
    OsUpdatePublished, Published, SAMPLE_INTERVAL, StatusHandler, Ticker, TokenListHandler,
    WatchHandler, absent_incus_handler, new_sampler, now_ms, plan_handlers_with_os_update,
    spawn_watcher,
};
use crate::kernel::Kernel;
use crate::os2_update::{TRIAL_LOOK, Trial};
use crate::{Failure, Flags};

/// The file that holds the node's ed25519 key, in the state directory.
const NODE_KEY_FILE: &str = "node.key";
/// The file a running server leaves its pid in, so `arca token revoke` can send it SIGHUP.
pub(crate) const SERVE_PID_FILE: &str = "serve.pid";
/// The file in the state directory where `serve` records each reload of its tokens.
pub(crate) const SERVE_RELOAD_FILE: &str = "serve.reload";
#[cfg(target_os = "linux")]
const PID_NOFOLLOW: i32 = 0o400000;
#[cfg(not(target_os = "linux"))]
const PID_NOFOLLOW: i32 = 0;
/// The file the approval nonces are spent in, in the state directory.
const NONCE_FILE: &str = "approval-nonces.jsonl";
/// The directory secret files are read from, in the state directory.
const SECRETS_DIR: &str = "secrets";
/// The scratch-only owner signers injection. The server reads its owner keys from this file only in a scratch kernel, and only in
/// a build that honours the injection.
const TEST_SIGNERS_ENV: &str = "ARCA_TEST_OWNER_SIGNERS";
/// The system's host name, which an approval statement names when the config names no approval host.
const SYSTEM_HOSTNAME: &str = "/proc/sys/kernel/hostname";
// Keep high-core hosts from multiplying worker stacks and allocator arenas in the serve cgroup.
const MAX_SERVE_WORKER_THREADS: usize = 8;

/// The `watch_report` handler of `cfg`. Each sweep reads the adoption record in the state directory again and counts its
/// adopted instances as live entries, so an adopted instance shows kernel-owned. A record that cannot be read counts none, and
/// says so on stderr: its adopted instances then show as drift, never as clean.
pub fn watch_handler(cfg: &NodeConfig) -> Option<WatchHandler> {
    let incus = cfg.incus.as_ref()?;
    let phones: BTreeSet<String> = cfg.identity_phones.iter().cloned().collect();
    let state_dir = cfg.state_dir.clone();
    Some(WatchHandler::new(incus.socket.clone(), phones).with_adopted(move || {
        match AdoptionRecord::open(&state_dir) {
            Ok(record) => record.adopted(),
            Err(failure) => {
                eprintln!(
                    "arca: the adoption record cannot be read, so adopted instances show as drift: {}",
                    failure.message()
                );
                BTreeSet::new()
            }
        }
    }))
}

/// The server watch also counts the shared kernel's service desired entries on every sweep.
pub fn watch_kernel_handler(cfg: &NodeConfig, kernel: Arc<Mutex<Kernel>>) -> Option<WatchHandler> {
    let base = watch_handler(cfg)?;
    let adopted = Arc::clone(&base.adopted);
    Some(base.with_adopted(move || {
        let mut live = adopted();
        let kernel = kernel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // An imported service's record owns no object: its instance carries the import's mark beside the other manager's
        // keys, which no entry's mark satisfies. Counting the record would report a drift that is the import itself.
        live.extend(
            kernel
                .entries()
                .iter()
                .filter(|entry| entry.plugin.0 == "arca.service" && entry.config["adopted"] != true)
                .map(|entry| entry.id.clone()),
        );
        live
    }))
}

/// Refuses a start whose config would leave a half-state under the desired state (a network dropped from under what
/// lives on it, the services socket moved or taken from under a service with kernel access, or a private destination
/// taken from under a service whose owner approved it), and a start that names
/// a host bridge this host does not have. A node that holds containers and virtual
/// machines together starts. The desired document is read under the state directory's lock, which is released before the kernel takes it.
pub fn check_bridged_start(cfg: &NodeConfig, sys: &Path) -> Result<(), Failure> {
    if let Some(bridged) = &cfg.kernel.bridged {
        let missing = crate::handlers::missing_bridges(bridged, sys);
        if !missing.is_empty() {
            return Err(Failure::Config(format!(
                "kernel.bridged.bridges names {}, which is not a bridge on this host: Arca does not create bridges, so create it or take it off the list",
                missing.join(", ")
            )));
        }
    }
    let entries = {
        let key = NodeKey::load_or_create(&cfg.state_dir.join(NODE_KEY_FILE))
            .map_err(|e| Failure::Runtime(e.to_string()))?;
        let store = crate::desired_store::DesiredStore::open(&cfg.state_dir, key)
            .map_err(kernel_failure)?;
        store
            .current()
            .map(|signed| signed.document.entries.clone())
            .unwrap_or_default()
    };
    // A service whose device connects to a socket this config does not serve as the services socket: see
    // `kernel_access_refusal`.
    if let Some(why) = crate::handlers::kernel_access_refusal(cfg, &entries) {
        return Err(Failure::Config(why));
    }
    // A service whose record names a private destination this config no longer names for it: see
    // `destinations_refusal`.
    if let Some(why) = crate::handlers::destinations_refusal(cfg, &entries) {
        return Err(Failure::Config(why));
    }
    // A service whose record names a host address for its private port that this config no longer names: see
    // `private_port_refusal`.
    if let Some(why) = crate::handlers::private_port_refusal(cfg, &entries) {
        return Err(Failure::Config(why));
    }
    // An address the config names that no interface holds is said and never stops the start: a link without carrier,
    // or a VPN that comes up late, must not take every service of the node down. A create that uses it is refused
    // until the address is there, and `service_status` of a service on it says so.
    for address in cfg.kernel.listen_addresses() {
        if std::net::TcpListener::bind((address, 0)).is_err() {
            eprintln!(
                "arca: kernel.serviceListenAddresses names {address}, which is not an address of any interface of this host now; a service on it is not reachable there until it is, and a create that uses it is refused"
            );
        }
    }
    match crate::handlers::mode_refusal(cfg, &entries) {
        Some(why) => Err(Failure::Config(why)),
        None => Ok(()),
    }
}

fn serve_worker_threads(parallelism: usize) -> usize {
    parallelism.clamp(1, MAX_SERVE_WORKER_THREADS)
}

fn serve_runtime(parallelism: usize) -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(serve_worker_threads(parallelism))
        .enable_all()
        .build()
}

pub fn serve(flags: &Flags) -> Result<Option<Value>, Failure> {
    let (config, cfg) = crate::load_config_to(flags, crate::Does::Acts)?;
    // The config's own path, as the one rule for finding it chose it: the page of this machine names it.
    let config_path = config.path.clone();
    if !cfg.kernel.adopt.is_empty() {
        // An adoption is never a desired-state entry, so no reconciler may run over a config that names one.
        return Err(Failure::Config(
            "serve refuses a config whose kernel.adopt is not empty: such a config is for arca adopt alone".to_string(),
        ));
    }
    let started = Instant::now();
    // SIGHUP is taken before anything else is done. Left at its default it ends the process, and a start takes as long
    // as the kernel's first reconcile: a `token reload`, or anything else that hangs up on the node in that time, would
    // end it, and systemd counts that as a clean stop. A hangup that arrives during the start waits, and is answered
    // with one reload as soon as the node is up. `arca token reload` and `revoke` read this handler as the sign that a
    // node can be signalled at all.
    let parallelism = thread::available_parallelism().map_or(1, |cpus| cpus.get());
    let runtime = serve_runtime(parallelism).map_err(|e| Failure::Runtime(e.to_string()))?;
    let mut hangup = {
        let _within = runtime.enter();
        signal(SignalKind::hangup()).map_err(|e| Failure::Runtime(e.to_string()))?
    };
    check_state_dir(&cfg.state_dir)?;

    // The alert rules are read before anything listens. A malformed alerts.json stops the start with exit 2.
    let alerts_file = rules::load(&cfg.state_dir).map_err(rules_failure)?;

    // The token store is read before anything listens. The server and the SIGHUP handler share it.
    let tokens = TokenStore::load(&cfg.tokens.hash_dir).map_err(token_failure)?;
    say_ignored_tokens(&tokens);
    // The console's token, when the config names its file: the file's place is checked now, before anything listens, and
    // the token is held in the store's memory. The file is written once the node holds its unix socket.
    let console = cfg
        .console
        .as_ref()
        .map(|console| ConsoleToken::prepare(&console.token_file, &tokens))
        .transpose()?;
    let key = NodeKey::load_or_create(&cfg.state_dir.join(NODE_KEY_FILE))
        .map_err(|e| Failure::Runtime(e.to_string()))?;
    let node = key.id().to_hex();

    // The kernel opens before anything listens, so a state directory that is held, or whose document is not this node's, stops
    // the start with nothing served.
    let host = approval_host(&cfg)?;
    // One value for the other kernels' passkeys files: the verifier reads them at each check, and arca_status reports that
    // read (its clone shares the last one).
    let foreign = foreign_passkeys(&cfg);
    // The passkeys other machines' page hosts keep in sync here, one value per `approval.peerKeys` source: each is shared by
    // the verifier, `peer_keys_sync` and arca_status.
    let peers = peer_passkeys(&cfg);
    let peer_sources = cfg
        .approval
        .as_ref()
        .and_then(|approval| approval.peer_keys.as_ref())
        .is_some_and(crate::config::PeerKeys::is_list)
        .then(|| peers.clone());
    let trusted = owner_keys(&cfg, foreign.clone(), peers.clone())?;
    let (signing_keys, passkeys) = trusted.key_counts();
    eprintln!("arca: {signing_keys} owner signing key(s), {passkeys} passkey(s) kept");
    let nonces = FileNonces::open(&cfg.state_dir.join(NONCE_FILE)).map_err(approval_failure)?;
    let verifier = ApprovalVerifier::new(host.clone(), trusted, nonces);
    let mut plugins = PluginSet::new();
    plugins
        .add::<crate::group::Group>()
        .map_err(kernel_failure)?;
    plugins
        .add::<arca_netproject::NetProject>()
        .map_err(kernel_failure)?;
    plugins
        .add::<arca_netproject::BridgedProject>()
        .map_err(kernel_failure)?;
    plugins
        .add::<crate::service::Service>()
        .map_err(kernel_failure)?;
    plugins
        .add::<arca_postgres::Postgres>()
        .map_err(kernel_failure)?;
    plugins
        .add::<arca_postgres::consumer::Consumer>()
        .map_err(kernel_failure)?;
    crate::handlers::register_tenant_plugin(&mut plugins, cfg.incus.is_some())
        .map_err(kernel_failure)?;
    // The projects of the node's tenants: the kernel keeps the set, and every writer reads it.
    let tenant_projects = arca_providers::incus::TenantProjects::new(cfg.kernel.scratch);
    let kernel_mode = !crate::handlers::node_only_looks(&cfg);
    let incus_writer = cfg.incus.as_ref().filter(|_| kernel_mode);
    // Both checks come before the kernel opens, because opening it reconciles the desired state: a node whose mode was
    // switched must not create or repair anything of the other mode first.
    if cfg.incus.is_some() {
        check_bridged_start(&cfg, Path::new("/sys/class/net"))?;
    }
    let mut kernel = Kernel::open_with_tenants(
        &cfg.state_dir,
        key,
        plugins,
        verifier,
        host,
        cfg.kernel.postgres_image.as_deref(),
        write_provider(&cfg, kernel_mode, tenant_projects.clone()),
        tenant_projects.clone(),
        now_ms(),
    )
    .map_err(kernel_failure)?;
    // A waiting import's card names the source cluster the run reads, the one of this config: a card proposed under
    // another is written again here, while this start still owns the kernel and nothing is served.
    if cfg.incus.is_some() {
        crate::vm_import::reword_waiting_imports(&mut kernel, &cfg);
    }
    let applied_seq = kernel.applied_seq_reader();
    let kernel = Arc::new(Mutex::new(kernel));
    if kernel_mode && (cfg.workloads.is_some() || cfg.gpu_services.is_some()) {
        crate::runners::remove_gone_pools(&cfg).map_err(Failure::Runtime)?;
    }
    if kernel_mode {
        crate::runners::say_older_helpers(&cfg);
    }
    let trial = Trial::new(crate::os2_update::Os2Updates::installed(&cfg, None));
    // What runs needs no template, so a node whose templates cannot be written still starts. On trial they wait: the
    // version before takes a file it did not ship for one the owner edited, which it never replaces.
    let templates = cfg.clone();
    trial.when_confirmed(TRIAL_LOOK, move || {
        crate::cmd_templates::offer(&templates)
            .map(drop)
            .map_err(|error| {
                format!(
                    "the shipped templates were not installed: {}",
                    error.message()
                )
            })
    });
    let workloads = crate::workloads::Workloads::open(&cfg, &kernel, runtime.handle().clone())
        .map_err(Failure::Runtime)?;
    kernel.lock().expect("kernel mutex at startup").workloads = workloads.clone();
    let gpu_services = crate::gpu_services::GpuServices::open(
        &cfg,
        &kernel,
        runtime.handle().clone(),
        crate::gpu_services::Edges::default(),
    )
    .map_err(Failure::Runtime)?;
    if let Some(gpu) = &gpu_services {
        kernel.lock().expect("kernel mutex at startup").gpu_services = Some(Arc::clone(gpu));
        gpu.resume()
            .map_err(|error| Failure::Runtime(error.to_string()))?;
    }

    // The store opens before anything listens, so a store that refuses its pragmas stops the start with exit 1. The sampler
    // thread is its only writer; the handlers read it on their own read-only connection.
    let opened = trial
        .open_store(&cfg.state_dir, now_ms())
        .map_err(store_failure)?;
    let held_steps = opened.held.then(|| trial.confirmed());
    let reader = Store::open_read_only(&cfg.state_dir).map_err(store_failure)?;
    let engine = Engine::start(
        opened.store,
        alerts_file.rules.clone(),
        opened.reset.is_some(),
        now_ms(),
    )
    .map_err(store_failure)?;

    // The sampler takes its first sample on its own thread, so the listeners start without waiting on Incus or the local host tools. The handlers read
    // the samples and the alerts it publishes and never take part in a read.
    // The watch sweep runs on its own thread, so a slow sweep never delays the tick. The tick reads its newest answer, and
    // `watch_report` answers from the same handler, so neither starts a sweep.
    let clock: Clock = Arc::new(now_ms);
    let watch = watch_kernel_handler(&cfg, Arc::clone(&kernel)).map(Arc::new);
    let published = Published::default();
    let os_update = OsUpdatePublished::default();
    let alerts = AlertsPublished::default();
    let (sampler, metrics_source) = new_sampler(&cfg);
    let sampler = sampler.with_probes(probe_targets(&alerts_file.probes));
    let mut ticker = Ticker::new(sampler, engine, published.clone(), alerts.clone())
        .with_host_network(cfg.host_network.status.clone())
        .with_os_update(os_update.clone())
        .with_kernel_update(cfg.state_dir.clone());
    if let Some(confirmed) = held_steps {
        ticker = ticker.with_held_steps(confirmed);
    }
    if let Some(watch) = &watch {
        spawn_watcher(Arc::clone(watch), Arc::clone(&clock))
            .map_err(|e| Failure::Runtime(e.to_string()))?;
        ticker = ticker.with_watch(Arc::clone(watch));
    }
    ticker = ticker.with_checks(CheckTargets {
        incus: cfg.incus.as_ref().map(|incus| incus.socket.clone()),
        arca: cfg.listen.unix.clone(),
        shim: cfg.incus.as_ref().and(alerts_file.shim_socket.clone()),
    });
    // The runner pools run only on a kernel-mode node: they create and delete their job machines. Their sign-in board
    // is read by the alerts from the first tick; the pools start once the GitHub signer is open, below.
    let runner_board = (kernel_mode
        && cfg
            .runners
            .as_ref()
            .is_some_and(|runners| !runners.pools.is_empty()))
    .then(arca_runners::SignInBoard::new);
    if let Some(board) = &runner_board {
        ticker = ticker.with_runners(board.clone());
    }
    let runner_owner = node.clone();
    spawn_sampler(ticker).map_err(|e| Failure::Runtime(e.to_string()))?;

    let reader = Arc::new(Mutex::new(reader));
    let mode = if kernel_mode { "kernel" } else { "watch-only" };
    // action_approve is served only to a kernel set up to accept relayed approvals: an `approval` key that trusts another
    // page host's passkeys or names another page of the owner's. Without one it is not in the served table, so tools/list never lists it and a call answers
    // not_found, exactly as before the verb existed.
    let relayed = accepts_relayed_approvals(&cfg);
    // The loopback door's state: the listener reports each bind it tries, and arca_status says what the last one found.
    // A node whose approval page is http://localhost:<port> holds that port on both loopback addresses: `localhost`
    // names both, and a program on the one this node left free would be the page.
    let door = cfg.listen.loopback.map(|addr| {
        let door = crate::handlers::LoopbackDoor::new(addr);
        if config::page_is_local(&cfg) {
            door.with_twin()
        } else {
            door
        }
    });
    // peer_keys_sync is served only to a kernel whose config keeps another machine's page host's passkeys.
    let keeps_peer_keys = !peers.is_empty();
    // A node that only looks says so in every answer: what a reader is shown is there, and none of it can be changed here.
    // Support reports: filed by any viewer, pulled by the support side from GET /reports, which marks each one picked up
    // with POST /reports/<id>/ack. Nothing is sent outward.
    let support = Arc::new(crate::support_reports::SupportReports::new(
        &cfg.state_dir,
        node.clone(),
        Arc::clone(&clock),
    ));
    let status_handler = Arc::new(StatusHandler {
        update: Some((cfg.update.clone(), cfg.state_dir.clone())),
        node: node.clone(),
        mode,
        applied_seq,
        started,
        socket: cfg.incus.as_ref().map(|incus| incus.socket.clone()),
        metrics_source: Arc::clone(&metrics_source),
        approval: cfg.approval.as_ref().map(|approval| ApprovalStatus {
            linked_hosts: approval
                .linked_hosts
                .iter()
                .map(|host| host.name.clone())
                .collect(),
            foreign: foreign.clone(),
            peer: peers.first().cloned(),
            peer_sources: peer_sources.clone(),
        }),
        loopback: door.clone(),
        page: cfg
            .approval_origin
            .as_ref()
            .map(|origin| crate::handlers::PageStatus {
                url: format!("{origin}{}", crate::page_gate::PASSKEYS_PATH),
                door: door.clone().filter(|door| door.twin().is_some()),
                kernel: Arc::clone(&kernel),
            }),
    });
    let metrics_handler = Arc::new(MetricsHandler {
        published: published.clone(),
        node: node.clone(),
    });
    let mut server = Server::new(served_verbs(relayed, keeps_peer_keys), tokens.clone())
        .only_looks(!kernel_mode)
        .handle("arca_status", status_handler.clone())
        .handle("node_metrics", metrics_handler.clone())
        .handle(
            "os_update",
            Arc::new(OsUpdateHandler {
                published: os_update.clone(),
            }),
        )
        .handle(
            "watch_report",
            watch.map_or_else(
                || absent_incus_handler("watch_report"),
                |watch| watch as Arc<dyn arca_mcp::ToolHandler>,
            ),
        )
        .handle(
            "journal_list",
            Arc::new(JournalListHandler {
                state_dir: cfg.state_dir.clone(),
            }),
        )
        .handle(
            "token_list",
            Arc::new(TokenListHandler {
                tokens: tokens.clone(),
            }),
        )
        .handle("ontology_query", Arc::new(OntologyQuery))
        .handle(
            "alerts_list",
            Arc::new(AlertsHandler {
                alerts: alerts.clone(),
                published,
                store: Arc::clone(&reader),
                node: node.clone(),
            }),
        )
        .get_route(
            "/alerts",
            "alerts_list",
            Arc::new(AlertsExport {
                node: node.clone(),
                store: reader,
            }),
        )
        .get_route(
            "/metrics",
            "node_metrics",
            Arc::new(MetricsExport { node, alerts }),
        )
        .get_route(
            "/reports",
            "support_reports",
            Arc::new(crate::support_reports::ReportsExport {
                reports: Arc::clone(&support),
            }),
        )
        .post_route(
            crate::support_reports::ACK_ROUTE,
            "support_report_ack",
            Arc::new(crate::support_reports::ReportAck {
                reports: Arc::clone(&support),
            }),
        );
    #[cfg(feature = "provider-reads")]
    for name in arca_api::verbs::PROVIDER_READS {
        server = server.handle(name, Arc::new(crate::provider_reads::Read(name)));
    }
    for (verb, handler) in crate::support_reports::handlers(&support) {
        server = server.handle(verb, handler);
    }
    // A watch-only node has no device writer. A kernel-mode node writes GPU devices only in its own project family, and
    // only reads local telemetry for the VM-in-use check when the metrics source is a settled local daemon.
    let gpu: Option<Arc<dyn crate::gpu::GpuBackend>> = if let Some(incus) = incus_writer {
        let family = ProjectFamily::new(
            cfg.kernel.projects.iter().map(String::as_str),
            cfg.kernel.droidd_projects.iter().map(String::as_str),
        )
        .map_err(Failure::Config)?;
        let mode = Arc::clone(&metrics_source);
        let retained_kernel = Arc::clone(&kernel);
        let runtime = crate::gpu::GpuRuntime::new(
            move || {
                let choice = mode
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                choice.is_local() && !choice.provisional
            },
            move || {
                let kernel = retained_kernel
                    .lock()
                    .map_err(|_| "the kernel lock is poisoned".to_string())?;
                kernel.retained_entries().map_err(|error| error.to_string())
            },
        );
        Some(Arc::new(crate::gpu::IncusGpu::new(
            incus.socket.clone(),
            family,
            runtime,
        )))
    } else {
        None
    };
    // Snapshot storage reads the disks and pools on every node; only a kernel-mode node gets the snapshot writer, and it
    // writes only snapshot pools and the arcak-snapshots project.
    let storage = cfg.incus.as_ref().map(|incus| {
        Arc::new(
            crate::storage::Storage::new(
                incus.socket.clone(),
                Arc::new(crate::storage::Lsblk),
                kernel_mode,
            )
            .with_helper_pools(incus.pools.clone()),
        )
    });
    // A folder copy is never resumed: a copy helper a stopped process left behind is deleted, and its copy marked
    // incomplete, before any call is taken.
    if kernel_mode && let Some(storage) = &storage {
        match storage.sweep_copy_helpers() {
            Ok(removed) if !removed.is_empty() => eprintln!(
                "arca: removed {} folder copy helper(s) left by a stopped copy: {}",
                removed.len(),
                removed.join(", ")
            ),
            Ok(_) => {}
            Err(refusal) => eprintln!(
                "arca: the folder copy helper sweep did not finish: {}",
                refusal.message
            ),
        }
    }
    server = server.handle(
        "instance_move_preflight",
        Arc::new(crate::move_preflight::MovePreflightHandler::new(Arc::new(
            cfg.clone(),
        ))),
    );
    if let Some(storage) = &storage {
        server = server
            .handle(
                "storage_list",
                Arc::new(crate::storage::StorageListHandler {
                    storage: Arc::clone(storage),
                }),
            )
            .handle(
                "snapshot_list",
                Arc::new(crate::handlers::SnapshotListInTenant {
                    inner: Arc::new(crate::storage::SnapshotListHandler {
                        storage: Arc::clone(storage),
                    }),
                    kernel: Arc::clone(&kernel),
                    cfg: Arc::new(cfg.clone()),
                }),
            );
    } else {
        for verb in ["storage_list", "snapshot_list"] {
            server = server.handle(verb, absent_incus_handler(verb));
        }
    }
    // The GitHub signer: its store is `<stateDir>/github`, and a node that only looks has none of its verbs.
    let github_signer = if kernel_mode {
        Some(
            crate::github_signer::Signer::open(
                &cfg.state_dir,
                crate::github_api::Endpoints::github(),
                clock.clone(),
            )
            .map_err(|e| {
                Failure::Runtime(format!(
                    "the GitHub signer cannot be opened: {}",
                    e.message()
                ))
            })?,
        )
    } else {
        None
    };
    if let Some(signer) = &github_signer {
        // The node's own retries of failed runner-group syncs start again, at the times their records keep (issue 328).
        let _entered = runtime.enter();
        signer.resume_retries();
    }
    let repository_secrets = if incus_writer.is_some() {
        let signer = github_signer
            .clone()
            .ok_or_else(|| Failure::Runtime("the repository signer is unavailable".into()))?;
        let handle = runtime.handle().clone();
        Some(Arc::new(
            crate::guest_secrets::GuestSecrets::new(Arc::new(cfg.clone()), Arc::clone(&kernel))
                .with_repository_mint(Arc::new(move |repo| {
                    handle
                        .block_on(signer.repository_credential(repo))
                        .map_err(|why| crate::guest_secrets::NotWritten {
                            why: why.why,
                            retry: why.retry,
                        })
                })),
        ))
    } else {
        None
    };
    // A watch-only node has no state writer either. A kernel-mode node starts, stops and restarts only the instances of
    // its own project family that its mark makes its own, and journals each action in the state directory.
    let lifecycle = if kernel_mode {
        let mut lifecycle = if let Some(incus) = incus_writer {
            let family = ProjectFamily::new(
                cfg.kernel.projects.iter().map(String::as_str),
                cfg.kernel.droidd_projects.iter().map(String::as_str),
            )
            .map_err(Failure::Config)?;
            let retained_kernel = Arc::clone(&kernel);
            crate::lifecycle::InstanceLifecycle::new(
                incus.socket.clone(),
                family,
                move || {
                    let kernel = retained_kernel
                        .lock()
                        .map_err(|_| "the kernel lock is poisoned".to_string())?;
                    kernel.retained_entries().map_err(|error| error.to_string())
                },
                &cfg.state_dir,
            )
            .with_tenants(tenant_projects.clone())
        } else {
            crate::lifecycle::InstanceLifecycle::without_incus(&cfg.state_dir)
        };
        if let Some(guest_secrets) = &repository_secrets {
            let guest_secrets = Arc::clone(guest_secrets);
            lifecycle = lifecycle.with_after_start(Arc::new(move |project, instance| {
                guest_secrets.deliver(project, instance)
            }));
        }
        Some(lifecycle.with_workspace(Arc::new(cfg.clone()), Arc::clone(&kernel)))
    } else {
        None
    };
    // A node with tenants keeps their front rules in step with the node's front service and with each deploy's state.
    if incus_writer.is_some() && cfg.kernel.tenants.is_some() {
        crate::handlers::spawn_front_sync(
            Arc::clone(&kernel),
            Arc::new(cfg.clone()),
            clock.clone(),
        )
        .map_err(|e| Failure::Runtime(e.to_string()))?;
    }
    // A kernel-mode node with the managed service network runs functions. Before the timer starts, a function
    // instance a stopped kernel left running is stopped: nobody watches that run any more. The meter reads memory and
    // CPU from this machine's cgroup tree only while the node's Incus is this machine's.
    // Nothing of it stops `serve`: a runner that cannot be made, or a timer that cannot start, is said on the log and
    // the node serves everything else, with the function verbs answering that it runs no functions.
    // The images this node's own project fetched with a registry's credential are looked at now and every ten
    // minutes. It asks Incus nothing on a node where no such credential was ever set, and never stops serve.
    if incus_writer.is_some() && cfg.kernel.service_cidr.is_some() {
        let sweep = Arc::new(crate::registry::ImageSweep::new(
            Arc::new(cfg.clone()),
            clock.clone(),
        ));
        if let Err(error) = sweep.spawn() {
            eprintln!(
                "arca: the sweep of images fetched with a registry's credential did not start: {error}"
            );
        }
    }
    let functions = if (incus_writer.is_some() && cfg.kernel.service_cidr.is_some())
        || workloads
            .as_ref()
            .is_some_and(|workloads| workloads.supports(true))
    {
        let source = Arc::clone(&metrics_source);
        match crate::function_run::FunctionRunner::new(
            Arc::clone(&kernel),
            Arc::new(cfg.clone()),
            clock.clone(),
        ) {
            Ok(runner) => {
                let runner = Arc::new(runner.with_cgroup(Arc::new(move || {
                    source
                        .lock()
                        .ok()
                        .filter(|choice| choice.is_local())
                        .map(|_| PathBuf::from("/sys/fs/cgroup"))
                })));
                for name in runner.sweep() {
                    eprintln!(
                        "arca: a run of function {name} was still going from a kernel that stopped: it was stopped, and the run log says so"
                    );
                }
                match Arc::clone(&runner).spawn_timer() {
                    Ok(()) => Some(runner),
                    Err(error) => {
                        eprintln!(
                            "arca: the function timer did not start, so this node runs no functions: {error}"
                        );
                        None
                    }
                }
            }
            Err(error) => {
                eprintln!("arca: this node runs no functions: {error}");
                None
            }
        }
    } else {
        None
    };
    let action_slot = ActionSlot::default();
    let (service_handlers, reach_reads) = crate::handlers::service_handlers_with_reach(
        kernel.clone(),
        clock.clone(),
        Arc::new(cfg.clone()),
        functions,
        crate::handlers::UpdateOptions::default(),
    );
    let service_list = service_handlers
        .iter()
        .find(|(verb, _)| *verb == "service_list")
        .map(|(_, handler)| Arc::clone(handler))
        .expect("Canvas uses the registered service listing");
    server = server.get_route(
        "/v1/canvas/aggregate",
        "arca_status",
        Arc::new(crate::handlers::CanvasStats {
            node_name: cfg
                .link
                .as_ref()
                .and_then(|link| link.name.clone())
                .or_else(|| cfg.serve_host.clone())
                .unwrap_or_else(|| "This node".to_string()),
            status: status_handler,
            metrics: metrics_handler,
            service_list,
            state_dir: cfg.state_dir.clone(),
        }),
    );
    // The services that follow Automagik's releases are looked at on a timer of their own, as the sweep above is. It
    // asks the network for nothing while no service follows. A timer that cannot start is said on the log.
    let follower = Arc::new(crate::handlers::Follower::new(
        kernel.clone(),
        clock.clone(),
        Arc::new(cfg.clone()),
        crate::handlers::UpdateOptions::default(),
        crate::handlers::FollowEdges::default(),
        // The marks the service verbs obey: an update that stops a service clears its mark there (Rule 82).
        &service_handlers,
    ));
    let groups = follower.groups().clone();
    if incus_writer.is_some() {
        groups
            .recover()
            .map_err(|error| Failure::Runtime(error.to_string()))?;
        if let Err(error) = groups.spawn_connector_monitor() {
            eprintln!("arca: the group connector monitor did not start: {error}");
        }
        if let Err(error) = crate::handlers::spawn_certificate_watch(&service_handlers) {
            eprintln!("arca: the watch over the edge's certificates did not start: {error}");
        }
    }
    if incus_writer.is_some()
        && cfg.kernel.service_cidr.is_some()
        && let Err(error) = crate::handlers::spawn_follower(
            follower,
            std::time::Duration::from_secs(cfg.follow.interval_seconds),
        )
    {
        eprintln!("arca: the Automagik follower did not start: {error}");
    }
    // An instance the lifecycle sees stopped loses the hung mark the service verbs obey (Rule 82).
    let lifecycle = lifecycle.map(|lifecycle| {
        let exec = crate::handlers::service_exec(&service_handlers);
        Arc::new(lifecycle.with_after_stop(Arc::new(move |instance, uuid| {
            exec.clear_hung_seen_stopped(instance, uuid);
        })))
    });
    if let Some(lifecycle) = lifecycle.clone()
        && let Err(error) = thread::Builder::new()
            .name("arca-workspace-recover".into())
            .spawn(move || lifecycle.recover_workspaces())
    {
        eprintln!("arca: workspace recovery could not start: {error}");
    }
    let guests = lifecycle.clone();
    // A database made from the node's template is created by the service handler itself.
    let service_create = crate::handlers::service_create_handler(&service_handlers);
    // The moves to linked hosts: their plans, their runs and their journal. A move a stopped kernel left unfinished is
    // settled in the background from here (recorded as moved when its checks passed, left for the owner when its copy
    // had started, else rolled back). Until it ends in the journal it holds its instances: a new move of one is refused.
    let moves = Arc::new(crate::instance_move::Moves::new(
        Arc::new(cfg.clone()),
        Arc::clone(&kernel),
        clock.clone(),
    ));
    if incus_writer.is_some() {
        moves.recover();
    } else if kernel_mode
        && cfg.incus.is_none()
        && cfg.kernel.workspace_microvm.is_some()
        && let Err(error) = crate::handlers::cold_move::serve(&moves)
    {
        eprintln!("arca: this node takes no virtual machines from others: {error}");
    }
    let cx = if kernel_mode && cfg.cx.is_some() {
        // The helper's global pool sweep includes configured CX pools. Run it
        // before restoring any guest, just as with the runner pools.
        crate::runners::remove_gone_pools(&cfg).map_err(Failure::Runtime)?;
        let signing_key = NodeKey::load_or_create(&cfg.state_dir.join(NODE_KEY_FILE))
            .map_err(|error| Failure::Runtime(error.to_string()))?;
        crate::cx::open(&cfg, signing_key).map_err(Failure::Runtime)?
    } else {
        None
    };
    let os2_update = crate::os2_update::Os2Updates::installed(&cfg, Some(os_update.clone()));
    if let Some(updates) = &os2_update {
        updates
            .spawn_looks()
            .map_err(|e| Failure::Runtime(format!("the OS update check could not start: {e}")))?;
    }
    let os2_update =
        os2_update.map(|updates| Arc::new(updates) as Arc<dyn arca_incus::IncusOsUpdate>);
    let action_handlers: Vec<(&'static str, Arc<dyn arca_mcp::ToolHandler>)> =
        plan_handlers_with_os_update(
            Arc::clone(&kernel),
            clock.clone(),
            cfg.kernel.postgres_image.clone(),
            gpu,
            storage,
            lifecycle,
            Arc::clone(&action_slot),
            Some(Arc::new(cfg.clone())),
            Arc::new(crate::image_version::VersionLookup::ghcr()),
            Some(os_update),
            os2_update,
        )
        .into_iter()
        .chain(crate::handlers::postgres_handlers(
            kernel.clone(),
            clock.clone(),
            Arc::new(cfg.clone()),
            service_create,
        ))
        .chain(service_handlers)
        .chain(crate::cx::handlers(cx.clone(), &cfg, Arc::clone(&kernel)))
        .chain(groups.handlers())
        // Each local replica's host-measured signals: a read of the node's records, cgroups and Incus. The host's cgroup
        // and process trees are read only while the metrics source is affirmatively this machine (explicit config or a
        // server-name match), never on the socket-path guess, which a host socket mounted in a container also passes.
        .chain(std::iter::once({
            let source = Arc::clone(&metrics_source);
            crate::replica_signals::ReplicaSignals::new(
                kernel.clone(),
                &cfg,
                // Wall time for `measuredAt`, and a monotonic time for ages a stepped wall clock cannot shorten.
                crate::replica_signals::system_clock(),
                Arc::new(move || {
                    let choice = source
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    choice.is_verified_local() && !choice.provisional
                }),
            )
            .map(|signals| signals.handler())
            .unwrap_or_else(|| ("replica_signals", absent_incus_handler("replica_signals")))
        }))
        .chain(crate::registry::registry_handlers(Arc::new(cfg.clone())))
        .chain(crate::handlers::tailscale_oauth_handlers(
            &kernel,
            Arc::new(cfg.clone()),
        ))
        .chain(crate::handlers::tenant_handlers(
            kernel.clone(),
            clock.clone(),
            Arc::new(cfg.clone()),
        ))
        .chain(crate::instance_move::handlers(moves))
        // Its approval host's GitHub page connects this node over the link: begin and disconnect from a github_link
        // proposal the owner approved (so it runs from here too), the returns for the flow that approval made.
        .chain(github_signer.as_ref().map(|signer| {
            (
                crate::github_handlers::LINK_VERB,
                crate::github_handlers::link_handler(
                    signer,
                    Arc::clone(&kernel),
                    github_link_origins(&cfg),
                ),
            )
        }))
        .collect();
    // The owner approval requests: the three verbs and the approval page share one store in the state directory.
    let approval_page = cfg
        .approval_origin
        .as_ref()
        .map(|origin| format!("{origin}{}", crate::page_gate::APPROVAL_PATH));
    let approval_requests = Arc::new(
        crate::approval_requests::ApprovalRequests::open(
            &cfg.state_dir,
            cfg.approval_origin.clone(),
            now_ms(),
        )
        .map_err(|e| Failure::Runtime(format!("the approval requests cannot be opened: {e}")))?,
    );
    // The kernel updater's schedule: it counts the cards that wait for the owner each minute (no update restarts this node
    // while one waits) and starts `arca update run` when a look is due.
    let waiting: crate::self_update::Waiting = {
        let kernel = Arc::clone(&kernel);
        let requests = Arc::clone(&approval_requests);
        Arc::new(move || crate::handlers::waiting_cards(&kernel, &requests, now_ms()))
    };
    crate::self_update::spawn_schedule(config_path.clone(), cfg.clone(), waiting)
        .map_err(|e| Failure::Runtime(e.to_string()))?;
    if let Some(signer) = &github_signer {
        for (verb, handler) in crate::github_handlers::handlers(signer) {
            server = server.handle(verb, handler);
        }
    }
    // Retire resources of removed runner pools before starting the configured pools.
    if kernel_mode && cx.is_none() {
        crate::runners::remove_gone_pools(&cfg).map_err(Failure::Runtime)?;
    }
    let mut runner_pools = match (&github_signer, runner_board) {
        (Some(signer), Some(board)) => {
            crate::runners::spawn(&cfg, &runner_owner, signer.clone(), board)
                .map_err(Failure::Runtime)?
        }
        _ => None,
    };
    for (verb, handler) in crate::approval_requests::handlers(
        Arc::clone(&kernel),
        clock.clone(),
        Arc::clone(&approval_requests),
    ) {
        server = server.handle(verb, handler);
    }
    for (verb, handler) in &action_handlers {
        if (*verb == "action_approve" && !relayed)
            || (*verb == "peer_keys_sync" && !keeps_peer_keys)
        {
            continue;
        }
        server = server.handle(verb, Arc::clone(handler));
    }
    let actions = ActionExecutor::new(action_handlers);
    let _ = action_slot.set(actions.clone());
    // MCP authorization: with an approval page, the page is the OAuth authorization server for `<origin>/mcp`, and the MCP
    // door also accepts the short-lived tokens it issues (see `crate::mcp_oauth`). The stored tokens work as before.
    let page_gate = door
        .clone()
        .filter(|door| door.twin().is_some())
        .map(|door| {
            let gate: crate::page_gate::PageGate = Arc::new(move || door.page_refusal());
            gate
        });
    let oauth = match &cfg.approval_origin {
        Some(origin) => Some(Arc::new(
            crate::mcp_oauth::OAuth::open(
                origin,
                &crate::page_gate::rp_id_of(origin),
                Arc::clone(&kernel),
                clock.clone(),
                &cfg.state_dir,
            )
            .map_err(|e| {
                Failure::Runtime(format!("the MCP authorization store cannot be opened: {e}"))
            })?
            .with_gate(page_gate.clone()),
        )),
        None => None,
    };
    if let Some(oauth) = &oauth {
        // While the owner's signed-in session is connected, the kernel holds waiting proposals open for it.
        if let Ok(mut kernel) = kernel.lock() {
            kernel.set_owner_session(oauth.owner_session());
        }
        server = server.oauth(
            Arc::clone(oauth) as Arc<dyn arca_mcp::IssuedTokens>,
            oauth.resource_metadata_url(),
        );
    }
    // The node's one admin token, and the owner's signed-in session (an app connected with `approvals`), may approve a
    // waiting proposal from the terminal of a client that can ask.
    if kernel_mode {
        server = server.terminal_approval(Arc::new(crate::handlers::TerminalApproval {
            kernel: Arc::clone(&kernel),
            clock: clock.clone(),
            actions: actions.clone(),
            oauth: oauth.clone(),
        }));
    }
    // Everything that waits for the owner, and, in the owner's signed-in session, a question for each plan.
    server = server.handle(
        crate::handlers::OWNER_APPROVAL_PENDING,
        Arc::new(crate::handlers::OwnerApprovalPending {
            kernel: Arc::clone(&kernel),
            clock: clock.clone(),
            requests: Arc::clone(&approval_requests),
            oauth: oauth.clone(),
            page: approval_page.clone(),
        }),
    );
    let linked_hosts = cfg
        .approval
        .as_ref()
        .map(|approval| approval.linked_hosts.clone())
        .unwrap_or_default();
    // A read or a proposal that names a linked node (`node`) is relayed to it by the door, after the caller is checked here.
    if !linked_hosts.is_empty() {
        server = server.linked_nodes(Arc::new(crate::linked::LinkedNodes {
            hosts: linked_hosts.clone(),
        }));
    }
    let fleet = cfg.fleet.enabled.then(|| {
        Arc::new(crate::fleet::Fleet::new(
            cfg.fleet.clone(),
            cx.clone(),
            gpu_services.clone(),
        ))
    });
    if let Some(fleet) = &fleet {
        let hub = fleet.hub();
        server = server.canvas_fleet_stream(move |headers| hub.response(headers));
    }
    let mut router = server.router();
    if let Some(cx) = &cx {
        router = router.merge(crate::cx::router(cx.clone(), tokens.clone()));
    }
    // The page host keeps its own passkey list in sync on each linked host that asks for it: now, every ten minutes, and
    // when the approval page asks.
    let peer_sync = (cfg.approval_origin.is_some() && !linked_hosts.is_empty())
        .then(|| crate::peer_sync::PeerSyncer::new(Arc::clone(&kernel), linked_hosts.clone()));
    if let Some(syncer) = &peer_sync {
        syncer
            .clone()
            .spawn()
            .map_err(|e| Failure::Runtime(e.to_string()))?;
    }
    // The one line that prints the first passkey's setup code on a terminal of this machine, with this node's own
    // config by its whole path: the page shows it where it says the machine has no screen.
    let page = crate::page_gate::PageRoutes::new(
        &cfg,
        &config_path,
        Arc::clone(&kernel),
        clock.clone(),
        crate::page_gate::PageAttachments {
            actions,
            reach: reach_reads,
            requests: Arc::clone(&approval_requests),
            linked_hosts,
            peer_sync,
            github: github_signer.clone(),
            gate: page_gate,
        },
    );
    // The services socket serves the MCP routes alone: a service with kernel access connects to it, and it never
    // carries the approval page, whose routes need no token. It is taken here, before the page is merged anywhere.
    let services_router = router.clone();
    // The push intake goes wherever the page goes: a person's service reaches it at the page's own origin. So does the
    // MCP authorization server, whose issuer is the page's origin.
    let with_page = |trust_forwarded_for: bool| match &page {
        Some(page) => {
            let mut merged = router.clone().merge(if trust_forwarded_for {
                page.proxied.clone()
            } else {
                page.direct.clone()
            });
            if let Some(signer) = &github_signer {
                merged = merged.merge(crate::github_page::intake_router(signer.clone()));
            }
            if let Some(oauth) = &oauth {
                merged = merged.merge(oauth.router());
            }
            merged
        }
        None => router.clone(),
    };
    // Where the page is served depends on its origin. An https page is reached through the tailnet listener or a
    // reverse proxy, and never on the loopback listener, where a browser could not use it and every process of the
    // machine could read its cards. The page of this machine alone (`http://localhost:<port>`) is the opposite: it
    // is on the loopback listener, behind that listener's Host rule, and on no address another machine reaches.
    let local_page = config::page_is_local(&cfg);
    let (loopback_router, tailnet_router, proxy_router) = if local_page {
        (with_page(false), router.clone(), router.clone())
    } else {
        let shared = crate::ui_embed::shared_router();
        if page.is_some() {
            (
                router.clone(),
                with_page(false).merge(shared.clone()),
                with_page(true).merge(shared),
            )
        } else {
            (router.clone(), router.clone(), router.clone())
        }
    };
    let local = Arc::new(
        crate::local_onboard::LocalOnboard::new(
            &cfg,
            cfg.link
                .as_ref()
                .and_then(|link| link.name.clone())
                .or_else(|| cfg.serve_host.clone())
                .unwrap_or_else(|| kernel.lock().expect("kernel open").host().to_owned()),
            {
                let kernel = Arc::clone(&kernel);
                move || {
                    kernel.lock().is_ok_and(|kernel| {
                        kernel
                            .retained_entries()
                            .is_ok_and(|entries| !entries.is_empty())
                    })
                }
            },
            {
                let kernel = Arc::clone(&kernel);
                move || {
                    let kernel = kernel.try_lock().ok()?;
                    Some(crate::local_onboard::ServiceFacts::from_entries(
                        kernel.entries(),
                    ))
                }
            },
        )
        .with_fleet(fleet),
    );
    let local_router = Arc::clone(&local).router();
    let loopback_router = loopback_router.merge(local_router.clone());
    // The unix socket carries the page as before, and alone carries the setup code for a terminal of the node's user.
    let router = match (&page, &oauth) {
        (Some(page), Some(oauth)) => with_page(false)
            .merge(page.local.clone())
            .merge(oauth.local_router()),
        (Some(page), None) => with_page(false).merge(page.local.clone()),
        _ => router,
    };
    let router = router.merge(Arc::clone(&local).unix_router(local_router));

    let pid_path = cfg.state_dir.join(SERVE_PID_FILE);
    let reload_path = cfg.state_dir.join(SERVE_RELOAD_FILE);
    let unix_path = cfg.listen.unix.clone();
    // While the owner's signed-in session is connected, the waiting proposals are moved forward every minute, so none
    // lapses while it can be asked; with none connected, nothing moves.
    let hold_kernel = oauth.as_ref().map(|_| Arc::clone(&kernel));
    let ingress = if cfg.incus.is_none() {
        let routes = kernel.lock().expect("kernel open").http_routes();
        let _runtime = runtime.enter();
        Some(
            crate::http_ingress::Ingress::bind(cfg.clone(), routes, workloads.clone())
                .map_err(|error| Failure::Runtime(format!("HTTP ingress: {error}")))?,
        )
    } else {
        None
    };
    let outcome: io::Result<()> = runtime.block_on(async {
        if let Some(cx) = &cx {
            cx.maintain();
        }
        if let Some(writer) = repository_secrets {
            writer.spawn_repository_refresh()?;
        }
        if let Some(kernel) = hold_kernel {
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
                loop {
                    tick.tick().await;
                    if let Ok(mut kernel) = kernel.lock() {
                        kernel.hold_proposals(now_ms());
                    }
                }
            });
        }
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let reload_tokens = tokens.clone();
        let reload_dir = cfg.tokens.hash_dir.clone();
        let reload_record = reload_path.clone();
        // This process holds the state directory alone by now, so a reload record in it is an older node's. It goes
        // here, before the task below can record a reload of this node: a hangup that arrived during the start is
        // answered the moment that task runs, and its record must not be taken for an older node's and removed.
        clear_reload_record(&reload_record);
        tokio::spawn(async move {
            // Each reload is numbered and recorded, so `arca token reload` can say what its signal did, not only that it
            // was sent.
            let mut seq: u64 = 0;
            while hangup.recv().await.is_some() {
                seq += 1;
                let tokens = match reload_tokens.reload(&reload_dir) {
                    Ok(count) => {
                        eprintln!("arca: {count} token(s) reloaded");
                        say_ignored_tokens(&reload_tokens);
                        Some(count)
                    }
                    Err(error) => {
                        eprintln!("arca: the token store was not reloaded: {error}");
                        None
                    }
                };
                let record = ReloadRecord {
                    pid: std::process::id(),
                    seq,
                    tokens,
                };
                if let Err(error) = write_private(&reload_record, &record.line()) {
                    eprintln!(
                        "arca: the reload was not recorded in {}: {error}",
                        reload_record.display()
                    );
                }
            }
        });
        let stop = async {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
        };
        // A listener the config does not name is a future that never ends, so the first listener to fail, or the first
        // signal, stops them all. The loopback listener is the exception: its port is one any program of the machine
        // can hold first, so a bind that fails is reported and tried again, and never stops the others.
        let twin = door.as_ref().and_then(crate::handlers::LoopbackDoor::twin);
        let loopback = async {
            match (cfg.listen.loopback, door) {
                (Some(addr), Some(door)) => {
                    serve_loopback(loopback_router.clone(), addr, move |error| {
                        door.report(error)
                    })
                    .await
                }
                _ => std::future::pending().await,
            }
        };
        // The same routes under the same rules on the port's other loopback address, for a localhost page.
        let loopback_twin = async {
            match twin {
                Some(twin) => {
                    serve_loopback(loopback_router.clone(), twin.addr(), move |error| {
                        twin.report(error)
                    })
                    .await
                }
                None => std::future::pending().await,
            }
        };
        let tailnet = async {
            match cfg.listen.tailnet {
                Some(addr) => serve_tailnet(tailnet_router.clone(), addr).await,
                None => std::future::pending().await,
            }
        };
        let proxy = async {
            match cfg.listen.proxy {
                Some(proxy) => serve_proxy(proxy_router.clone(), proxy.addr, proxy.peer).await,
                None => std::future::pending().await,
            }
        };
        let services = async {
            match &cfg.listen.services {
                Some(path) => serve_services(services_router.clone(), path).await,
                None => std::future::pending().await,
            }
        };
        let workload_listener = async {
            match &workloads {
                Some(workloads) => workloads.serve().await,
                None => std::future::pending().await,
            }
        };
        let http_listener = async {
            match &ingress {
                Some(ingress) => ingress.serve().await,
                None => std::future::pending().await,
            }
        };
        let resume = Arc::clone(&local);
        let resume_link = tokio::spawn(async move { resume.resume_link().await });
        let result = tokio::select! {
            // Publish the pid only after this process owns the socket and its console token is written and synced,
            // before any request is served. A refused start never touches a live node's token file; a token write
            // failure stops the start without publishing a pid.
            result = serve_unix_bound(router.clone(), &unix_path, || {
                match &console {
                    Some(console) => console.write().map(|()| {
                        eprintln!(
                            "arca: the console's token is in {} (viewer, limited to {})",
                            console.path().display(),
                            crate::console::CONSOLE_TOOLS.join(", ")
                        );
                    }).map_err(|error| io::Error::new(
                        error.kind(),
                        format!("the console's token file was not written: {error}"),
                    )),
                    None => Ok(()),
                }?;
                publish_pid(&pid_path);
                Ok(())
            }) => result,
            result = loopback => result,
            result = loopback_twin => result,
            result = tailnet => result,
            result = proxy => result,
            result = services => result,
            result = workload_listener => result,
            result = http_listener => result,
            () = stop => Ok(()),
        };
        let stop_apps = async {
            if let Some(workloads) = &workloads {
                workloads.shutdown().await;
            }
        };
        let stop_guests = async {
            if let Some(guests) = guests {
                let _ = tokio::task::spawn_blocking(move || guests.end_with_host()).await;
            }
        };
        tokio::join!(stop_work(stop_apps, runner_pools.take()), stop_guests);
        resume_link.abort();
        let _ = resume_link.await;
        local.shutdown_link().await;
        result
    });
    remove_own_pid(&pid_path);
    remove_own_pid(&reload_path);
    // The token in the file dies with this process, so the file goes too: on a clean stop and on a failed one alike.
    if let Some(console) = &console {
        console.remove_own();
    }
    match outcome {
        Ok(()) => {
            remove_own_socket(&cfg.listen.unix);
            if let Some(path) = &cfg.listen.services {
                remove_own_socket(path);
            }
            Ok(None)
        }
        Err(e) => Err(Failure::Runtime(format!("the server stopped: {e}"))),
    }
}

/// Stops what the node runs, side by side: its apps, and its runner pools, which close their GitHub sessions within
/// [`crate::runners::STOP_WAIT`]. A session left open would refuse the next start's with 409 for minutes.
async fn stop_work(
    stop_apps: impl Future<Output = ()>,
    pools: Option<crate::runners::RunnerPools>,
) {
    let stop_pools = async {
        if let Some(pools) = pools {
            pools.stop(crate::runners::STOP_WAIT).await;
        }
    };
    tokio::join!(stop_apps, stop_pools);
}

/// One reload of the token store, as `serve` records it in [`SERVE_RELOAD_FILE`]: which process reloaded, its count of
/// reloads so far, and how many tokens it holds now, or `None` when the token directory could not be read and the node
/// keeps the tokens it had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReloadRecord {
    pub pid: u32,
    pub seq: u64,
    pub tokens: Option<usize>,
}

impl ReloadRecord {
    /// The record as its one line: `<pid> <seq> ok <tokens>` or `<pid> <seq> failed`.
    fn line(&self) -> String {
        match self.tokens {
            Some(tokens) => format!("{} {} ok {tokens}\n", self.pid, self.seq),
            None => format!("{} {} failed\n", self.pid, self.seq),
        }
    }

    /// The record in the file at `path`, when it holds one whole line of one. A file that is missing, half written or
    /// anything else is no record.
    pub(crate) fn read(path: &Path) -> Option<ReloadRecord> {
        let text = fs::read_to_string(path).ok()?;
        let line = text.strip_suffix('\n')?;
        let fields: Vec<&str> = line.split(' ').collect();
        let (pid, seq) = (fields.first()?.parse().ok()?, fields.get(1)?.parse().ok()?);
        let tokens = match fields.get(2..)? {
            ["ok", tokens] => Some(tokens.parse().ok()?),
            ["failed"] => None,
            _ => return None,
        };
        Some(ReloadRecord { pid, seq, tokens })
    }
}

/// Writes `text` as the whole of the file at `path`: a regular file of mode 0600, never through a link.
fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(PID_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path holds something other than a regular file",
        ));
    }
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// Publishes this process's pid in the file at `path`, once its listener is bound. A failure is said once, on stderr, and
/// does not stop the node: `arca token reload` and `arca token revoke` still find it by its command line.
fn publish_pid(path: &Path) {
    if let Err(error) = write_private(path, &format!("{}\n", std::process::id())) {
        eprintln!(
            "arca: the pid file {} was not written ({error}); arca token reload and revoke still find this node by its command line",
            path.display()
        );
    }
}

/// Removes the reload record a node that ran before left in `path`. It is called once, before this node can record a
/// reload of its own, and never after. A failure other than "no such file" is said once.
fn clear_reload_record(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => eprintln!(
            "arca: the older reload record {} was not removed ({error})",
            path.display()
        ),
    }
}

/// Removes `path` only when it still names this process (its first field is this pid), so a second server cannot delete
/// the first one's file. It serves the pid file and the reload record alike.
fn remove_own_pid(path: &Path) {
    let own = std::process::id().to_string();
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    if fs::read_to_string(path)
        .ok()
        .is_some_and(|text| text.split_whitespace().next() == Some(own.as_str()))
    {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod pid_tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arca-pid-{}-{}-{tag}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::create_dir_all(&dir).expect("scratch");
        fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("0700");
        dir
    }

    #[test]
    fn the_pid_is_published_with_private_permissions_and_never_through_a_link() {
        let dir = scratch("publish");
        let path = dir.join(SERVE_PID_FILE);
        publish_pid(&path);
        assert_eq!(
            fs::read_to_string(&path).expect("pid"),
            format!("{}\n", std::process::id())
        );
        assert_eq!(fs::metadata(&path).expect("metadata").mode() & 0o777, 0o600);
        // A link at the path is refused, and what it points at is left alone: the failure is an error, not a silence.
        let target = dir.join("elsewhere");
        fs::write(&target, "untouched\n").expect("target");
        let link = dir.join("linked.pid");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        assert!(write_private(&link, "1\n").is_err());
        assert_eq!(fs::read_to_string(&target).expect("target"), "untouched\n");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_reload_record_reads_back_whole_and_a_half_written_one_is_no_record() {
        let dir = scratch("reload-record");
        let path = dir.join(SERVE_RELOAD_FILE);
        assert_eq!(ReloadRecord::read(&path), None, "no file is no record");
        for record in [
            ReloadRecord {
                pid: 4242,
                seq: 3,
                tokens: Some(2),
            },
            ReloadRecord {
                pid: 4242,
                seq: 4,
                tokens: None,
            },
        ] {
            write_private(&path, &record.line()).expect("write");
            assert_eq!(ReloadRecord::read(&path), Some(record));
        }
        for partial in [
            "",
            "4242 5 ok 1",
            "4242 5 ok\n",
            "4242 five ok 1\n",
            "4242 5 ok 1 extra\n",
        ] {
            fs::write(&path, partial).expect("partial");
            assert_eq!(ReloadRecord::read(&path), None, "{partial:?}");
        }
        // Its own record goes with the process, and another process's stays.
        write_private(&path, "999999 1 ok 1\n").expect("other");
        remove_own_pid(&path);
        assert!(path.exists(), "another server's record stays");
        let own = ReloadRecord {
            pid: std::process::id(),
            seq: 1,
            tokens: Some(1),
        };
        write_private(&path, &own.line()).expect("own");
        remove_own_pid(&path);
        assert!(!path.exists(), "this process removes its own record");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_second_server_pid_file_is_not_removed_by_this_process() {
        let dir = scratch("remove");
        let path = dir.join(SERVE_PID_FILE);
        fs::write(&path, "999999\n").expect("other pid");
        remove_own_pid(&path);
        assert!(path.exists(), "the other server's pid file stays");
        fs::write(&path, format!("{}\n", std::process::id())).expect("own pid");
        remove_own_pid(&path);
        assert!(!path.exists(), "this process removes its own pid file");
        let _ = fs::remove_dir_all(dir);
    }
}

/// The state directory must be a real directory, not a link, owned by this user, and private to its owner (mode 0700). It is
/// checked before the node key is created in it, so a key is never written into a directory another user can read.
fn check_state_dir(dir: &Path) -> Result<(), Failure> {
    let uid = arca_approval::effective_uid().map_err(approval_failure)?;
    check_state_dir_owned_by(dir, uid)
}

/// [`check_state_dir`] for a directory that must be owned by `uid`.
fn check_state_dir_owned_by(dir: &Path, uid: u32) -> Result<(), Failure> {
    let meta = fs::symlink_metadata(dir).map_err(|_| {
        Failure::Config(format!("the state directory {} is missing", dir.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Failure::Config(format!(
            "the state directory {} is not a directory",
            dir.display()
        )));
    }
    if meta.uid() != uid {
        return Err(Failure::Config(format!(
            "the state directory {} is not owned by this user",
            dir.display()
        )));
    }
    if meta.permissions().mode() & 0o777 != 0o700 {
        return Err(Failure::Config(format!(
            "the state directory {} must be mode 0700",
            dir.display()
        )));
    }
    Ok(())
}

/// The owner keys this kernel trusts for the approval namespace: the SSH hardware keys of the signers file and the passkeys
/// of the passkeys file, with the passkeys' sign counts in the state directory. A signers file that cannot be trusted stops
/// the start. A passkeys file that cannot be trusted or read refuses every passkey approval, and the SSH keys still verify.
/// Its refusal names the file, the rule and at most a line number, never a key. A test passkeys file named outside a scratch
/// kernel stops the start.
fn owner_keys(
    cfg: &NodeConfig,
    foreign: ForeignPasskeys,
    peers: Vec<PeerPasskeys>,
) -> Result<OwnerKeys, Failure> {
    let ssh = SshSigVerifier::new(owner_signers(cfg)?);
    let test: Option<PathBuf> = std::env::var_os(TEST_PASSKEYS_ENV).map(PathBuf::from);
    let (path, trust) =
        passkeys_trust(cfg.kernel.scratch, &cfg.kernel.projects, test).map_err(approval_failure)?;
    let counts =
        FileSignCounts::open(&cfg.state_dir.join(PASSKEY_COUNTS_FILE)).map_err(approval_failure)?;
    let loaded = (|| -> Result<Vec<PasskeyLine>, ApprovalRefusal> {
        let mut lines = load_passkeys(&path, &trust)?;
        let state_path = cfg.state_dir.join(STATE_PASSKEYS_FILE);
        let state_lines = load_state_passkeys(&state_path)?;
        for line in state_lines {
            if lines.iter().any(|seen| {
                seen.credential_id == line.credential_id || seen.fingerprint == line.fingerprint
            }) {
                return Err(ApprovalRefusal::Untrusted(
                    "a credential id or public key is in both passkeys files".to_string(),
                ));
            }
            lines.push(line);
        }
        Ok(lines)
    })();
    let passkeys = match loaded {
        Ok(lines) => PasskeyVerifier::new(lines, counts)
            .with_foreign(foreign)
            .with_pages(
                cfg.approval
                    .as_ref()
                    .map_or_else(Vec::new, |approval| approval.pages.clone()),
            ),
        Err(refusal) => {
            eprintln!("arca: every passkey approval is refused: {refusal}");
            PasskeyVerifier::refusing(refusal)
        }
    };
    let passkeys = peers.into_iter().fold(passkeys, PasskeyVerifier::with_peer);
    Ok(OwnerKeys::new(ssh, passkeys))
}

/// The other kernels' passkeys files this kernel also trusts for approvals, from `approval.trustOwnerKeysFrom`, for the
/// origins `approval.origins` lists. No `approval` key trusts none. Each file's state at start is logged by path and count
/// only; `arca_status` reports the latest read by index and file name.
fn foreign_passkeys(cfg: &NodeConfig) -> ForeignPasskeys {
    let Some(approval) = &cfg.approval else {
        return ForeignPasskeys::default();
    };
    let foreign = ForeignPasskeys::new(
        approval.trust_owner_keys_from.clone(),
        approval.origins.clone(),
    );
    for state in foreign.load().1 {
        match &state.reason {
            None => eprintln!(
                "arca: {} owner passkey(s) trusted from {}",
                state.keys,
                state.path.display()
            ),
            Some(reason) => eprintln!(
                "arca: no owner passkey is trusted from {}: {reason}",
                state.path.display()
            ),
        }
    }
    foreign
}

/// The passkeys other machines' page hosts keep in sync here, one value per `approval.peerKeys` source in the config's
/// order. The first source (or the single object) keeps the state directory's `peer-passkeys` file, each further one
/// `peer-passkeys-<from>`. No `peerKeys` keeps none. Each file's state at start is logged by count only, never a line or a
/// key.
fn peer_passkeys(cfg: &NodeConfig) -> Vec<PeerPasskeys> {
    let Some(config) = cfg
        .approval
        .as_ref()
        .and_then(|approval| approval.peer_keys.as_ref())
    else {
        return Vec::new();
    };
    config
        .sources()
        .iter()
        .enumerate()
        .map(|(index, source)| {
            let peer = PeerPasskeys::new(
                cfg.state_dir.join(peer_file_name(index, &source.from)),
                source.from.clone(),
                source.origins.clone(),
            );
            let state = peer.load().1;
            match state.reason {
                None => eprintln!(
                    "arca: {} passkey(s) of {} trusted for approvals",
                    state.keys, source.from
                ),
                Some(reason) => {
                    eprintln!("arca: no passkey of {} is trusted: {reason}", source.from)
                }
            }
            peer
        })
        .collect()
}

/// The page origins `github_link` takes steps from: the origins whose owner passkeys this kernel trusts for approvals, which are
/// `approval.origins` when `approval.trustOwnerKeysFrom` names a file, and each `approval.peerKeys` source's origins. None
/// without an `approval` key: then no page connects this node over the link.
pub fn github_link_origins(cfg: &NodeConfig) -> Vec<String> {
    let Some(approval) = cfg.approval.as_ref() else {
        return Vec::new();
    };
    let mut origins = if approval.trust_owner_keys_from.is_empty() {
        Vec::new()
    } else {
        approval.origins.clone()
    };
    if let Some(peers) = &approval.peer_keys {
        for source in peers.sources() {
            origins.extend(source.origins.iter().cloned());
        }
    }
    origins.sort();
    origins.dedup();
    origins
}

/// Whether this kernel accepts approvals another page hands it: it trusts another page host's passkeys, or its config names
/// another page of the owner's (`approval.pages`). Only then is `action_approve` served.
pub fn accepts_relayed_approvals(cfg: &NodeConfig) -> bool {
    trusts_another_page_host(cfg)
        || cfg
            .approval
            .as_ref()
            .is_some_and(|approval| !approval.pages.is_empty())
}

/// Whether this kernel trusts another page host's passkeys: its `approval` key names at least one passkeys file to trust, or
/// keeps another machine's page host's passkeys. Then its cards can be approved with no passkey of its own.
pub fn trusts_another_page_host(cfg: &NodeConfig) -> bool {
    cfg.approval.as_ref().is_some_and(|approval| {
        !approval.trust_owner_keys_from.is_empty() || approval.peer_keys.is_some()
    })
}

/// The verbs this kernel serves: the whole table, less `action_approve` when it accepts no relayed approval and less
/// `peer_keys_sync` when it keeps no peer passkeys. A smaller table is built once at start and lives as long as the process.
fn served_verbs(relayed: bool, peer_keys: bool) -> &'static [arca_api::Verb] {
    if relayed && peer_keys && cfg!(feature = "provider-reads") {
        return verbs();
    }
    let table: Vec<arca_api::Verb> = verbs()
        .iter()
        .filter(|verb| {
            cfg!(feature = "provider-reads")
                || !arca_api::verbs::PROVIDER_READS.contains(&verb.name)
        })
        .filter(|verb| relayed || verb.name != "action_approve")
        .filter(|verb| peer_keys || verb.name != "peer_keys_sync")
        .copied()
        .collect();
    Box::leak(table.into_boxed_slice())
}

/// The owner signing keys this kernel trusts for the approval namespace. A signers file that is not there is no key at all, so
/// every approval is refused. Only the count of kept keys is ever logged, by the caller, never the keys.
fn owner_signers(cfg: &NodeConfig) -> Result<Vec<SignerLine>, Failure> {
    let test: Option<PathBuf> = std::env::var_os(TEST_SIGNERS_ENV).map(PathBuf::from);
    let (path, trust) =
        signers_trust(cfg.kernel.scratch, &cfg.kernel.projects, test).map_err(approval_failure)?;
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        _ => load_signers(&path, &trust).map_err(approval_failure),
    }
}

/// The host name the approval statements name: the config's approval host when one is set, else the system's host name.
pub(crate) fn approval_host(cfg: &NodeConfig) -> Result<String, Failure> {
    if let Some(host) = &cfg.approval_host {
        return Ok(host.clone());
    }
    let text = fs::read_to_string(SYSTEM_HOSTNAME)
        .map_err(|_| Failure::Runtime("the system host name cannot be read".to_string()))?;
    let host = text.trim().to_string();
    if !config::host_name_ok(&host) {
        return Err(Failure::Config(
            "the system host name is not a host name; set approvalHost in the config".to_string(),
        ));
    }
    Ok(host)
}

/// The provider the reconciler writes through. A node with kernel projects writes through the Incus writer, which serves only
/// those projects. A node with none reads only, so no removal can reach Incus.
fn write_provider(
    cfg: &NodeConfig,
    kernel_mode: bool,
    tenants: arca_providers::incus::TenantProjects,
) -> impl FnOnce(RetainedSet) -> Result<Box<dyn Provider + Send>, KernelError> {
    let socket = cfg.incus.as_ref().map(|incus| incus.socket.clone());
    let secrets = cfg.state_dir.join(SECRETS_DIR);
    let family = Family {
        projects: cfg.kernel.projects.clone(),
        scratch: cfg.kernel.scratch,
        droidd_projects: cfg.kernel.droidd_projects.clone(),
        reserved_cidrs: cfg.kernel.reserved_cidrs.clone(),
    };
    move |retained| {
        let Some(socket) = socket else {
            return Ok(Box::new(crate::handlers::NoIncusProvider));
        };
        if kernel_mode {
            let provider = IncusProvider::new(socket, family, secrets, retained)
                .map_err(|refusal| KernelError::Plugin(refusal.to_string()))?
                .with_tenants(tenants);
            return Ok(Box::new(provider));
        }
        Ok(Box::new(ReadOnlyIncusProvider::new(UnixIncus::new(socket))))
    }
}

/// A kernel that will not open, as a start's failure. A provider the family refuses is a config failure; a held state directory
/// or a state that does not verify is a runtime failure.
fn kernel_failure(error: KernelError) -> Failure {
    match error {
        KernelError::Plugin(text) => Failure::Config(text),
        KernelError::Locked { .. } => {
            Failure::Runtime("the state directory is held by another arca process".to_string())
        }
        other => Failure::Runtime(other.to_string()),
    }
}

/// An approval refusal at start, as a failure of start. A file that cannot be trusted is a config failure.
fn approval_failure(error: ApprovalRefusal) -> Failure {
    match error {
        ApprovalRefusal::Untrusted(_) => Failure::Config(error.to_string()),
        other => Failure::Runtime(other.to_string()),
    }
}

/// One line for each token file the store left out when it was last read: a file under the name approved actions
/// run under, and a file the store skipped ([`TokenStore::skipped`]). The node runs without them, and each line says why.
fn say_ignored_tokens(tokens: &TokenStore) {
    for file in tokens.ignored() {
        eprintln!(
            "arca: token file {file} is ignored: it uses the name an action runs under once the owner approved it, so no token of that name is accepted. Remove it with: arca token revoke {}",
            arca_mcp::auth::APPROVED_ACTION_ID
        );
    }
    for (file, why) in tokens.skipped() {
        eprintln!(
            "arca: token file {file} is left out, so its token is refused: {why}. The other tokens are loaded"
        );
    }
}

/// The token store's refusals as exits. A directory that cannot be read is an I/O failure (exit 1). A directory or file that
/// is unsafe, missing or malformed is a config failure (exit 2), and the message says what to change.
fn token_failure(error: TokenStoreError) -> Failure {
    match &error {
        TokenStoreError::Io { .. } => Failure::Runtime(error.to_string()),
        TokenStoreError::UnsafeDir { reason } => Failure::Config(format!(
            "the token directory {reason}; use mode 0700 or 0500, owned by this user"
        )),
        _ => Failure::Config(error.to_string()),
    }
}

/// A store that refuses to open or start, as a failure of start (exit 1).
fn store_failure(error: arca_store::StoreError) -> Failure {
    Failure::Runtime(error.to_string())
}

/// An `alerts.json` that cannot be read or is refused, as a config failure (exit 2). The message names a key, never a value.
fn rules_failure(error: RulesError) -> Failure {
    Failure::Config(error.to_string())
}

/// The latency targets `alerts.json` names, in the order the gauge writes them. A target that is not named is not probed.
fn probe_targets(probes: &Probes) -> Vec<(ProbeTarget, SocketAddr)> {
    [
        (ProbeTarget::Gateway, probes.gateway),
        (ProbeTarget::Internet, probes.internet),
        (ProbeTarget::Relay, probes.relay),
    ]
    .into_iter()
    .filter_map(|(target, addr)| addr.map(|addr| (target, addr)))
    .collect()
}

/// Ticks on a background thread, first at once and then every [`SAMPLE_INTERVAL`], for the life of the process. Each tick's
/// sample and alerts are published as soon as they are taken.
fn spawn_sampler(
    mut ticker: Ticker<Store, impl arca_incus::IncusRead + 'static>,
) -> io::Result<()> {
    thread::Builder::new()
        .name("arca-sampler".to_string())
        .spawn(move || {
            loop {
                ticker.tick(now_ms());
                thread::sleep(SAMPLE_INTERVAL);
            }
        })?;
    Ok(())
}

/// Removes the server's socket after it stops, but only when nothing answers on it. A socket another server listens on is
/// left alone.
fn remove_own_socket(path: &Path) {
    let is_socket = fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket());
    let refused = matches!(
        UnixStream::connect(path),
        Err(ref e) if e.kind() == io::ErrorKind::ConnectionRefused
    );
    if is_socket && refused {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn serve_worker_threads_respects_parallelism_and_caps_at_eight() {
        for (parallelism, expected) in [(1, 1), (2, 2), (4, 4), (8, 8), (64, 8), (96, 8), (128, 8)]
        {
            assert_eq!(
                serve_worker_threads(parallelism),
                expected,
                "{parallelism} CPUs"
            );
        }
    }

    #[test]
    fn serve_runtime_builds_with_bounded_workers() {
        for (parallelism, expected) in [(96, 8), (1, 1)] {
            let runtime = serve_runtime(parallelism).expect("the serve runtime builds");
            assert_eq!(runtime.metrics().num_workers(), expected);
        }
    }

    /// A directory under the default temporary directory, mode 0700, removed on drop.
    struct StateDir(PathBuf);

    impl StateDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("arca-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).expect("the directory is created");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode 0700");
            Self(dir)
        }
    }

    impl Drop for StateDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// What a stop signal ends `serve` with: the apps and the runner pools stop side by side, and GitHub has no session
    /// of this node's open when it is done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stopping_serve_closes_the_runner_pools_sessions() {
        use arca_runners::access::RegistrationAccess;
        use arca_runners::fake::{FakeGitHub, FakeLauncher};
        use arca_runners::scaleset::Http;
        use arca_runners::{PoolConfig, Secret, SignInBoard};
        use std::time::{Duration, Instant};

        const LABEL: &str = "acme-4vcpu-ubuntu-2404";
        let dir = StateDir::new("serve-stop-runners");
        // The second pass is a GitHub that never answers the close: the stop is bounded all the same.
        for answers in [true, false] {
            let github = FakeGitHub::start("fake-token").await.expect("fake GitHub");
            if !answers {
                github.fail_calls("DELETE", "/sessions/", None, usize::MAX);
            }
            let access = RegistrationAccess::new(
                Http::new().expect("http"),
                github.api_url(),
                "https://github.com/acme",
                Secret::new("fake-token"),
            )
            .expect("access");
            let pool: PoolConfig = serde_json::from_value(serde_json::json!({
                "name": "acme", "binding": "acme-org", "url": "https://github.com/acme", "runnerGroupId": 3,
                "budget": { "cpu": 8, "memory": "32GiB" }, "project": "runners", "image": "runner/image",
                "classes": [{ "labels": [LABEL], "cpu": 4, "memory": "16GiB", "max": 2 }]
            }))
            .expect("a pool");
            let launcher = Arc::new(FakeLauncher::new(github.clone()));
            let pools = crate::runners::start_pools(
                vec![pool],
                dir.0.join(format!("runners-{answers}")),
                Arc::new(access),
                SignInBoard::new(),
                "node-a",
                move |_| Ok(Arc::clone(&launcher)),
            )
            .expect("the pools start");
            let opened = Instant::now();
            while !github.session_open(LABEL) {
                assert!(opened.elapsed() < Duration::from_secs(30), "the session");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let apps_stopped = std::sync::atomic::AtomicBool::new(false);
            let stopping = Instant::now();
            stop_work(
                async { apps_stopped.store(true, std::sync::atomic::Ordering::SeqCst) },
                Some(pools),
            )
            .await;
            assert!(apps_stopped.load(std::sync::atomic::Ordering::SeqCst));
            assert_eq!(github.session_open(LABEL), !answers);
            let took = stopping.elapsed();
            assert!(took < Duration::from_secs(15), "{took:?}");
            // The apps were done at once: only a stop that waits for the pools lasts as long as the close may take.
            assert!(answers || took > Duration::from_secs(4), "{took:?}");
        }
    }

    #[test]
    fn an_incus_free_tick_serves_native_os_update_and_health_metrics() {
        use arca_alerts::{
            eval::{Inputs, Rules},
            export,
        };
        use arca_mcp::{Caller, ToolHandler};
        use arca_metrics::{Sampler, SamplerConfig, smart, sysupdate::SysupdateSource};
        use serde_json::json;

        struct SystemdFixture;
        impl SysupdateSource for SystemdFixture {
            fn installed_versions(&self) -> Option<Value> {
                Some(json!({"current": "202611030000", "all": ["202611030000", "202611020000"]}))
            }
            fn boot_status(&self) -> Option<String> {
                Some("good".into())
            }
            fn booted_version(&self) -> Option<String> {
                Some("202611020000".into())
            }
        }

        const AT: u64 = 1_793_527_200_000;
        let dir = StateDir::new("native-os-update");
        let sys = dir.0.join("sys");
        let secureboot =
            sys.join("firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        fs::create_dir_all(secureboot.parent().unwrap()).unwrap();
        fs::write(&secureboot, [7, 0, 0, 0, 1]).unwrap();
        let tpm = sys.join("class/tpm/tpm0");
        fs::create_dir_all(&tpm).unwrap();
        fs::write(tpm.join("tpm_version_major"), "2").unwrap();
        std::os::unix::fs::symlink("..", tpm.join("device")).unwrap();
        let metadata = dir.0.join("os-update-state.json");
        fs::write(
            &metadata,
            json!({
                "channel": "stable", "check_frequency": "6h", "automatic": true,
                "last_check": AT, "last_result": "success",
            })
            .to_string(),
        )
        .unwrap();

        let sampler = Sampler::<UnixIncus>::with_optional_incus(
            SamplerConfig {
                proc_root: dir.0.join("proc"),
                sys_root: sys,
                pools: Vec::new(),
                interval_ms: 5_000,
                history_minutes: 60,
                incus_local: true,
                mode_retry: None,
            },
            None,
        )
        .with_native_readers(Arc::new(SystemdFixture), metadata, dir.0.join("by-id"));
        let store = Store::open(&dir.0, AT).unwrap().store;
        let engine = Engine::start(store, Rules::default(), false, AT).unwrap();
        let state = OsUpdatePublished::default();
        let alerts = AlertsPublished::default();
        let published = Published::default();
        let mut ticker = Ticker::new(sampler, engine, published.clone(), alerts.clone())
            .with_os_update(state.clone());
        ticker.tick(AT);
        let handler = OsUpdateHandler { published: state };
        let caller = Caller {
            token_id: "viewer".into(),
            scope: arca_api::Scope::Viewer,
            tools: None,
            limits: Default::default(),
        };
        let actual = handler.call(json!({}), &caller).unwrap();
        let schema = (arca_api::verb("os_update").unwrap().result)();
        arca_api::conforms(&schema, &actual).unwrap();
        assert_eq!(
            actual,
            json!({
                "known": true, "asOf": AT, "version": "202611020000", "channel": "stable",
                "checkFrequency": "6h", "automatic": true, "lastCheckAt": AT, "lastSuccessAt": AT,
                "lastUpdatedVersion": null, "lastUpdatedAt": null, "needsReboot": true,
                "pendingVersion": "202611030000", "previousVersion": null, "goodVersion": "202611020000",
                "lastResult": "success", "lastReason": null, "lastErrorKind": null, "trust": null,
                "availableVersion": null, "updateAvailable": null, "releaseOld": null, "needsOwner": null,
                "failedVersions": null, "bake": null,
            })
        );

        let snapshot = alerts.current();
        for (name, value) in [
            ("arca_secureboot_enabled", 1.0),
            ("arca_tpm_present", 1.0),
            ("arca_update_failed", 0.0),
            (
                "arca_update_last_success_timestamp_seconds",
                AT as f64 / 1_000.0,
            ),
        ] {
            assert!(
                snapshot
                    .points
                    .iter()
                    .any(|point| point.name == name && point.value == value),
                "{name}"
            );
        }

        fs::remove_file(secureboot).unwrap();
        ticker.tick(AT + 300_000);
        let snapshot = alerts.current();
        assert!(
            !snapshot
                .points
                .iter()
                .any(|point| point.name == "arca_secureboot_enabled")
        );
        assert!(
            snapshot
                .points
                .iter()
                .any(|point| point.name == "arca_tpm_present" && point.value == 1.0)
        );

        // The exporter consumes the same native SMART result the sampler uses after device discovery.
        let report = json!({
            "device": {"name": "/dev/sda"}, "model_name": "FAKE MODEL", "serial_number": "FAKE SERIAL",
            "smart_support": {"enabled": true}, "smart_status": {"passed": false},
            "smartctl": {"exit_status": 8},
        });
        let id = "/dev/disk/by-id/ata-FAKE_MODEL_SERIAL";
        let readings = arca_metrics::Readings {
            drives: smart::from_smartctl_reports(&[(id, &report)], AT + 300_000),
            ..Default::default()
        };
        let inputs = Inputs {
            at: AT + 300_000,
            ..Inputs::default()
        };
        let samples = published.current();
        let points = export::points_of(samples.last().unwrap(), &readings, &inputs);
        let point = points
            .iter()
            .find(|point| point.name == "arca_smart_passed")
            .unwrap();
        assert_eq!(point.value, 0.0);
        assert_eq!(point.labels["device"], smart::device_label(id));
    }

    #[test]
    fn only_the_named_probe_targets_are_probed_and_in_the_gauge_order() {
        let gateway: SocketAddr = "127.0.0.1:9".parse().expect("a socket address");
        let relay: SocketAddr = "127.0.0.2:9".parse().expect("a socket address");
        let probes = Probes {
            gateway: Some(gateway),
            internet: None,
            relay: Some(relay),
        };
        assert_eq!(
            probe_targets(&probes),
            vec![(ProbeTarget::Gateway, gateway), (ProbeTarget::Relay, relay)]
        );
        assert!(probe_targets(&Probes::default()).is_empty());
    }

    #[test]
    fn a_state_dir_owned_by_another_uid_is_refused_and_one_this_user_owns_passes() {
        // Only root can give a directory to another uid, so the check is run against a uid the directory does not carry.
        let dir = StateDir::new("state-owner");
        let me = arca_approval::effective_uid().expect("the effective uid is read");
        let refused = check_state_dir_owned_by(&dir.0, me.wrapping_add(1));
        assert!(
            matches!(refused, Err(Failure::Config(_))),
            "a directory another uid owns is refused: {refused:?}"
        );
        check_state_dir_owned_by(&dir.0, me).expect("a directory this user owns passes");
    }
}
