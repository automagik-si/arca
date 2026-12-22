//! GPU services through the verbs, an owner's passkey approval and the reconciling kernel. The root helper is a stand-in
//! that keeps its state in the test's own folder; `arca-fc-helper/tests/gpu.rs` tests the helper itself.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arca_approval::{
    ARCA_NAMESPACE, ApprovalVerifier, FileNonces, FileSignCounts, OwnerKeys, PasskeyVerifier,
    SshSigVerifier, parse_passkeys,
};
use arca_kernel::identity::NodeKey;
use arca_metrics::gpu::{GpuTelemetry, Nvidia, NvidiaError, NvidiaProcess, NvidiaReading};
use arca_mvm_engine::helper::Command;
use arca_mvm_engine::helper::gpu::spec::Request;
use arca_mvm_engine::helper::gpu::{GpuCommand, OFF};
use arca_mvm_engine::image::{BuiltImage, Cancel, FilesystemBuilder, ImageConfig, ImageFormat};
use arca_reconcile::PluginSet;
use sha2::{Digest as _, Sha256};

use super::*;
use crate::fleet::heartbeat::Cap;
use crate::gpu_services::{Edges, Input};
use crate::test_passkey;

const NOW: u64 = 1_793_361_600_000;
const DIGEST: &str = "sha256:24b00d43f589bd7f2635a55b6c2a505c98dc9b723d7e62358119b260aff943b2";
const TOKEN: &str = "a-secret-model-token";

/// The root helper as this module sees it, on a folder: `units/<name>` holds how each unit is.
fn helper(at: &Path, command: &Command, input: Input) -> Result<String, String> {
    let read = |file: &str| fs::read_to_string(at.join(file)).unwrap_or_default();
    let words = command.args();
    // The real helper reads the same words the same way.
    assert_eq!(Command::parse(&words).as_ref(), Ok(command));
    fs::write(at.join("calls"), read("calls") + &words.join(" ") + "\n").unwrap();
    let unit = |name: &str| at.join("units").join(name);
    let status = |name: &str| {
        let state = fs::read_to_string(unit(name)).unwrap_or_else(|_| "stopped".into());
        let mut status = json!({"name": name, "state": state, "restarts": 0,
            "cards": [serde_json::from_str::<Value>(&read("card")).unwrap()]});
        if state == "failed" {
            status["result"] = json!(match read("result") {
                result if result.is_empty() => "exit-code".into(),
                result => result,
            });
            status["exit"] = json!(3);
        }
        status
    };
    let mut given = Vec::new();
    input.feed(&mut given);
    // What a test makes this command refuse, in the words of its file.
    let refused = |verb: &str| match read(&format!("refuse-{verb}")) {
        why if why.is_empty() => Ok(()),
        why => Err(why),
    };
    let Command::Gpu(command) = command else {
        return Ok(String::new());
    };
    if command.starts() {
        refused("gpu")?;
    }
    match command {
        GpuCommand::Probe => return Ok(read("probe")),
        GpuCommand::Publish { bytes, sha256, .. } => {
            refused("publish")?;
            if !read("published").is_empty() {
                // It has its copy, and reads no other.
                return Ok(String::new());
            }
            let is: String = Sha256::digest(&given)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            if (given.len() as u64, &is) != (*bytes, sha256) {
                return Err("the image is not the one that was built".into());
            }
            fs::write(at.join("published"), given).unwrap();
        }
        GpuCommand::Start { name, .. } => {
            fs::write(at.join("request"), given).unwrap();
            refused("start")?;
            fs::write(unit(name), read("becomes")).unwrap();
        }
        GpuCommand::Stop { name, .. } => {
            refused("stop")?;
            let _ = fs::remove_file(unit(name));
        }
        GpuCommand::State { name, .. } => {
            refused("state")?;
            return Ok(status(name).to_string());
        }
        GpuCommand::List { .. } => {
            let units = fs::read_dir(at.join("units")).unwrap();
            let names = units.map(|unit| unit.unwrap().file_name().into_string().unwrap());
            return Ok(json!(names.map(|name| status(&name)).collect::<Vec<_>>()).to_string());
        }
        GpuCommand::Logs { .. } => return Ok(read("log")),
        GpuCommand::VolumeRemove { .. } => refused("volume-remove")?,
        _ => {}
    }
    Ok(String::new())
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Fails a test that waits for something that never comes. Nothing else can end a thread that waits for ever, so it
/// ends the whole process. CI gives each test its own.
struct Limit {
    _ends: std::sync::mpsc::Sender<()>,
}

impl Limit {
    fn new() -> Self {
        let (ends, ended) = std::sync::mpsc::channel::<()>();
        let test = std::thread::current().name().unwrap_or("?").to_string();
        std::thread::spawn(move || {
            let time = Duration::from_secs(100);
            if ended.recv_timeout(time) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                // Not `eprintln!`: the harness would keep it for a report that never comes.
                let time = time.as_secs();
                let said = format!("\ntest {test} ... FAILED: it did not end in {time} s\n");
                let _ = std::io::Write::write_all(&mut std::io::stderr(), said.as_bytes());
                std::process::exit(101);
            }
        });
        Self { _ends: ends }
    }
}

/// Two cards of 16 GiB, the first with 1 GiB in use.
#[derive(Default)]
struct Cards {
    /// The PCI addresses other programs compute on, or no answer at all.
    busy: Mutex<Vec<String>>,
    silent: AtomicBool,
}

fn pci(card: u32) -> String {
    format!("0000:0{}:00.0", card + 1)
}

impl Nvidia for Cards {
    fn readings(&self) -> Result<Vec<NvidiaReading>, NvidiaError> {
        let reading = |card: u32| NvidiaReading {
            pci: pci(card),
            uuid: None,
            telemetry: GpuTelemetry {
                memory_total_bytes: Some(16 << 30),
                memory_used_bytes: Some(u64::from(1 - card) << 30),
                ..GpuTelemetry::default()
            },
        };
        Ok(vec![reading(0), reading(1)])
    }

    fn processes(&self) -> Result<Vec<NvidiaProcess>, NvidiaError> {
        if self.silent.load(Ordering::SeqCst) {
            return Err(NvidiaError::TimedOut);
        }
        let row = |pci: &String| NvidiaProcess {
            pci: pci.clone(),
            pid: 1,
            vram_bytes: None,
        };
        Ok(self.busy.lock().unwrap().iter().map(row).collect())
    }
}

struct Rig {
    scratch: Scratch,
    cfg: Arc<NodeConfig>,
    kernel: Arc<Mutex<Kernel>>,
    node: Arc<GpuServices>,
    handlers: Vec<(&'static str, Arc<dyn ToolHandler>)>,
    key: test_passkey::SoftPasskey,
    cards: Arc<Cards>,
    healthy: Arc<AtomicBool>,
    /// The service's state and its recorded wish, at each fetch of an image and each look at a health check.
    witness: Arc<Mutex<Vec<(&'static str, bool)>>>,
    /// What ends the last build that was asked for.
    building: Arc<Mutex<Cancel>>,
    _limit: Option<Limit>,
}

fn start_args() -> Value {
    json!({"project": arca_netproject::PROJECT, "instance": "llm"})
}

fn operator() -> Caller {
    Caller {
        token_id: "operator".into(),
        scope: Scope::Operator,
        tools: None,
        limits: Default::default(),
    }
}

fn template() -> Value {
    json!({
        "name": "llm", "description": "A model server.", "kind": "oci", "runtime": "oci-gpu",
        "ociGpu": {"nvidia": 1, "uid": 1000, "gid": 1000, "shmSize": "2GiB"},
        "image": "registry.example/models/llm", "digest": DIGEST,
        "entrypoint": ["/usr/bin/server", "--port", "8000"],
        "env": {"MODEL": "small", "MODEL_TOKEN": "{{secret:MODEL_TOKEN}}"}, "secrets": ["MODEL_TOKEN"],
        "ports": [8000], "health": {"port": 8000, "httpPath": "/health"},
        "data": {"path": "/data", "size": "10GiB"}, "limits": {"cpu": "4", "memory": "8GiB"}
    })
}

fn node_config(dir: &std::path::Path) -> Value {
    json!({
        "stateDir": dir, "kernel": {"projects": [], "droiddProjects": []},
        "listen": {"unix": dir.join("arca.sock")}, "tokens": {"hashDir": dir.join("tokens")},
        "gpuServices": {
            "name": "gpu", "subnet": "10.219.0.0/28", "uidRange": 5, "dns": ["1.1.1.1"],
            "helper": ["arca-fc-helper"]
        }
    })
}

fn rig() -> Rig {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("arca-gpu-{}", &fresh_nonce().unwrap()[..12])));
    let dir = &scratch.0;
    fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    fs::create_dir_all(dir.join("fc/units")).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir.join("templates"))
        .unwrap();
    let rig = open(scratch);
    rig.put("card", &json!(card(0)).to_string());
    rig.put("becomes", "running");
    rig.put("log", "loading\n");
    rig.probe(&[], &[]);
    rig.template(&template());
    rig
}

fn card(minor: u32) -> Value {
    json!({"minor": minor, "pci": pci(minor), "uuid": format!("GPU-{minor}"), "model": "NVIDIA GeForce RTX 4060 Ti"})
}

/// Opens a store the rig closed a moment ago. A child that another test begins has a copy of every open file until it
/// runs its program, and with it the store's lock.
fn opened<T, E: std::fmt::Debug>(open: impl Fn() -> Result<T, E>) -> T {
    for _ in 0..500 {
        if let Ok(store) = open() {
            return store;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    open().unwrap()
}

/// The node on `scratch`'s state directory, as a start of Arca opens it.
fn open(scratch: Scratch) -> Rig {
    open_with(scratch, None)
}

/// With `real`, the command of a real root helper, only the driver's own tool is stood in for.
fn open_with(scratch: Scratch, real: Option<&[String]>) -> Rig {
    let dir = scratch.0.clone();
    let mut cfg = node_config(&dir);
    if let Some(helper) = real {
        cfg["gpuServices"]["helper"] = json!(helper);
    }
    let cfg = Arc::new(serde_json::from_value::<NodeConfig>(cfg).unwrap());
    let key = test_passkey::SoftPasskey::from_seed(3);
    let lines = parse_passkeys(key.line(ARCA_NAMESPACE).as_bytes()).unwrap();
    let counts = opened(|| FileSignCounts::open(&dir.join("passkey-counts")));
    let verifier = ApprovalVerifier::new(
        "node".into(),
        OwnerKeys::new(
            SshSigVerifier::new(vec![]),
            PasskeyVerifier::new(lines, counts),
        ),
        opened(|| FileNonces::open(&dir.join("nonces"))),
    );
    let mut plugins = PluginSet::new();
    plugins.add::<service::Service>().unwrap();
    let kernel = Kernel::open(
        &dir,
        NodeKey::load_or_create(&dir.join("node.key")).unwrap(),
        plugins,
        verifier,
        "node".into(),
        None,
        |_| Ok(Box::new(NoIncusProvider)),
        NOW,
    )
    .unwrap();
    let kernel = Arc::new(Mutex::new(kernel));
    let (cards, healthy) = (Arc::new(Cards::default()), Arc::new(AtomicBool::new(true)));
    let witness = Arc::new(Mutex::new(Vec::new()));
    let building = Arc::new(Mutex::new(Cancel::default()));
    // What the owner would see, and what the next start of Arca would find, in the middle of a start.
    let look = {
        let (kernel, witness) = (Arc::downgrade(&kernel), witness.clone());
        Arc::new(move |fetching: bool| {
            let kernel = kernel.upgrade().unwrap();
            let (node, record) = {
                let kernel = kernel.lock().unwrap();
                let record = super::records(kernel.entries()).remove(0);
                (kernel.gpu_services.clone().unwrap(), record)
            };
            let state = if fetching {
                node.seen(&record).state
            } else {
                "asked"
            };
            witness.lock().unwrap().push((state, record.start));
        })
    };
    let edges = Edges {
        helper: {
            let (slow, at) = (dir.join("fc/copy-slow"), Mutex::new(dir.join("fc")));
            let stopping = dir.join("fc/stop-slow");
            Arc::new(move |_, command, input| {
                // Others are answered meanwhile.
                while matches!(&input, Input::File(_, cancel) if slow.exists() && !cancel.is_cancelled())
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                while matches!(command, Command::Gpu(GpuCommand::Stop { .. })) && stopping.exists()
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                helper(&at.lock().unwrap(), command, input)
            })
        },
        images: {
            let (at, look, building) = (dir.join("fc"), look.clone(), building.clone());
            Arc::new(
                move |reference: String, dir: PathBuf, builder: FilesystemBuilder, _| {
                    let (at, look) = (at.clone(), look.clone());
                    *building.lock().unwrap() = builder.cancel.clone();
                    Box::pin(async move {
                        look(true);
                        assert_eq!(builder.limits.entries, 1_000_000);
                        let fetches = fs::read_to_string(at.join("fetches")).unwrap_or_default();
                        fs::write(at.join("fetches"), fetches + "x").unwrap();
                        if at.join("registry-down").exists() {
                            return Err("the registry does not answer".into());
                        }
                        if at.join("image-large").exists() {
                            return Err("the OCI layers exceed the byte limit".into());
                        }
                        while at.join("registry-slow").exists() {
                            builder.cancel.check().map_err(|error| error.to_string())?;
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        let hex = reference.rsplit_once("@sha256:").unwrap().1;
                        let path = dir.join(format!("{hex}.v1.erofs"));
                        // One that is there already is taken for its own work.
                        if !path.exists() {
                            fs::write(&path, "the image").unwrap();
                            fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
                        }
                        let image = BuiltImage {
                            path,
                            format: ImageFormat::Erofs,
                        };
                        Ok((image, ImageConfig::default()))
                    })
                },
            )
        },
        nvidia: cards.clone(),
        answers: {
            let healthy = healthy.clone();
            Arc::new(move |at, path| {
                assert_eq!((at.port(), path), (8000, Some("/health")));
                look(false);
                healthy.load(Ordering::SeqCst)
            })
        },
        boot: if dir.join("fc/slow-boot").exists() {
            Duration::from_secs(60)
        } else {
            Duration::from_millis(60)
        },
        pace: Duration::from_millis(5),
        cancel: if dir.join("fc/impatient").exists() {
            Duration::from_millis(20)
        } else {
            Duration::from_secs(60)
        },
        retry: (Duration::from_millis(1), Duration::from_millis(4)),
    };
    let edges = if real.is_some() {
        Edges {
            nvidia: cards.clone(),
            ..Edges::default()
        }
    } else {
        edges
    };
    let node = GpuServices::open(&cfg, &kernel, tokio::runtime::Handle::current(), edges)
        .unwrap()
        .unwrap();
    kernel.lock().unwrap().gpu_services = Some(node.clone());
    let handlers = service_handlers(kernel.clone(), Arc::new(|| NOW), cfg.clone())
        .into_iter()
        .chain(crate::lifecycle::handlers(
            kernel.clone(),
            Arc::new(|| NOW),
            Some(Arc::new(
                crate::lifecycle::InstanceLifecycle::without_incus(&dir)
                    .with_workspace(cfg.clone(), kernel.clone()),
            )),
        ))
        .collect();
    Rig {
        scratch,
        cfg,
        kernel,
        node,
        handlers,
        key,
        cards,
        healthy,
        witness,
        building,
        _limit: real.is_none().then(Limit::new),
    }
}

impl Rig {
    fn put(&self, file: &str, text: &str) {
        fs::write(self.scratch.0.join("fc").join(file), text).unwrap();
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.scratch.0.join("fc").join(file)).unwrap_or_default()
    }

    /// What the helper was asked since the last look, without the reads.
    fn asked(&self) -> Vec<String> {
        let calls = self.read("calls");
        self.put("calls", "");
        let reads = ["gpu probe", "gpu state", "gpu list", "gpu logs"];
        calls
            .lines()
            .filter(|line| !reads.iter().any(|read| line.starts_with(read)))
            .map(|line| line.split(' ').take(2).collect::<Vec<_>>().join(" "))
            .collect()
    }

    fn probe(&self, missing: &[&str], held: &[(u32, &str)]) {
        let cards: Vec<_> = (0..2)
            .map(|minor| {
                let mut card = card(minor);
                card["heldBy"] = json!(
                    held.iter()
                        .find(|(held, _)| *held == minor)
                        .map(|(_, by)| by)
                );
                card
            })
            .collect();
        self.put(
            "probe",
            &json!({"ready": missing.is_empty(), "missing": missing, "cards": cards}).to_string(),
        );
    }

    fn template(&self, template: &Value) {
        let name = template["name"].as_str().unwrap();
        let file = self
            .cfg
            .state_dir
            .join("templates")
            .join(format!("{name}.json"));
        fs::write(&file, template.to_string()).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn call(&self, verb: &str, args: Value) -> Result<Value, CallError> {
        self.call_as(&operator(), verb, args)
    }

    fn call_as(&self, caller: &Caller, verb: &str, args: Value) -> Result<Value, CallError> {
        let handler = self
            .handlers
            .iter()
            .find(|(name, _)| *name == verb)
            .unwrap()
            .1
            .clone();
        let answer = tokio::task::block_in_place(|| handler.call(args, caller))?;
        let verb = arca_api::verb(verb).unwrap();
        arca_api::check::conforms(&(verb.result)(), &answer).unwrap();
        Ok(answer)
    }

    fn propose(&self, action: &str, args: &Value) -> Result<Value, CallError> {
        let lifecycle = crate::lifecycle::InstanceLifecycle::without_incus(&self.cfg.state_dir)
            .with_workspace(self.cfg.clone(), self.kernel.clone());
        let propose = plan_handlers_served(
            self.kernel.clone(),
            Arc::new(|| NOW),
            None,
            None,
            None,
            Some(Arc::new(lifecycle)),
            ActionSlot::default(),
            Some(self.cfg.clone()),
        )
        .into_iter()
        .find(|(name, _)| *name == "action_propose")
        .unwrap()
        .1;
        propose.call(json!({"action": action, "args": args}), &operator())
    }

    /// The owner's passkey over the card.
    fn grant(&self, card: &Value) -> Result<crate::kernel::ApprovedAction, CallError> {
        let field = |name: &str| card[name].as_str().unwrap();
        let statement = action_statement(
            "node",
            field("id"),
            field("action"),
            field("argsDigest"),
            NOW,
            &fresh_nonce().unwrap(),
        )
        .unwrap();
        let assertion = self.key.assert(&test_passkey::Assert::over(
            ARCA_NAMESPACE,
            statement.as_bytes(),
        ));
        let approval = test_passkey::passkey_approval(&statement, &assertion);
        approve_action(
            &mut self.kernel.lock().unwrap(),
            &json!({"plan": card["id"], "approval": approval}),
            NOW,
        )
    }

    /// Runs what the owner approved, as the node's executor does.
    fn run(&self, approved: &crate::kernel::ApprovedAction) -> Result<Value, CallError> {
        let executor = ActionExecutor::new(self.handlers.iter().cloned());
        let answer = tokio::task::block_in_place(|| {
            executor.run_as(
                &approved.action,
                &approved.args,
                &approved.grant,
                APPROVED_CALLER,
            )
        })?;
        let verb = arca_api::verb(&approved.action).unwrap();
        arca_api::check::conforms(&(verb.result)(), &answer).unwrap();
        Ok(answer)
    }

    fn approve(&self, card: &Value) -> Result<Value, CallError> {
        self.run(&self.grant(card)?)
    }

    fn approved(&self, action: &str, args: Value) -> Result<Value, CallError> {
        self.approve(&self.propose(action, &args)?)
    }

    fn records(&self) -> Vec<ServiceConfig> {
        super::records(self.kernel.lock().unwrap().entries())
    }

    /// A service that runs, through the whole path an owner takes.
    fn running(&self) -> ServiceConfig {
        self.approved("service_create", json!({"name": "llm", "template": "llm"}))
            .unwrap();
        self.call(
            "service_secret_set",
            json!({"name": "llm", "key": "MODEL_TOKEN", "value": TOKEN}),
        )
        .unwrap();
        self.call("instance_start", start_args()).unwrap();
        self.asked();
        self.records().remove(0)
    }

    /// What the status gives as the reason, which the list gives as well.
    fn why(&self) -> Option<String> {
        let status = self.call("service_status", json!({"name": "llm"})).unwrap();
        let list = self.call("service_list", json!({})).unwrap();
        let listed = &list["services"][0]["stoppedBecause"];
        assert_eq!(listed, &status["stoppedBecause"]);
        status["stoppedBecause"].as_str().map(String::from)
    }

    /// The one unit there is becomes `state`, or is gone.
    fn unit_becomes(&self, state: Option<&str>) {
        for unit in fs::read_dir(self.scratch.0.join("fc/units")).unwrap() {
            let unit = unit.unwrap().path();
            match state {
                Some(state) => fs::write(unit, state).unwrap(),
                None => fs::remove_file(unit).unwrap(),
            }
        }
    }

    fn settle(&self) -> Vec<(String, String)> {
        tokio::task::block_in_place(|| self.node.settle()).unwrap()
    }

    /// How often an image was asked of the registry.
    fn fetches(&self) -> usize {
        self.read("fetches").len()
    }

    /// The files Arca keeps of images.
    fn kept_images(&self) -> Vec<String> {
        let files = fs::read_dir(self.scratch.0.join("gpu-images")).unwrap();
        let names = files.map(|file| file.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<_> = names.collect();
        names.sort();
        names
    }

    /// The node after a restart of Arca: only what is on disk is kept, and the units, which systemd runs.
    fn reopen(self) -> Rig {
        self.reopen_with(None)
    }

    fn reopen_with(self, real: Option<&[String]>) -> Rig {
        let Rig {
            scratch,
            kernel,
            node,
            handlers,
            ..
        } = self;
        drop(handlers);
        drop(node);
        drop(kernel);
        open_with(scratch, real)
    }
}

fn refusal(result: Result<Value, CallError>) -> String {
    match result {
        Err(CallError::Refused { message, .. } | CallError::Invalid(message)) => message,
        other => panic!("not refused: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approved_service_gets_its_cards_and_gives_them_back() {
    let rig = rig();
    assert_eq!(rig.asked(), ["app-net-up gpu"]);
    let args = json!({"name": "llm", "template": "llm"});
    let card = rig.propose("service_create", &args).unwrap();
    let row = card["details"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["label"] == "NVIDIA cards")
        .unwrap();
    let words = row["value"].as_str().unwrap();
    for part in [
        "1 whole card",
        "this node's own kernel and NVIDIA driver",
        "no snapshot, no move",
    ] {
        assert!(words.contains(part), "{words}");
    }
    let created = rig.approve(&card).unwrap();
    assert_eq!(
        (&created["state"], &created["runtime"]),
        (&json!("stopped"), &json!("oci-gpu"))
    );
    assert_eq!(created["stoppedBecause"], "it needs the secret MODEL_TOKEN");
    assert!(rig.asked().is_empty());

    rig.call(
        "service_secret_set",
        json!({"name": "llm", "key": "MODEL_TOKEN", "value": TOKEN}),
    )
    .unwrap();
    let started = rig.call("instance_start", start_args()).unwrap();
    assert_eq!(
        (&started["status"], &started["changed"]),
        (&json!("running"), &json!(true))
    );
    assert_eq!(
        rig.asked(),
        ["gpu publish", "gpu volume", "gpu publish", "gpu start"]
    );
    assert_eq!(rig.read("published"), "the image");
    let record = rig.records().remove(0);
    assert!(record.start);
    let request: Request = serde_json::from_str(&rig.read("request")).unwrap();
    request.check().unwrap();
    assert_eq!(request.args, ["/usr/bin/server", "--port", "8000"]);
    assert_eq!(
        (
            request.env["MODEL"].as_str(),
            request.env["MODEL_TOKEN"].as_str()
        ),
        ("small", TOKEN)
    );
    assert_eq!(
        (request.memory_bytes, request.cpus, request.shm_bytes),
        (8 << 30, 4, 2 << 30)
    );
    assert_eq!((request.slot, request.users, request.uid), (0, 5, 1000));
    let data = request.data.unwrap();
    assert_eq!(
        (data.path.as_str(), data.file),
        ("/data", format!("{}.ext4", record.id.as_ref().unwrap()))
    );

    let status = rig.call("service_status", json!({"name": "llm"})).unwrap();
    assert_eq!(
        (&status["state"], &status["ipv4"]),
        (&json!("running"), &json!("10.219.0.2"))
    );
    assert_eq!(
        status["gpu"],
        json!({"nvidia": 1, "coldStartOnly": true, "cards": [{"pci": pci(0), "model": "NVIDIA GeForce RTX 4060 Ti"}]})
    );
    let list = rig.call("service_list", json!({})).unwrap();
    assert_eq!(
        (&list["services"][0]["name"], &list["services"][0]["state"]),
        (&json!("llm"), &json!("running"))
    );
    rig.put("log", &format!("using {TOKEN}\nready\n"));
    let logs = rig.call("service_logs", json!({"name": "llm"})).unwrap();
    assert_eq!(logs["lines"][1], "ready");
    assert!(!logs.to_string().contains(TOKEN));
    let again = rig.call("instance_start", start_args()).unwrap();
    assert_eq!(again["changed"], false);
    assert!(rig.asked().is_empty());

    // Taking a running model down is the owner's word too.
    for verb in ["instance_stop", "instance_restart"] {
        assert!(rig.call(verb, start_args()).is_err());
    }
    let removal = json!({"name": "llm", "approval": "made-up"});
    assert!(refusal(rig.call("service_remove", removal)).contains("approve"));
    assert!(rig.asked().is_empty());
    let project = json!({"project": record.project, "instance": "llm"});
    assert_eq!(
        rig.approved("instance_restart", project.clone()).unwrap()["status"],
        "running"
    );
    assert_eq!(
        rig.asked(),
        [
            "gpu publish",
            "gpu stop",
            "gpu volume",
            "gpu publish",
            "gpu start"
        ]
    );
    assert_eq!(
        rig.approved("instance_stop", project).unwrap()["status"],
        "stopped"
    );
    let stopped = rig.call("service_status", json!({"name": "llm"})).unwrap();
    assert_eq!(
        (&stopped["state"], &stopped["gpu"]["cards"]),
        (&json!("stopped"), &json!([]))
    );
    assert!(!rig.records()[0].start);
    rig.asked();
    rig.approved("service_remove", json!({"name": "llm"}))
        .unwrap();
    assert_eq!(rig.asked(), ["gpu stop", "gpu volume-remove", "gpu prune"]);
    assert!(rig.records().is_empty());
    assert!(
        !rig.cfg
            .state_dir
            .join("secrets")
            .join(record.entry_id())
            .exists()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_card_is_handed_out_without_the_owner_or_to_a_tenant() {
    let rig = rig();
    let args = json!({"name": "llm", "template": "llm"});
    let refused = refusal(rig.call("service_create", args.clone()));
    assert!(
        refused.contains("only from an approved proposal"),
        "{refused}"
    );
    let mut tenant = args.clone();
    tenant["tenant"] = json!("acmeacme");
    let refused = refusal(rig.propose("service_create", &tenant));
    assert!(refused.contains("never for a tenant"), "{refused}");
    assert!(refusal(rig.call("service_create", tenant)).contains("never for a tenant"));

    // A card states what the template asks for, and an approval that leaves any of it out is for something else.
    let mut wrong = args.clone();
    wrong["gpus"] = json!(2);
    let refused = refusal(rig.propose("service_create", &wrong));
    assert!(
        refused.contains("is not the one this create names"),
        "{refused}"
    );
    let card = rig.propose("service_create", &args).unwrap();
    let approved = rig.grant(&card).unwrap();
    let mut forged = approved.args.clone();
    forged["approval"] = json!("made-up");
    let refused = refusal(rig.call("service_create", forged.clone()));
    assert!(
        refused.contains("only from an approved proposal"),
        "{refused}"
    );
    for field in ["runtime", "image", "templateDigest", "gpus"] {
        let mut partial = forged.clone();
        assert!(
            partial.as_object_mut().unwrap().remove(field).is_some(),
            "{field}"
        );
        let refused = refusal(rig.call("service_create", partial));
        assert!(
            refused.contains("did not bind the content"),
            "{field}: {refused}"
        );
    }

    // The approval holds for what the card said: a template that asks for more cards afterwards is not it.
    let mut greedy = template();
    greedy["ociGpu"]["nvidia"] = json!("all");
    rig.template(&greedy);
    let refused = refusal(rig.run(&approved));
    assert!(
        refused.contains("is not the one this create names"),
        "{refused}"
    );
    assert!(rig.records().is_empty());
    assert_eq!(rig.asked(), ["app-net-up gpu"]);

    // A record that puts one in a tenant is not applied, however it got into the desired state.
    rig.template(&template());
    let owners = rig.running();
    let apply = |record: &ServiceConfig| {
        let id = record.entry_id();
        let value = serde_json::to_value(record).unwrap();
        let entry = service_entry(&id, "arca.service", value);
        let change = vec![crate::desired_store::EntryChange::Put(entry)];
        let outcomes = rig.kernel.lock().unwrap().propose(change, NOW).unwrap();
        service_wiring::failure_reason(&outcomes, &[&id])
    };
    assert_eq!(apply(&owners), None);
    let mut tenants = owners.clone();
    tenants.tenant =
        Some(serde_json::from_value(json!({"id": "acmeacme", "block": "10.0.0.0/29"})).unwrap());
    tenants.instance = tenants.instance_name();
    let why = apply(&tenants).unwrap();
    assert!(why.contains("a GPU service is never for a tenant"), "{why}");
    let mut other = owners;
    other.workload_app = None;
    let why = apply(&other).unwrap();
    assert!(why.contains("invalid GPU service record"), "{why}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_that_cannot_run_it_says_why_and_leaves_the_approval_unspent() {
    let rig = rig();
    let mut open = template();
    open["secrets"] = json!([]);
    open["env"] = json!({});
    rig.template(&open);
    let create = json!({"name": "llm", "template": "llm"});
    let approved = rig
        .grant(&rig.propose("service_create", &create).unwrap())
        .unwrap();
    let refused = |why: &str| {
        let message = refusal(rig.run(&approved));
        assert!(message.contains(why), "{message}");
        assert!(rig.records().is_empty());
    };
    for missing in [
        "the node has no NVIDIA card",
        "no CDI spec at /run/cdi/nvidia.json",
        "crun is not installed",
    ] {
        rig.probe(&[missing], &[]);
        refused(missing);
    }
    rig.probe(&[], &[(0, "gpu-a"), (1, "gpu-b")]);
    refused("gpu-a");
    rig.probe(&[], &[(0, "gpu-a")]);
    *rig.cards.busy.lock().unwrap() = vec!["00000000:02:00.0".into()];
    refused("another program");
    rig.probe(&[], &[]);
    rig.cards.silent.store(true, Ordering::SeqCst);
    refused("could not be checked");
    assert_eq!(rig.asked(), ["app-net-up gpu"]);
    rig.cards.silent.store(false, Ordering::SeqCst);
    // The same approval still holds. One card is free, and the helper is told of the busy one.
    assert_eq!(rig.run(&approved).unwrap()["state"], "running");
    let request: Request = serde_json::from_str(&rig.read("request")).unwrap();
    assert_eq!(request.busy, [pci(1)]);

    // Whoever holds a card is named as the owner knows it.
    let unit = |id: &str| format!("gpu-{}", id.strip_prefix("svc_").unwrap());
    let llm = unit(rig.records()[0].id.as_ref().unwrap());
    rig.probe(&[], &[(0, &llm), (1, "gpu-b")]);
    let second = json!({"name": "second", "template": "llm"});
    let second = refusal(rig.approved("service_create", second));
    assert!(
        second.contains("card 0 is held by service llm, card 1"),
        "{second}"
    );
    rig.probe(&[], &[]);
    rig.put("refuse-start", &format!("held by service {llm}"));
    let args = json!({"project": rig.records()[0].project, "instance": "llm"});
    let taken = refusal(rig.approved("instance_restart", args));
    assert!(taken.contains("held by service llm"), "{taken}");
    rig.put("refuse-start", "");
    assert!(rig.settle().is_empty());

    // A restart on a node that lost its driver keeps what runs.
    rig.asked();
    rig.probe(&["the node has no NVIDIA card"], &[(0, "gpu-a")]);
    let args = json!({"project": rig.records()[0].project, "instance": "llm"});
    assert!(refusal(rig.approved("instance_restart", args)).contains("no NVIDIA card"));
    assert!(rig.asked().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_without_gpu_services_never_makes_something_else_of_the_template() {
    let rig = rig();
    let mut cfg = node_config(&rig.cfg.state_dir);
    cfg.as_object_mut().unwrap().remove("gpuServices");
    let cfg = serde_json::from_value::<NodeConfig>(cfg).unwrap();
    for args in [
        json!({"name": "llm", "template": "llm"}),
        json!({"name": "llm", "template": "llm", "runtime": "incus"}),
        json!({"name": "llm", "template": "llm", "runtime": "firecracker"}),
    ] {
        assert!(bind_create(&cfg, &[], &args, &mut None, NOW).is_err());
    }
    // Every option that only Incus gives a meaning is refused rather than left without effect.
    for key in INCUS_CREATE_ONLY {
        let mut args = json!({"name": "llm", "template": "llm"});
        args[key] = json!("x");
        assert!(
            refusal(bind(
                &rig.cfg,
                &args,
                &selected(&rig.cfg, &args).unwrap().unwrap()
            ))
            .contains(key)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_that_ends_is_stopped_and_its_last_words_are_told_without_secrets() {
    let rig = rig();
    rig.running();
    let project = json!({"project": rig.records()[0].project, "instance": "llm"});
    let mut failed = 0;
    // The look every node takes when it starts.
    tokio::task::block_in_place(|| rig.node.retry(&mut failed));
    rig.put("becomes", "failed");
    rig.put("log", &format!("no model for {TOKEN}\n"));
    let message = refusal(rig.approved("instance_restart", project));
    assert!(
        message.contains("ended with 3") && message.contains("service_logs"),
        "{message}"
    );
    let logs = rig.call("service_logs", json!({"name": "llm"})).unwrap();
    let words = logs["lines"].to_string();
    assert!(words.contains("no model for"), "{words}");
    assert!(!message.contains(TOKEN) && !words.contains(TOKEN));
    assert_eq!(
        rig.asked(),
        [
            "gpu publish",
            "gpu stop",
            "gpu volume",
            "gpu publish",
            "gpu start",
            "gpu stop"
        ]
    );
    // It ran before, so it is still meant to run: the node tries again by itself, and the owner may.
    assert!(message.contains("tries again by itself"), "{message}");
    assert!(rig.records()[0].start);
    tokio::task::block_in_place(|| rig.node.retry(&mut failed));
    assert_eq!(failed, 1);
    // What the root helper refuses reaches the caller in the helper's own words.
    rig.put("refuse-start", "the data volume is in use");
    let message = refusal(rig.call("instance_start", start_args()));
    assert!(message.contains("the data volume is in use"), "{message}");
    rig.put("refuse-start", "");
    rig.put("becomes", "running");
    tokio::task::block_in_place(|| rig.node.retry(&mut failed));
    assert_eq!(failed, 0);
    let status = rig.call("service_status", json!({"name": "llm"})).unwrap();
    assert_eq!(status["state"], "running");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_start_that_fails_is_not_tried_again() {
    let rig = rig();
    let mut open = template();
    open["secrets"] = json!([]);
    open["env"] = json!({});
    rig.template(&open);
    rig.put("becomes", "failed");
    let created = rig
        .approved("service_create", json!({"name": "llm", "template": "llm"}))
        .unwrap();
    let why = created["stoppedBecause"].as_str().unwrap();
    assert!(
        why.contains("ended with 3") && !why.contains("tries again"),
        "{why}"
    );
    assert_eq!(created["state"], "stopped");
    assert!(!rig.records()[0].start);
    rig.asked();
    let mut failed = 0;
    tokio::task::block_in_place(|| rig.node.retry(&mut failed));
    assert!(rig.asked().is_empty());
}

/// Whoever asked may have given up long before a fetch of a large image ends, so the answer alone does not tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_says_why_a_start_failed() {
    let rig = rig();
    rig.template(&plain("llm", 'c'));
    rig.put("image-large", "x");
    let create = json!({"name": "llm", "template": "llm"});
    let created = rig.approved("service_create", create.clone()).unwrap();
    let large = "it did not start: the OCI layers exceed the byte limit";
    let told = created["stoppedBecause"].as_str().unwrap();
    assert!(told.starts_with(large), "{told}");
    let too_large = || rig.why().is_some_and(|why| why.starts_with(large));
    assert!(too_large());
    rig.approved("instance_stop", start_args()).unwrap();
    assert_eq!(rig.why(), None);

    // A start and a restart that fail before anything starts.
    rig.call("instance_start", start_args()).unwrap_err();
    assert!(too_large());
    rig.approved("instance_stop", start_args()).unwrap();
    rig.approved("instance_restart", start_args()).unwrap_err();
    assert!(too_large());

    // A good start forgets it, also for when the program ends later.
    fs::remove_file(rig.scratch.0.join("fc/image-large")).unwrap();
    rig.call("instance_start", start_args()).unwrap();
    assert_eq!(rig.why(), None);
    rig.unit_becomes(Some("failed"));
    assert_eq!(rig.why(), None);

    // Nobody asked for the node's own tries.
    rig.unit_becomes(None);
    rig.put("refuse-start", "the data volume is in use");
    assert_eq!(rig.settle().len(), 1);
    assert!(rig.why().unwrap().contains("the data volume is in use"));
    rig.put("refuse-start", "");
    assert!(rig.settle().is_empty());
    rig.unit_becomes(Some("failed"));
    assert_eq!(rig.why(), None);

    // A restart that is refused before it stops anything leaves nothing to tell.
    rig.unit_becomes(Some("running"));
    for image in rig.kept_images() {
        fs::remove_file(rig.scratch.0.join("gpu-images").join(image)).unwrap();
    }
    rig.put("registry-down", "x");
    let refused = refusal(rig.approved("instance_restart", start_args()));
    assert!(
        refused.contains("the registry does not answer"),
        "{refused}"
    );
    rig.unit_becomes(Some("failed"));
    assert_eq!(rig.why(), None);

    // The next service of the name has nothing to do with the last one.
    rig.unit_becomes(None);
    assert_eq!(rig.settle().len(), 1);
    assert!(rig.why().unwrap().contains("the registry does not answer"));
    rig.approved("service_remove", json!({"name": "llm"}))
        .unwrap();
    let mut stopped = create;
    stopped["start"] = json!(false);
    rig.approved("service_create", stopped).unwrap();
    assert_eq!(rig.why(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_that_comes_up_after_its_start_failed_leaves_no_old_reason() {
    let rig = rig();
    rig.running();
    rig.unit_becomes(None);
    rig.put("becomes", "failed");
    rig.put("refuse-stop", "the unit does not end");
    assert_eq!(rig.settle().len(), 1);
    assert!(rig.why().unwrap().contains("ended with 3"));
    rig.unit_becomes(Some("running"));
    assert_eq!(rig.why(), None);
    assert!(rig.settle().is_empty());
    rig.unit_becomes(Some("failed"));
    assert_eq!(rig.why(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_says_that_a_removal_did_not_finish_whatever_the_program_does() {
    let removal = json!({"name": "llm"});
    let unfinished = |rig: &Rig, state: &str, why: &str| {
        let status = rig.call("service_status", json!({"name": "llm"})).unwrap();
        assert_eq!(status["state"], state);
        let said = rig.why().unwrap_or_default();
        assert!(
            said.contains("its removal did not finish")
                && said.contains(why)
                && said.ends_with("approve service_remove again"),
            "{said}"
        );
    };
    let rig = rig();
    rig.running();
    rig.put("refuse-stop", "the unit does not end");
    let refused = refusal(rig.approved("service_remove", removal.clone()));
    assert!(refused.contains("does not end"), "{refused}");
    unfinished(&rig, "running", "the unit does not end");
    rig.put("refuse-state", "systemd does not answer");
    unfinished(&rig, "unknown", "the unit does not end");
    rig.put("refuse-state", "");

    // The reason goes with an Arca that ends. That there is something left to do does not.
    let rig = rig.reopen();
    unfinished(&rig, "running", "");
    // However long the reason is, what to do about it is in the answer.
    rig.put(
        "refuse-stop",
        &format!("the unit still runs {}", "x".repeat(5000)),
    );
    assert_eq!(rig.settle().len(), 1);
    unfinished(&rig, "running", "the unit still runs");
    rig.put("refuse-stop", "");

    // It is told while the node itself tries to stop the program, and not while a removal is under way.
    let handle = tokio::runtime::Handle::current();
    let changing = || {
        let record = rig.records().remove(0);
        rig.node.turn(&record).is_err()
    };
    rig.put("stop-slow", "x");
    std::thread::scope(|scope| {
        let settled = scope.spawn(|| rig.node.settle().unwrap());
        wait_for(changing);
        let told = rig.why();
        // Before any check: a failed one would leave the other thread waiting.
        fs::remove_file(rig.scratch.0.join("fc/stop-slow")).unwrap();
        assert!(settled.join().unwrap().is_empty());
        assert!(told.unwrap().contains("the unit still runs"));
    });
    unfinished(&rig, "stopped", "");
    rig.put("stop-slow", "x");
    rig.put("refuse-volume-remove", "the volume backs a loop device");
    std::thread::scope(|scope| {
        let removed = scope.spawn(|| {
            let _node = handle.enter();
            rig.approved("service_remove", removal.clone())
        });
        wait_for(changing);
        let told = rig.why();
        fs::remove_file(rig.scratch.0.join("fc/stop-slow")).unwrap();
        assert!(refusal(removed.join().unwrap()).contains("loop device"));
        assert_eq!(told, None);
    });
    unfinished(&rig, "stopped", "loop device");
    rig.put("refuse-volume-remove", "");
    rig.approved("service_remove", removal).unwrap();
    assert!(rig.records().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_that_fails_at_its_last_steps_is_not_hidden_by_an_old_start() {
    let rig = rig();
    rig.template(&plain("llm", 'c'));
    rig.put("image-large", "x");
    rig.approved("service_create", json!({"name": "llm", "template": "llm"}))
        .unwrap();
    assert!(rig.why().unwrap().contains("exceed the byte limit"));
    // Not a folder, so it cannot be removed as one.
    let secrets = rig.scratch.0.join("secrets");
    fs::create_dir_all(&secrets).unwrap();
    let secrets = secrets.join(rig.records()[0].entry_id());
    fs::write(&secrets, "").unwrap();
    rig.approved("service_remove", json!({"name": "llm"}))
        .unwrap_err();
    let left = rig.why().unwrap();
    assert!(
        left.contains("its removal did not finish (the service's secrets could not be removed)"),
        "{left}"
    );
    let rig = rig.reopen();
    assert!(rig.why().unwrap().contains("its removal did not finish"));
    fs::remove_file(&secrets).unwrap();
    rig.approved("service_remove", json!({"name": "llm"}))
        .unwrap();
    assert!(rig.records().is_empty());
}

/// What a program wrote is for `service_logs` alone. A linked node asks with a token of its own, so its answer reaches
/// callers this node does not know.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_answer_but_the_log_has_what_the_program_wrote() {
    use arca_mcp::{Server, TokenStore, mint_with_tools, serve_unix};
    use std::io::{Read as _, Write as _};
    const MARK: &str = "RuntimeError: CUDA out of memory";
    let rig = rig();
    rig.template(&plain("llm", 'c'));
    rig.put("becomes", "failed");
    rig.put("log", &format!("{MARK}\n"));
    let why = "it did not start: its program ended with 3: see service_logs";
    let created = rig
        .approved("service_create", json!({"name": "llm", "template": "llm"}))
        .unwrap();
    assert_eq!(created["stoppedBecause"], why);
    assert_eq!(rig.why().as_deref(), Some(why));
    for refused in [
        rig.call("instance_start", start_args()),
        rig.approved("instance_restart", start_args()),
    ] {
        let refused = refusal(refused);
        assert!(refused.contains("ended with 3"), "{refused}");
        assert!(!refused.contains(MARK), "{refused}");
    }

    // Two doors to the node: its own, and that of a node it is linked to, whose token may read the log.
    let private = |path: &Path| fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    let at = rig.scratch.0.join("doors");
    private(&at);
    let write = |name: &str, text: &str, mode: u32| {
        let path = at.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    };
    let mint = |tools: &[&str]| {
        let tools: Vec<_> = tools.iter().map(|tool| tool.to_string()).collect();
        mint_with_tools(Scope::Viewer, Some(&tools))
    };
    let (link, link_hash) = mint(&["service_list", "service_status", "service_logs"]);
    let (asks, asks_hash) = mint(&["service_list", "service_status"]);
    let door = |name: &str| {
        private(&at.join(name));
        write(&format!("{name}/link.hash"), &link_hash, 0o400);
        write(&format!("{name}/asks.hash"), &asks_hash, 0o400);
        let tokens = TokenStore::load(&at.join(name)).unwrap();
        let mut server = Server::new(arca_api::verbs(), tokens);
        for (verb, handler) in &rig.handlers {
            if ["service_list", "service_status", "service_logs"].contains(verb) {
                server = server.handle(verb, handler.clone());
            }
        }
        server
    };
    let (near, far) = (at.join("near.sock"), at.join("far.sock"));
    let linked = crate::linked::LinkedNodes {
        hosts: vec![crate::config::LinkedHost {
            name: "beta".into(),
            socket: far.clone(),
            token_file: write("link.secret", &format!("{link}\n"), 0o600),
            incus_socket: None,
            ceph: None,
        }],
    };
    for (door, socket) in [
        (door("far").router(), far.clone()),
        (
            door("near").linked_nodes(Arc::new(linked)).router(),
            near.clone(),
        ),
    ] {
        tokio::spawn(async move { serve_unix(door, &socket).await });
    }
    wait_for(|| near.exists() && far.exists());
    let ask = |socket: &Path, token: &str, verb: &str, args: Value| {
        let body = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": verb, "arguments": args}})
        .to_string();
        tokio::task::block_in_place(|| {
            let mut door = std::os::unix::net::UnixStream::connect(socket).unwrap();
            door.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            write!(
                door,
                "POST /mcp HTTP/1.1\r\nHost: arca\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            let mut answer = String::new();
            door.read_to_string(&mut answer).unwrap();
            answer
        })
    };
    for (socket, verb, args) in [
        (&far, "service_status", json!({"name": "llm"})),
        (&far, "service_list", json!({})),
        (
            &near,
            "service_status",
            json!({"name": "llm", "node": "beta"}),
        ),
        (&near, "service_list", json!({"node": "beta"})),
    ] {
        for token in [&asks, &link] {
            let answer = ask(socket, token, verb, args.clone());
            assert!(answer.contains(why) && !answer.contains(MARK), "{answer}");
        }
    }
    // The mark is there to be found.
    let args = json!({"name": "llm", "node": "beta"});
    assert!(ask(&near, &link, "service_logs", args.clone()).contains(MARK));
    assert!(ask(&near, &asks, "service_logs", args).starts_with("HTTP/1.1 403"));

    rig.put("result", "signal");
    rig.call("instance_start", start_args()).unwrap_err();
    let said = rig.why().unwrap();
    assert!(said.contains("signal 3 ended its program"), "{said}");
}

/// The examples of the guide are what the node and the root helper read.
#[test]
fn the_guides_examples_are_taken() {
    let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/OPERATING.md");
    let guide = fs::read_to_string(guide).unwrap();
    let section = guide
        .split("\n## ")
        .find(|part| part.starts_with("GPU services\n"));
    let examples: Vec<Value> = section
        .unwrap()
        .split("```json\n")
        .skip(1)
        .map(|part| serde_json::from_str(part.split("```").next().unwrap()).unwrap())
        .collect();
    let with = |key: &str| {
        let found = examples.iter().find(|example| example.get(key).is_some());
        found
            .unwrap_or_else(|| panic!("no example with {key}"))
            .clone()
    };

    let settings = serde_json::from_value::<arca_mvm_engine::helper::Settings>(with("uidBase"));
    assert!(settings.unwrap().gpu_services);

    let mut config = node_config(Path::new("/var/lib/arca"));
    config["kernel"] = with("kernel")["kernel"].clone();
    config["gpuServices"] = with("kernel")["gpuServices"].clone();
    let read = serde_json::from_value::<NodeConfig>(config.clone()).unwrap();
    read.gpu_services.as_ref().unwrap().check(&read).unwrap();
    config.as_object_mut().unwrap().remove("kernel");
    let refused = serde_json::from_value::<NodeConfig>(config).err().unwrap();
    assert!(
        refused.to_string().contains("missing field `kernel`"),
        "{refused}"
    );

    let scratch =
        Scratch(std::env::temp_dir().join(format!("arca-gpu-{}", &fresh_nonce().unwrap()[..12])));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch.0)
        .unwrap();
    let mut template = with("ociGpu");
    template["digest"] = json!(DIGEST);
    fs::write(scratch.0.join("llm.json"), template.to_string()).unwrap();
    service::load_template_content(&scratch.0, "llm")
        .map_err(|error| error.message)
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_is_recorded_as_one_that_should_run_before_its_model_loads() {
    let rig = rig();
    let record = rig.running();
    // An Arca that ends here leaves the record as it is now, and the next one reads it.
    let seen = std::mem::take(&mut *rig.witness.lock().unwrap());
    assert_eq!(seen, [("starting", false), ("asked", true)]);
    let project = json!({"project": record.project, "instance": "llm"});
    rig.approved("instance_restart", project).unwrap();
    let seen = std::mem::take(&mut *rig.witness.lock().unwrap());
    assert_eq!(seen, [("asked", true)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_needs_no_registry_and_one_that_cannot_have_its_image_stops_nothing() {
    let rig = rig();
    let record = rig.running();
    let project = json!({"project": record.project, "instance": "llm"});
    assert_eq!(rig.fetches(), 1);
    assert!(!rig.building.lock().unwrap().is_cancelled());
    rig.put("registry-down", "");
    rig.approved("instance_restart", project.clone()).unwrap();
    assert_eq!(rig.fetches(), 1);

    // The image is gone from the node, and so is the registry: the service goes on, and the approval holds.
    for file in rig.kept_images() {
        fs::remove_file(rig.scratch.0.join("gpu-images").join(file)).unwrap();
    }
    rig.asked();
    // A call nobody approved makes the node fetch nothing, whatever it says.
    let mut forged = project.clone();
    forged["approval"] = json!("made-up");
    for args in [project.clone(), forged] {
        assert!(refusal(rig.call("instance_restart", args)).contains("approve"));
        assert_eq!(rig.fetches(), 1);
    }
    let card = rig.propose("instance_restart", &project).unwrap();
    let approved = rig.grant(&card).unwrap();
    assert!(refusal(rig.run(&approved)).contains("the registry does not answer"));
    assert_eq!(rig.fetches(), 2);
    assert!(rig.asked().is_empty());
    assert!(rig.records()[0].start);
    // A build that ran out of time would go on in its own thread.
    assert!(rig.building.lock().unwrap().is_cancelled());
    fs::remove_file(rig.scratch.0.join("fc/registry-down")).unwrap();
    assert_eq!(rig.run(&approved).unwrap()["status"], "running");
    // It is spent now.
    assert!(rig.run(&approved).is_err());
}

/// Whether `what` comes to hold in this time.
fn within(time: Duration, what: impl Fn() -> bool) -> bool {
    let until = std::time::Instant::now() + time;
    while !what() {
        if std::time::Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    true
}

/// Waits, for as long as a slow machine may need, until `what` holds.
fn wait_for(what: impl Fn() -> bool) {
    assert!(within(Duration::from_secs(60), what), "it never came");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approved_stop_or_removal_ends_a_fetch_a_copy_and_a_start() {
    let began = std::time::Instant::now();
    let rig = rig();
    rig.put("slow-boot", "");
    let rig = rig.reopen();
    let create = json!({"name": "llm", "template": "llm"});
    let secret = json!({"name": "llm", "key": "MODEL_TOKEN", "value": TOKEN});
    let note = || {
        let status = rig.call("service_status", json!({"name": "llm"})).unwrap();
        status["note"].as_str().unwrap().to_string()
    };
    let fetch = ("registry-slow", "its image is being fetched");
    let copy = ("copy-slow", "its image is being copied");
    let boot = (
        "unhealthy",
        "its program runs and its health check does not answer yet",
    );
    for (action, (slow, doing)) in [
        ("instance_stop", fetch),
        ("service_remove", fetch),
        ("instance_stop", copy),
        ("service_remove", copy),
        ("instance_stop", boot),
        ("service_remove", boot),
    ] {
        if rig.records().is_empty() {
            rig.approved("service_create", create.clone()).unwrap();
            rig.call("service_secret_set", secret.clone()).unwrap();
        }
        rig.put(slow, "");
        rig.healthy.store(slow != boot.0, Ordering::SeqCst);
        let args = match action {
            "service_remove" => json!({"name": "llm"}),
            _ => start_args(),
        };
        rig.asked();
        let handle = tokio::runtime::Handle::current();
        std::thread::scope(|scope| {
            let start = scope.spawn(|| {
                let _node = handle.enter();
                rig.call("instance_start", start_args())
            });
            wait_for(|| note() == doing);
            // Nobody but the owner ends it, and no other change takes its place.
            let mut forged = args.clone();
            forged["approval"] = json!("made-up");
            assert!(refusal(rig.call(action, forged)).contains("approve"));
            let restart = rig.approved("instance_restart", start_args());
            assert!(refusal(restart).contains("another change"));
            assert_eq!(note(), doing);
            rig.approved(action, args).unwrap();
            let ended = refusal(start.join().unwrap());
            assert!(
                ended.contains("a stop or a removal of the service ended it"),
                "{action}: {ended}"
            );
        });
        let started = rig.asked().contains(&"gpu start".to_string());
        assert_eq!(started, slow == boot.0, "{action}");
        fs::remove_file(rig.scratch.0.join("fc").join(slow)).unwrap();
        assert_eq!(
            fs::read_dir(rig.scratch.0.join("fc/units"))
                .unwrap()
                .count(),
            0
        );
        assert!(rig.records().iter().all(|record| !record.start));
        assert_eq!(rig.records().is_empty(), action == "service_remove");
        assert!(rig.settle().is_empty());
        assert!(!rig.asked().contains(&"gpu start".to_string()));
    }
    // Between the two, when nothing is under way that could end.
    rig.approved("service_create", create).unwrap();
    rig.call("service_secret_set", secret).unwrap();
    let record = rig.records().remove(0);
    let turn = rig.node.turn(&record).unwrap();
    let ready = tokio::task::block_in_place(|| rig.node.prepare(&record)).unwrap();
    rig.node.cancel_of(&record).cancel();
    let ended = tokio::task::block_in_place(|| rig.node.launch(&record, &ready).err().unwrap());
    assert!(ended.contains("ended it"), "{ended}");
    assert!(!rig.asked().contains(&"gpu start".to_string()));
    drop(turn);
    assert!(
        began.elapsed() < Duration::from_secs(50),
        "a stop waited for longer than the start it ended"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_that_must_wait_too_long_leaves_its_approval_to_be_used_again() {
    let rig = rig();
    rig.put("impatient", "");
    let rig = rig.reopen();
    let record = rig.running();
    let stop = rig.propose("instance_stop", &start_args()).unwrap();
    let approved = rig.grant(&stop).unwrap();
    // A helper that does not come back.
    let turn = rig.node.turn(&record).unwrap();
    assert!(refusal(rig.run(&approved)).contains("another change"));
    assert!(rig.records()[0].start);
    drop(turn);
    assert_eq!(rig.run(&approved).unwrap()["status"], "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_image_is_fetched_at_a_time_and_one_that_came_meanwhile_is_not_asked_again() {
    let rig = rig();
    rig.template(&plain("llm", 'a'));
    rig.template(&plain("other", 'b'));
    for (name, template) in [("a", "llm"), ("b", "other"), ("c", "llm")] {
        let args = json!({"name": name, "template": template, "start": false});
        rig.approved("service_create", args).unwrap();
    }
    rig.put("registry-slow", "");
    let start = |name: &str| {
        let mut args = start_args();
        args["instance"] = json!(name);
        rig.call("instance_start", args)
    };
    let note = |name: &str| {
        let status = rig.call("service_status", json!({"name": name})).unwrap();
        status["note"].as_str().unwrap().to_string()
    };
    let handle = tokio::runtime::Handle::current();
    let start = |name: &str| {
        let _node = handle.enter();
        start(name)
    };
    std::thread::scope(|scope| {
        let start = &start;
        let begin = move |name: &'static str| scope.spawn(move || start(name));
        let first = begin("a");
        wait_for(|| note("a") == "its image is being fetched");
        let others = [begin("b"), begin("c")];
        for name in ["b", "c"] {
            wait_for(|| note(name) == "it waits for the fetch of another service's image");
        }
        assert_eq!(rig.fetches(), 1);
        // A stop ends the wait of one, and not the fetch that it waits for.
        let mut stop = start_args();
        stop["instance"] = json!("c");
        rig.approved("instance_stop", stop).unwrap();
        assert_eq!(note("c"), super::COLD_START_ONLY);
        assert_eq!(note("a"), "its image is being fetched");
        let [b, c] = others;
        let refused = refusal(c.join().unwrap());
        assert!(refused.contains("ended it"), "{refused}");
        let others = [b, begin("c")];
        wait_for(|| note("c") == "it waits for the fetch of another service's image");
        fs::remove_file(rig.scratch.0.join("fc/registry-slow")).unwrap();
        for start in others.into_iter().chain([first]) {
            assert_eq!(start.join().unwrap().unwrap()["status"], "running");
        }
    });
    assert_eq!(rig.fetches(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_that_was_damaged_on_the_disk_is_fetched_again() {
    let rig = rig();
    rig.running();
    let hex = DIGEST.strip_prefix("sha256:").unwrap();
    let image = rig.scratch.0.join(format!("gpu-images/{hex}.v1.erofs"));
    let restart = || rig.approved("instance_restart", start_args());
    let mode = |mode| fs::set_permissions(&image, fs::Permissions::from_mode(mode)).unwrap();
    for (now, content, left) in [
        (2, "the imag", 0o444),
        (3, "the imagE", 0o444),
        // Whoever may write to it may be writing.
        (4, "the image", 0o644),
    ] {
        mode(0o644);
        fs::write(&image, content).unwrap();
        mode(left);
        rig.put("published", "");
        assert_eq!(restart().unwrap()["status"], "running", "{content}");
        assert_eq!(rig.fetches(), now, "{content}");
        assert_eq!(rig.read("published"), "the image");
        assert_eq!(fs::read(&image).unwrap(), b"the image");
    }
    // Root may refuse a good one for another reason, which reaches the owner. The service still runs.
    rig.put("refuse-publish", "the disk of the images is full");
    rig.asked();
    assert!(refusal(restart()).contains("the disk of the images is full"));
    assert_eq!(rig.fetches(), 4);
    assert!(rig.asked().iter().all(|call| call == "gpu publish"));
    rig.put("refuse-publish", "");
    // Another reference that gave the same image cannot vouch for the damaged one, and the last removal deletes that too.
    let records = rig.scratch.0.join("gpu-images");
    let other = records.join(format!("{}.json", "c".repeat(64)));
    let own = records.join(format!("{hex}.json"));
    fs::copy(&own, &other).unwrap();
    rig.put("published", "");
    mode(0o644);
    fs::write(&image, "the imagE").unwrap();
    mode(0o444);
    assert_eq!(restart().unwrap()["status"], "running");
    assert_eq!((rig.fetches(), other.exists()), (5, false));
    // The build finds the other's image and takes it for its own work, so what is known of it counts.
    fs::rename(&own, &other).unwrap();
    mode(0o644);
    fs::write(&image, "the imagE").unwrap();
    mode(0o444);
    rig.put("published", "");
    assert_eq!(restart().unwrap()["status"], "running");
    assert_eq!((rig.fetches(), other.exists()), (7, false));
    assert_eq!(rig.read("published"), "the image");
    // One that cannot fit says how much would.
    mode(0o644);
    fs::write(&image, "").unwrap();
    rig.put("image-large", "");
    let refused = refusal(restart());
    assert!(
        refused.contains("byte limit. An image may unpack to")
            && refused.contains("a third of what the disk of Arca's state has free after 10 GiB"),
        "{refused}"
    );
    fs::remove_file(rig.scratch.0.join("fc/image-large")).unwrap();
    restart().unwrap();
    mode(0o644);
    fs::write(&image, "").unwrap();
    rig.approved("service_remove", json!({"name": "llm"}))
        .unwrap();
    assert!(rig.kept_images().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_that_failed_is_tried_again_by_the_node() {
    let rig = rig();
    let unit = |record: &ServiceConfig| {
        let id = record.id.as_ref().unwrap().strip_prefix("svc_").unwrap();
        rig.scratch.0.join(format!("fc/units/gpu-{id}"))
    };
    let mut failed = 0;
    let mut retry = || {
        tokio::task::block_in_place(|| rig.node.retry(&mut failed));
        rig.asked()
    };
    let record = rig.running();
    assert!(retry().is_empty());
    let refuse = |why: &str| rig.put("refuse-stop", why);

    refuse("the unit does not end");
    assert!(refusal(rig.approved("instance_stop", start_args())).contains("does not end"));
    assert!(!rig.records()[0].start && unit(&record).exists());
    rig.asked();
    assert_eq!(retry(), ["gpu stop"]);
    refuse("");
    assert_eq!(retry(), ["gpu stop"]);
    assert!(!unit(&record).exists());
    assert!(retry().is_empty());

    // A restart that could not stop it, and it ended a moment later: it is meant to run.
    rig.call("instance_start", start_args()).unwrap();
    refuse("the unit does not end");
    assert!(refusal(rig.approved("instance_restart", start_args())).contains("does not end"));
    fs::remove_file(unit(&record)).unwrap();
    refuse("");
    rig.asked();
    assert!(retry().contains(&"gpu start".into()));
    assert!(unit(&record).exists());

    // A removal gives the card back too, and the owner can finish it.
    refuse("the unit does not end");
    let removal = json!({"name": "llm"});
    assert!(refusal(rig.approved("service_remove", removal.clone())).contains("does not end"));
    assert!(rig.records()[0].removing);
    refuse("");
    rig.asked();
    assert_eq!(retry(), ["gpu stop"]);
    assert!(!unit(&record).exists());
    rig.approved("service_remove", removal).unwrap();
    assert!(rig.records().is_empty());

    // So does a first start that failed, when what it began could not be ended.
    rig.template(&plain("llm", 'c'));
    rig.put("becomes", "restarting");
    refuse("the unit does not end");
    let create = json!({"name": "llm", "template": "llm"});
    let failed = rig.approved("service_create", create).unwrap();
    assert_eq!(failed["state"], "failed", "{failed}");
    let record = rig.records().remove(0);
    assert!(!record.start && unit(&record).exists());
    refuse("");
    rig.asked();
    assert_eq!(retry(), ["gpu stop"]);
    assert!(!unit(&record).exists());
}

/// A template with no secret to wait for, and an image of its own.
fn plain(name: &str, digest: char) -> Value {
    let mut plain = template();
    plain["name"] = json!(name);
    plain["digest"] = json!(format!("sha256:{}", digest.to_string().repeat(64)));
    plain["secrets"] = json!([]);
    plain["env"] = json!({});
    plain
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_root_keeps_gpu_services_off_says_what_to_change() {
    let rig = rig();
    rig.template(&plain("llm", 'a'));
    let create = json!({"name": "llm", "template": "llm"});
    let approved = rig
        .grant(&rig.propose("service_create", &create).unwrap())
        .unwrap();
    let allow = |on: bool| rig.put("refuse-gpu", if on { "" } else { OFF });
    let says = |why: &str| {
        assert!(
            why.contains(r#"/etc/arca/firecracker.json needs "gpuServices": true"#),
            "{why}"
        );
    };
    allow(false);
    // The log, from the start of Arca on.
    let log = || match &rig.settle()[..] {
        [(_, why)] => says(why),
        other => panic!("{other:?}"),
    };
    log();
    // Before the owner is asked, and when an approval from before is used. It is not spent.
    says(&refusal(rig.propose("service_create", &create)));
    says(&refusal(rig.run(&approved)));
    assert!(rig.records().is_empty());
    rig.node.look();
    assert!(rig.node.fleet_rows().is_none());
    allow(true);
    assert_eq!(rig.run(&approved).unwrap()["state"], "running");

    // What runs when root turns it off goes on, and is seen as it is.
    let status = || rig.call("service_status", json!({"name": "llm"})).unwrap();
    allow(false);
    rig.asked();
    log();
    assert!(rig.asked().is_empty());
    let seen = status();
    assert_eq!(
        (
            &seen["state"],
            seen["gpu"]["cards"].as_array().unwrap().len()
        ),
        (&json!("running"), 1)
    );
    says(&refusal(rig.approved("instance_restart", start_args())));
    assert_eq!(status()["state"], "running");
    // One that ended by itself says why it is not started again, and is once root allows it.
    for unit in fs::read_dir(rig.scratch.0.join("fc/units")).unwrap() {
        fs::remove_file(unit.unwrap().path()).unwrap();
    }
    rig.asked();
    log();
    assert!(rig.asked().is_empty());
    let seen = status();
    assert_eq!(seen["state"], "failed");
    says(seen["note"].as_str().unwrap());
    allow(true);
    assert!(rig.settle().is_empty());
    assert_eq!(status()["state"], "running");

    // The owner's stop and removal do what they say.
    allow(false);
    let stopped = rig.approved("instance_stop", start_args()).unwrap();
    assert_eq!(stopped["status"], "stopped");
    assert_eq!(status()["state"], "stopped");
    allow(true);
    rig.call("instance_start", start_args()).unwrap();
    allow(false);
    rig.asked();
    rig.approved("service_remove", json!({"name": "llm"}))
        .unwrap();
    assert_eq!(rig.asked(), ["gpu stop", "gpu volume-remove", "gpu prune"]);
    assert!(rig.records().is_empty() && rig.kept_images().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_of_arca_ends_what_root_turned_off_and_goes_on_trying() {
    let rig = rig();
    for (name, digest) in [("one", 'a'), ("two", 'b')] {
        rig.template(&plain(name, digest));
        rig.approved("service_create", json!({"name": name, "template": name}))
            .unwrap();
    }
    // A helper that fails says nothing about what root wants.
    rig.put("refuse-gpu", "sudo: a password is required");
    let rig = rig.reopen();
    rig.asked();
    assert!(rig.settle().is_empty());
    assert!(rig.asked().is_empty());

    rig.put("refuse-gpu", OFF);
    let rig = rig.reopen();
    // Its helper was told to end them as Arca started, and could not.
    rig.put("refuse-stop", "it does not end");
    rig.asked();
    let left: Vec<_> = rig.settle().into_iter().map(|(name, _)| name).collect();
    assert_eq!(left, ["one", "two", "GPU services"]);
    assert_eq!(rig.asked(), ["gpu stop", "gpu stop"]);
    rig.put("refuse-stop", "");
    rig.node.retry(&mut 0);
    assert_eq!(rig.asked(), ["gpu stop", "gpu stop"]);
    // Only the machine's root said no. The owner's wish stands, and counts again once root allows it.
    assert!(rig.records().iter().all(|record| record.start));
    rig.put("refuse-gpu", "");
    rig.node.retry(&mut 0);
    let asked = rig.asked();
    assert_eq!(asked.iter().filter(|call| *call == "gpu start").count(), 2);
    // Turned off once more, what runs goes on until the next start of Arca.
    rig.put("refuse-gpu", OFF);
    assert_eq!(rig.settle().len(), 1);
    assert!(rig.asked().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_reboot_no_service_waits_for_the_image_of_another() {
    // Whichever of the two is listed first.
    for (fetches, ready) in [("a", "b"), ("b", "a")] {
        let rig = rig();
        for (name, digest) in [(fetches, 'c'), (ready, 'd')] {
            rig.template(&plain(name, digest));
            let create = json!({"name": name, "template": name});
            rig.approved("service_create", create).unwrap();
        }
        let units = rig.scratch.0.join("fc/units");
        for unit in fs::read_dir(&units).unwrap() {
            fs::remove_file(unit.unwrap().path()).unwrap();
        }
        let images = rig.scratch.0.join("gpu-images");
        fs::remove_file(images.join(format!("{}.json", "c".repeat(64)))).unwrap();
        rig.put("registry-slow", "");
        let rig = rig.reopen();
        let state = |name: &str| {
            let status = rig.call("service_status", json!({"name": name})).unwrap();
            status["state"].as_str().unwrap().to_string()
        };
        let handle = tokio::runtime::Handle::current();
        std::thread::scope(|scope| {
            let settled = scope.spawn(|| {
                let _node = handle.enter();
                rig.node.settle()
            });
            let slow = rig.scratch.0.join("fc/registry-slow");
            let ready_first = within(Duration::from_secs(20), || state(ready) == "running");
            assert!(slow.exists());
            fs::remove_file(slow).unwrap();
            assert!(settled.join().unwrap().unwrap().is_empty());
            assert!(ready_first, "{ready} waited for {fetches}");
            assert_eq!(state(fetches), "running");
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_no_shell_has_the_templates_of_its_proof() {
    let rig = rig();
    fs::remove_dir_all(rig.cfg.state_dir.join("templates")).unwrap();
    crate::cmd_templates::offer(&rig.cfg).unwrap().unwrap();
    for (name, cards, script) in [
        (
            "gpu-look",
            json!(1),
            include_str!("../../../templates/gpu-look.sh"),
        ),
        (
            "gpu-look-all",
            json!("all"),
            include_str!("../../../templates/gpu-look.sh"),
        ),
        (
            "gpu-llama",
            json!(1),
            include_str!("../../../templates/gpu-llama.sh"),
        ),
    ] {
        let args = json!({"name": name, "template": name});
        let created = rig.approved("service_create", args).unwrap();
        assert_eq!(created["state"], "running", "{name}: {created}");
        let request: Request = serde_json::from_str(&rig.read("request")).unwrap();
        assert_eq!(request.args, ["/bin/bash", "-c", script], "{name}");
        assert_eq!(json!(request.cards), cards, "{name}");
        assert!(!request.env.contains_key("ASK"));
    }
    // What the look asks of the owner's network is set as a secret, and then it is there.
    let ask = json!({"name": "gpu-look", "key": "ASK", "value": "192.0.2.1:80"});
    rig.call("service_secret_set", ask).unwrap();
    let mut project = start_args();
    project["instance"] = json!("gpu-look");
    rig.approved("instance_restart", project).unwrap();
    let request: Request = serde_json::from_str(&rig.read("request")).unwrap();
    assert_eq!(request.env["ASK"], "192.0.2.1:80");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_stays_while_a_service_holds_it_and_goes_with_the_last() {
    let rig = rig();
    let hex = DIGEST.strip_prefix("sha256:").unwrap();
    let files = [format!("{hex}.json"), format!("{hex}.v1.erofs")];
    rig.running();
    rig.approved(
        "service_create",
        json!({"name": "b", "template": "llm", "start": false}),
    )
    .unwrap();
    assert_eq!(rig.kept_images(), files);
    // What a killed build left, and an image nothing says the origin of, are gone after the next start of Arca.
    let images = rig.scratch.0.join("gpu-images");
    fs::create_dir(images.join(".image-0123")).unwrap();
    fs::write(images.join(".image-0123/layer-0.tar"), "half").unwrap();
    fs::write(images.join(format!("{}.v1.erofs", "c".repeat(64))), "x").unwrap();
    let rig = rig.reopen();
    assert_eq!(rig.kept_images(), files);
    rig.approved("service_remove", json!({"name": "llm"}))
        .unwrap();
    assert_eq!(rig.kept_images(), files);
    rig.approved("service_remove", json!({"name": "b"}))
        .unwrap();
    assert!(rig.kept_images().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_with_limits_reaches_no_gpu_service() {
    let rig = rig();
    let project = start_args();
    rig.running();
    let approval = |mut args: Value| {
        args["approval"] = json!("made-up");
        args
    };
    let calls = [
        (
            "service_create",
            approval(json!({"name": "b", "template": "llm"})),
        ),
        ("service_list", json!({})),
        ("service_status", json!({"name": "llm"})),
        ("service_logs", json!({"name": "llm"})),
        (
            "service_secret_set",
            json!({"name": "llm", "key": "MODEL_TOKEN", "value": "theirs"}),
        ),
        ("service_remove", approval(json!({"name": "llm"}))),
        ("instance_start", project.clone()),
        ("instance_stop", approval(project.clone())),
        ("instance_restart", approval(project)),
    ];
    // One bound to a tenant, one bound to this very service by its name, and one whose token does not name the verb.
    let limited: [fn(&mut Caller); 3] = [
        |caller| caller.limits.tenant = Some("acmeacme".into()),
        |caller| caller.limits.services = arca_api::limits::ServiceLimit::parse("llm"),
        |caller| caller.tools = Some(["arca_status".to_string()].into()),
    ];
    for limit in limited {
        let mut caller = operator();
        limit(&mut caller);
        for (verb, args) in &calls {
            let answer = rig.call_as(&caller, verb, args.clone());
            assert!(
                matches!(&answer, Err(CallError::Forbidden { verb: named }) if named == verb),
                "{verb}: {answer:?}"
            );
        }
    }
    assert!(rig.asked().is_empty());
    assert_eq!(rig.records().len(), 1);
    let secret = rig.records()[0].entry_id();
    let secret = service::secret_file(&rig.scratch.0.join("secrets"), &secret, "MODEL_TOKEN");
    assert!(
        !fs::read_to_string(secret.unwrap())
            .unwrap()
            .contains("theirs")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_that_is_being_removed_is_not_started() {
    let rig = rig();
    let mut record = rig.running();
    let unit = rig.scratch.0.join("fc/units").join(format!(
        "gpu-{}",
        record.id.as_ref().unwrap().strip_prefix("svc_").unwrap()
    ));
    // Arca ended in the middle of a removal, whatever was recorded of the wish to run.
    record.removing = true;
    put(&mut rig.kernel.lock().unwrap(), &record, NOW).unwrap();
    assert!(refusal(rig.call("instance_start", start_args())).contains("remov"));
    assert!(rig.settle().is_empty());
    assert_eq!(rig.asked(), ["gpu stop"]);
    assert!(!unit.exists());
    assert!(refusal(rig.call("instance_start", start_args())).contains("remov"));
    assert!(tokio::task::block_in_place(|| rig.node.prepare(&record)).is_err());
    assert!(rig.settle().is_empty());
    assert!(rig.asked().is_empty());
    // The removal can be finished.
    rig.approved("service_remove", json!({"name": "llm"}))
        .unwrap();
    assert!(rig.records().is_empty());
}

/// A node with the root helper of a disposable machine, and the command of that helper.
fn real_rig() -> (Rig, Vec<String>) {
    let helper = std::env::var("ARCA_GPU_HELPER").unwrap();
    let helper: Vec<_> = helper.split(' ').map(String::from).collect();
    let scratch =
        Scratch(std::env::temp_dir().join(format!("arca-gpu-{}", &fresh_nonce().unwrap()[..12])));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch.0)
        .unwrap();
    let rig = open_with(scratch, Some(&helper));
    crate::cmd_templates::offer(&rig.cfg).unwrap().unwrap();
    (rig, helper)
}

/// The proof of docs/OPERATING.md, "GPU services", with the templates every node has, on a machine with two cards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "for a disposable machine: ARCA_GPU_HELPER as below, ASK is what no service may reach"]
async fn the_proof_runs_as_the_manual_says() {
    let (rig, _) = real_rig();
    let logs = |name: &str| {
        let logs = rig.call("service_logs", json!({"name": name, "lines": 200}));
        let lines = logs.unwrap()["lines"].take();
        let lines: Vec<String> = serde_json::from_value(lines).unwrap();
        lines.join("\n")
    };
    let read = |name: &str, last: &str| {
        let until = std::time::Instant::now() + Duration::from_secs(600);
        while !logs(name).contains(last) {
            assert!(std::time::Instant::now() < until, "{}", logs(name));
            std::thread::sleep(Duration::from_millis(500));
        }
        println!("===== {name}\n{}", logs(name));
        assert!(!logs(name).contains("WRONG"));
    };
    let create = |name: &str, template: &str| {
        let args = json!({"name": name, "template": template});
        rig.approved("service_create", args)
    };
    let remove = |name: &str| {
        rig.approved("service_remove", json!({"name": name}))
            .unwrap()
    };
    let cards = |name: &str| {
        let status = rig.call("service_status", json!({"name": name})).unwrap();
        status["gpu"]["cards"].as_array().unwrap().clone()
    };
    create("gpu-look", "gpu-look").unwrap();
    read("gpu-look", "LOOKED");
    create("gpu-look-2", "gpu-look").unwrap();
    read("gpu-look-2", "LOOKED");
    assert_ne!(cards("gpu-look"), cards("gpu-look-2"));
    let third = refusal(create("gpu-look-3", "gpu-look"));
    for holder in ["held by service gpu-look,", "held by service gpu-look-2"] {
        assert!(third.contains(holder), "{third}");
    }
    let ask = json!({"name": "gpu-look", "key": "ASK", "value": std::env::var("ASK").unwrap()});
    rig.call("service_secret_set", ask).unwrap();
    let project = |name: &str| {
        let record = rig.records().into_iter().find(|record| record.name == name);
        json!({"project": record.unwrap().project, "instance": name})
    };
    rig.approved("instance_restart", project("gpu-look"))
        .unwrap();
    read("gpu-look", "address 2 of ASK");
    read("gpu-look", "run 2 on this volume");
    remove("gpu-look");
    remove("gpu-look-2");
    create("gpu-look-all", "gpu-look-all").unwrap();
    read("gpu-look-all", "LOOKED");
    assert_eq!(cards("gpu-look-all").len(), 2);
    remove("gpu-look-all");
    create("gpu-llama", "gpu-llama").unwrap();
    // What a run found is there in one answer, however much the server prints.
    let found = |run: u32| {
        read("gpu-llama", &format!("run {run} the model says"));
        read("gpu-llama", "FOUND SO FAR");
        let found = logs("gpu-llama");
        let found = found.rsplit("FOUND SO FAR").next().unwrap().to_string();
        assert_eq!(found.matches("downloads the model").count(), 1);
        for run in 1..=run {
            for what in ["before the model", "with the model", "the model says"] {
                assert!(found.contains(&format!("run {run} {what}")), "{found}");
            }
        }
        found
    };
    assert!(found(2).contains("run 1 kills its server"));
    rig.approved("instance_stop", project("gpu-llama")).unwrap();
    create("gpu-look", "gpu-look").unwrap();
    read("gpu-look", "run 1 on this volume");
    remove("gpu-look");
    rig.call("instance_start", project("gpu-llama")).unwrap();
    found(3);
    remove("gpu-llama");
    assert!(rig.records().is_empty() && rig.kept_images().is_empty());
}

/// From the owner's approval to the removal with nothing stood in but `nvidia-smi`'s answer to Arca: the registry, the
/// image tools, sudo, the root helper, systemd, `crun` and the NVIDIA hooks are real. The cards may be made up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "for a disposable machine: ARCA_GPU_HELPER is the command of its root helper, with a pool of services to lose"]
async fn the_real_root_helper_runs_an_approved_service() {
    let (rig, helper) = real_rig();
    let mut own = template();
    own["image"] = json!("docker.io/library/debian");
    own["digest"] =
        json!("sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea");
    own["entrypoint"] = json!([
        "/bin/bash",
        "-c",
        "nvidia-smi; echo token $MODEL_TOKEN; echo run >> /data/runs; echo runs $(wc -l < /data/runs); \
         exec perl -MIO::Socket::INET -e \
         '$s = IO::Socket::INET->new(LocalPort => 8000, Listen => 5) or die $!; close $c while $c = $s->accept'"
    ]);
    own["health"] = json!({"port": 8000});
    own["data"]["size"] = json!("64MiB");
    own["limits"]["memory"] = json!("512MiB");
    own["ociGpu"]["shmSize"] = json!("64MiB");
    rig.template(&own);
    let create = json!({"name": "llm", "template": "llm"});
    rig.approved("service_create", create).unwrap();
    let secret = json!({"name": "llm", "key": "MODEL_TOKEN", "value": TOKEN});
    rig.call("service_secret_set", secret).unwrap();
    let project = json!({"project": rig.records()[0].project, "instance": "llm"});
    let state = |rig: &Rig| {
        let status = rig.call("service_status", json!({"name": "llm"})).unwrap();
        let logs = rig.call("service_logs", json!({"name": "llm"})).unwrap();
        println!("{}: {} {logs}", status["state"], status["gpu"]["cards"]);
        assert!(!logs.to_string().contains(TOKEN));
        let runs = logs.to_string().matches("runs ").count();
        (status["state"].as_str().unwrap().to_string(), runs)
    };
    let running = |runs| ("running".to_string(), runs);
    rig.call("instance_start", project.clone()).unwrap();
    assert_eq!(state(&rig), running(1));
    rig.approved("instance_restart", project.clone()).unwrap();
    assert_eq!(state(&rig), running(2));
    // Arca restarts. The service does not.
    let rig = rig.reopen_with(Some(&helper));
    assert!(rig.settle().is_empty());
    assert_eq!(state(&rig), running(2));
    // The machine restarts: the unit is gone, and the record says that it should run.
    let record = rig.records().remove(0);
    tokio::task::block_in_place(|| rig.node.stop(&record)).unwrap();
    assert_eq!(state(&rig).0, "failed");
    assert!(rig.settle().is_empty());
    assert_eq!(state(&rig), running(3));
    rig.approved("instance_stop", project).unwrap();
    assert_eq!(state(&rig).0, "stopped");
    rig.approved("service_remove", json!({"name": "llm"}))
        .unwrap();
    assert!(rig.records().is_empty() && rig.kept_images().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_node_never_gives_up_on_a_service_that_should_run() {
    let rig = rig();
    rig.running();
    let mut failed = 0;
    let mut retry = || tokio::task::block_in_place(|| rig.node.retry(&mut failed)).as_millis();
    assert_eq!(retry(), 1);
    // The machine restarts, and its driver is hours late.
    for unit in fs::read_dir(rig.scratch.0.join("fc/units")).unwrap() {
        fs::remove_file(unit.unwrap().path()).unwrap();
    }
    rig.probe(&["the node has no NVIDIA card"], &[]);
    assert_eq!(retry(), 1, "nothing says that anything changed");
    let rig = rig.reopen();
    let mut failed = 0;
    let mut retry = || tokio::task::block_in_place(|| rig.node.retry(&mut failed)).as_millis();
    let pauses: Vec<_> = (0..100).map(|_| retry()).collect();
    assert_eq!(pauses[..5], [1, 2, 4, 4, 4]);
    assert!(pauses[5..].iter().all(|pause| *pause == 4));
    assert!(rig.asked().iter().all(|call| call != "gpu start"));
    // The threads of a real start, with nobody to help.
    rig.node.resume().unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(20);
    let wait = |what: &dyn Fn() -> bool| {
        while !what() {
            assert!(std::time::Instant::now() < until);
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    wait(&|| rig.read("calls").matches("gpu list").count() > 25);
    rig.probe(&[], &[]);
    wait(&|| rig.read("calls").contains("gpu start"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_model_that_still_loads_is_starting_until_its_health_check_answers() {
    let rig = rig();
    rig.healthy.store(false, Ordering::SeqCst);
    let record = rig.running();
    assert!(record.start);
    let state = || rig.call("service_status", json!({"name": "llm"})).unwrap();
    assert_eq!(state()["state"], "starting");
    rig.healthy.store(true, Ordering::SeqCst);
    assert_eq!(state()["state"], "running");
    // Its program ends later: the state says so, whatever the record wants.
    let unit = format!(
        "units/{}",
        fs::read_dir(rig.scratch.0.join("fc/units"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .file_name()
            .to_string_lossy()
    );
    rig.put(&unit, "failed");
    assert_eq!(
        (&state()["state"], &state()["note"]),
        (&json!("failed"), &json!("its program ended with 3"))
    );
    rig.put(&unit, "restarting");
    assert_eq!(state()["state"], "failed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_of_arca_leaves_a_running_service_alone_and_brings_back_a_missing_one() {
    let rig = rig();
    let record = rig.running();
    let unit = format!(
        "gpu-{}",
        record.id.as_ref().unwrap().strip_prefix("svc_").unwrap()
    );
    assert_eq!(rig.read(&format!("units/{unit}")), "running");
    let rig = rig.reopen();
    assert_eq!(rig.asked(), ["app-net-up gpu"]);
    assert!(rig.settle().is_empty());
    assert!(rig.asked().is_empty());

    // The machine itself restarted: no unit is left. The driver is late, and the next try finds it.
    fs::remove_file(rig.scratch.0.join("fc/units").join(&unit)).unwrap();
    rig.probe(&["the node has no NVIDIA card"], &[]);
    assert!(rig.settle()[0].1.contains("no NVIDIA card"));
    rig.probe(&[], &[]);
    assert!(rig.settle().is_empty());
    assert_eq!(
        rig.asked(),
        ["gpu publish", "gpu volume", "gpu publish", "gpu start"]
    );
    assert_eq!(rig.read(&format!("units/{unit}")), "running");

    // A unit nothing recorded, and one whose service is recorded stopped, do not go on holding cards.
    rig.put("units/gpu-stray", "running");
    let mut stopped = rig.records().remove(0);
    stopped.start = false;
    put(&mut rig.kernel.lock().unwrap(), &stopped, NOW).unwrap();
    // Not while somebody is changing it: a start in progress is recorded stopped until it is over.
    let turn = rig.node.turn(&stopped).unwrap();
    assert!(rig.settle().is_empty());
    assert_eq!(rig.asked(), ["gpu stop"]);
    assert_eq!(rig.read(&format!("units/{unit}")), "running");
    drop(turn);
    assert!(rig.settle().is_empty());
    assert_eq!(rig.asked(), ["gpu stop"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_change_of_a_service_at_a_time_and_four_services_a_node() {
    let rig = rig();
    let record = rig.running();
    let turn = rig.node.turn(&record).unwrap();
    assert!(refusal(rig.call("instance_start", start_args())).contains("another change"));
    assert!(rig.settle().is_empty());
    drop(turn);
    assert!(rig.call("instance_start", start_args()).is_ok());
    for name in ["b", "c", "d"] {
        rig.approved(
            "service_create",
            json!({"name": name, "template": "llm", "start": false}),
        )
        .unwrap();
    }
    let addresses: BTreeSet<_> = rig
        .records()
        .into_iter()
        .map(|record| record.ipv4)
        .collect();
    assert_eq!(addresses.len(), 4);
    let fifth = rig.approved(
        "service_create",
        json!({"name": "e", "template": "llm", "start": false}),
    );
    assert!(refusal(fifth).contains("already has 4 GPU services"));
    for (verb, args) in [
        ("service_update", json!({"name": "llm", "digest": DIGEST})),
        ("service_labels_set", json!({"name": "llm", "labels": {}})),
        (
            "service_publish",
            json!({"name": "llm", "reach": "tailnet", "approval": "x"}),
        ),
        (
            "route_add",
            json!({"hostname": "llm.example.com", "instance": "llm", "port": 8000}),
        ),
    ] {
        let message = refusal(rig.call(verb, args));
        assert!(message.contains("cold start only"), "{verb}: {message}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fleet_hears_of_the_cards_only_while_every_part_is_there() {
    let rig = rig();
    let heard = || {
        tokio::task::block_in_place(|| rig.node.look());
        let heartbeat = crate::fleet::tests::heartbeat_of(Some(rig.node.clone()));
        assert_eq!(
            heartbeat.gpus.is_empty(),
            !heartbeat.caps.contains(&Cap::Nvidia)
        );
        heartbeat.gpus
    };
    assert!(
        crate::fleet::tests::heartbeat_of(Some(rig.node.clone()))
            .gpus
            .is_empty()
    );
    rig.probe(&[], &[(0, "gpu-a")]);
    let gpus = heard();
    assert_eq!(
        (gpus[0].vram_mib, gpus[0].vram_free_mib, gpus[0].holders),
        (16 << 10, 15 << 10, 1)
    );
    assert_eq!(
        (gpus[1].id.as_str(), gpus[1].vram_free_mib, gpus[1].holders),
        ("GPU-1", 16 << 10, 0)
    );
    rig.probe(&["crun is not installed"], &[]);
    assert!(heard().is_empty());
    rig.probe(&[], &[]);
    assert_eq!(heard().len(), 2);
    rig.cards.silent.store(true, Ordering::SeqCst);
    assert!(heard().is_empty());
}

#[test]
fn the_pool_has_a_place_of_its_own_on_a_node_without_incus() {
    let dir = std::path::Path::new("/tmp/arca-gpu-config");
    let check = |change: &dyn Fn(&mut Value)| {
        let mut config = node_config(dir);
        config["workloads"] = json!({"listen": "127.0.0.1:8088", "app": {"name": "apps", "settings": {
            "subnet": "10.218.0.0/28", "uidRange": 21, "dns": ["1.1.1.1"], "egress": ["1.1.1.1"],
            "kernel": "vmlinux", "supervisor": "workload.ext4", "scratch": "empty.ext4", "helper": ["true"],
            "maxInstances": 2
        }}});
        change(&mut config);
        let config = serde_json::from_value::<NodeConfig>(config).unwrap();
        config
            .gpu_services
            .as_ref()
            .unwrap()
            .check(&config)
            .map(|()| config)
    };
    let config = check(&|_| {}).unwrap();
    // A pool that the start-up sweep did not hear of would have its services stopped.
    let pools: Vec<_> = crate::runners::firecracker_pools(&config)
        .map(|(name, _)| name)
        .collect();
    assert_eq!(pools, ["apps", "gpu"]);
    for (why, change) in [
        (
            "without Incus",
            &(|c: &mut Value| c["incus"] = json!({"socket": "/nowhere"})) as &dyn Fn(&mut Value),
        ),
        ("its own", &|c| c["gpuServices"]["name"] = json!("apps")),
        ("its own", &|c| c["gpuServices"]["uidRange"] = json!(21)),
        ("its own", &|c| {
            c["gpuServices"]["subnet"] = json!("10.218.0.0/28")
        }),
        ("not a /28", &|c| {
            c["gpuServices"]["subnet"] = json!("10.219.0.0/24")
        }),
        ("DNS", &|c| c["gpuServices"]["dns"] = json!([])),
        ("public DNS", &|c| {
            c["gpuServices"]["dns"] = json!(["10.0.0.53"])
        }),
        ("command", &|c| c["gpuServices"]["helper"] = json!([])),
        ("", &|c| c["gpuServices"]["name"] = json!("../gpu")),
        ("", &|c| c["gpuServices"]["uidRange"] = json!(9999)),
    ] {
        let refused = check(change).unwrap_err();
        assert!(refused.contains(why), "{refused}");
    }
}

#[test]
fn a_template_states_what_it_needs_and_nothing_that_would_have_no_effect() {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("arca-gpu-{}", &fresh_nonce().unwrap()[..12])));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch.0)
        .unwrap();
    let load = |change: &dyn Fn(&mut Value)| {
        let mut template = template();
        change(&mut template);
        fs::write(scratch.0.join("llm.json"), template.to_string()).unwrap();
        service::load_template_content(&scratch.0, "llm").map_err(|error| error.message)
    };
    for cards in [json!("all"), json!(1), json!(64)] {
        assert!(load(&|t| t["ociGpu"]["nvidia"] = cards.clone()).is_ok());
    }
    for (why, change) in [
        (
            "needs ociGpu",
            &(|t: &mut Value| drop(t.as_object_mut().unwrap().remove("ociGpu")))
                as &dyn Fn(&mut Value),
        ),
        ("needs the runtime", &|t| {
            drop(t.as_object_mut().unwrap().remove("runtime"))
        }),
        ("pinned by its digest", &|t| {
            drop(t.as_object_mut().unwrap().remove("digest"))
        }),
        ("limits.cpu", &|t| {
            drop(t.as_object_mut().unwrap().remove("limits"))
        }),
        ("limits.cpu", &|t| t["limits"] = json!({"cpu": "4"})),
        ("shmSize", &|t| t["ociGpu"]["shmSize"] = json!("9GiB")),
        ("shmSize", &|t| t["ociGpu"]["shmSize"] = json!("a lot")),
        ("below 4096", &|t| t["ociGpu"]["uid"] = json!(4096)),
        ("rawLxc", &|t| t["rawLxc"] = json!(["lxc.cap.drop ="])),
        ("ociGpu.uid", &|t| t["data"]["uid"] = json!(7)),
        ("", &|t| t["ociGpu"]["nvidia"] = json!(0)),
        ("", &|t| t["ociGpu"]["nvidia"] = json!("some")),
        ("", &|t| t["ociGpu"]["privileged"] = json!(true)),
    ] {
        let refused = load(change)
            .err()
            .unwrap_or_else(|| panic!("accepted: {why}"));
        assert!(refused.contains(why), "{refused}");
    }
}
