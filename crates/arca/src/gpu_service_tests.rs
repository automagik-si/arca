//! GPU services through the verbs, an owner's passkey approval and the reconciling kernel. The root helper is a stand-in
//! that keeps its state in the test's own folder; `arca-fc-helper/tests/gpu.rs` tests the helper itself.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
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
use arca_mvm_engine::helper::gpu::GpuCommand;
use arca_mvm_engine::helper::gpu::spec::Request;
use arca_mvm_engine::image::{BuiltImage, ImageConfig, ImageFormat};
use arca_reconcile::PluginSet;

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
            status["result"] = json!("exit-code");
            status["exit"] = json!(3);
        }
        status
    };
    let mut given = Vec::new();
    match input {
        Input::Nothing => {}
        Input::Bytes(bytes) => given = bytes,
        Input::File(mut file) => drop(file.read_to_end(&mut given).unwrap()),
    }
    let Command::Gpu(command) = command else {
        return Ok(String::new());
    };
    match command {
        GpuCommand::Probe => return Ok(read("probe")),
        GpuCommand::Publish(_) => fs::write(at.join("published"), given).unwrap(),
        GpuCommand::Start { name, .. } => {
            fs::write(at.join("request"), given).unwrap();
            if at.join("refuse").exists() {
                return Err(read("refuse"));
            }
            fs::write(unit(name), read("becomes")).unwrap();
        }
        GpuCommand::Stop { name, .. } => drop(fs::remove_file(unit(name))),
        GpuCommand::State { name, .. } => return Ok(status(name).to_string()),
        GpuCommand::List { .. } => {
            let units = fs::read_dir(at.join("units")).unwrap();
            let names = units.map(|unit| unit.unwrap().file_name().into_string().unwrap());
            return Ok(json!(names.map(|name| status(&name)).collect::<Vec<_>>()).to_string());
        }
        GpuCommand::Logs { .. } => return Ok(read("log")),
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

/// The node on `scratch`'s state directory, as a start of Arca opens it.
fn open(scratch: Scratch) -> Rig {
    open_with(scratch, None)
}

/// With `real`, the command of a real root helper, only the driver's own tool is stood in for.
fn open_with(scratch: Scratch, real: Option<&[&str]>) -> Rig {
    let dir = scratch.0.clone();
    let mut cfg = node_config(&dir);
    if let Some(helper) = real {
        cfg["gpuServices"]["helper"] = json!(helper);
    }
    let cfg = Arc::new(serde_json::from_value::<NodeConfig>(cfg).unwrap());
    let key = test_passkey::SoftPasskey::from_seed(3);
    let lines = parse_passkeys(key.line(ARCA_NAMESPACE).as_bytes()).unwrap();
    let counts = FileSignCounts::open(&dir.join("passkey-counts")).unwrap();
    let verifier = ApprovalVerifier::new(
        "node".into(),
        OwnerKeys::new(
            SshSigVerifier::new(vec![]),
            PasskeyVerifier::new(lines, counts),
        ),
        FileNonces::open(&dir.join("nonces")).unwrap(),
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
            let at = Mutex::new(dir.join("fc"));
            Arc::new(move |_, command, input| helper(&at.lock().unwrap(), command, input))
        },
        images: {
            let (at, look) = (dir.join("fc"), look.clone());
            Arc::new(move |reference: String, dir: PathBuf, _| {
                let (at, look) = (at.clone(), look.clone());
                Box::pin(async move {
                    look(true);
                    let fetches = fs::read_to_string(at.join("fetches")).unwrap_or_default();
                    fs::write(at.join("fetches"), fetches + "x").unwrap();
                    if at.join("registry-down").exists() {
                        return Err("the registry does not answer".into());
                    }
                    let hex = reference.rsplit_once("@sha256:").unwrap().1;
                    let path = dir.join(format!("{hex}.v1.erofs"));
                    fs::write(&path, "the image").unwrap();
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
                    let image = BuiltImage {
                        path,
                        format: ImageFormat::Erofs,
                    };
                    Ok((image, ImageConfig::default()))
                })
            })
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
        boot: Duration::from_millis(60),
        pace: Duration::from_millis(5),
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

    fn reopen_with(self, real: Option<&[&str]>) -> Rig {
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
        [
            "gpu publish",
            "workload-volume gpu",
            "gpu publish",
            "gpu start"
        ]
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
            "workload-volume gpu",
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
    assert_eq!(
        rig.asked(),
        ["gpu stop", "workload-volume-remove gpu", "gpu prune"]
    );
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
        message.contains("ended with 3") && message.contains("no model for"),
        "{message}"
    );
    assert!(!message.contains(TOKEN));
    assert_eq!(
        rig.asked(),
        [
            "gpu publish",
            "gpu stop",
            "workload-volume gpu",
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
    rig.put("refuse", "the data volume is in use");
    let message = refusal(rig.call("instance_start", start_args()));
    assert!(message.contains("the data volume is in use"), "{message}");
    fs::remove_file(rig.scratch.0.join("fc/refuse")).unwrap();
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
    rig.put("registry-down", "");
    rig.approved("instance_restart", project.clone()).unwrap();
    assert_eq!(rig.fetches(), 1);

    // The image is gone from the node, and so is the registry: the service goes on, and the approval holds.
    for file in rig.kept_images() {
        fs::remove_file(rig.scratch.0.join("gpu-images").join(file)).unwrap();
    }
    rig.asked();
    // A call nobody approved makes the node fetch nothing.
    assert!(refusal(rig.call("instance_restart", project.clone())).contains("approve"));
    assert_eq!(rig.fetches(), 1);
    let card = rig.propose("instance_restart", &project).unwrap();
    let approved = rig.grant(&card).unwrap();
    assert!(refusal(rig.run(&approved)).contains("the registry does not answer"));
    assert_eq!(rig.fetches(), 2);
    assert!(rig.asked().is_empty());
    assert!(rig.records()[0].start);
    fs::remove_file(rig.scratch.0.join("fc/registry-down")).unwrap();
    assert_eq!(rig.run(&approved).unwrap()["status"], "running");
    // It is spent now.
    assert!(rig.run(&approved).is_err());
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

/// From the owner's approval to the removal with nothing stood in but `nvidia-smi`'s answer to Arca: the registry, the
/// image tools, sudo, the root helper, systemd, `crun` and the NVIDIA hooks are real. The cards may be made up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "for a disposable machine: ARCA_GPU_HELPER is the command of its root helper, with a pool of services to lose"]
async fn the_real_root_helper_runs_an_approved_service() {
    let helper = std::env::var("ARCA_GPU_HELPER").unwrap();
    let helper: Vec<_> = helper.split(' ').collect();
    let scratch =
        Scratch(std::env::temp_dir().join(format!("arca-gpu-{}", &fresh_nonce().unwrap()[..12])));
    let templates = scratch.0.join("templates");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&templates)
        .unwrap();
    let rig = open_with(scratch, Some(&helper));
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
        [
            "gpu publish",
            "workload-volume gpu",
            "gpu publish",
            "gpu start"
        ]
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
