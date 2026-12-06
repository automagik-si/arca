use std::fs;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use arca_approval::{ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier, SshSigVerifier};
use arca_incus::{FakeIncus, FakeState, exec::ExecCommand, fake::ExecScript};
use arca_kernel::identity::NodeKey;
use arca_netproject::PROJECT;
use arca_providers::incus::{Family, IncusProvider};
use arca_reconcile::PluginSet;

use super::*;
use crate::handlers::service_handlers_updating;

const NOW: u64 = 1_793_361_600_000;
const TUNNEL: &str = "01234567-89ab-cdef-0123-456789abcdef";
const OLD: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEW: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub(in crate::group) const CONNECTOR: &str = "group-tunnel";

pub(in crate::group) struct Rig {
    pub(in crate::group) groups: Groups,
    pub(in crate::group) record: Record,
    pub(in crate::group) fake: FakeIncus,
    pub(in crate::group) local_node: NodeId,
    pub(in crate::group) healthy: Arc<AtomicBool>,
    peer: Peer,
    _dir: Scratch,
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "arca-rollout-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Rig {
    pub(in crate::group) fn new(coordinator_local: bool) -> Self {
        let dir = Scratch::new();
        let path = &dir.0;
        let fake = FakeIncus::start(
            path,
            FakeState {
                server: json!({}),
                projects: vec![],
                instances: vec![],
                networks: vec![],
                pools: vec![("pool1".into(), json!({}))],
            },
        )
        .unwrap();
        fake.add_profile("default", json!({
            "name":"default", "config":{}, "devices":{"root":{"type":"disk","pool":"pool1","path":"/"}}
        }));
        let peer_socket = path.join("peer.sock");
        let token = path.join("peer.token");
        fs::write(&token, "arca_fixture").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        let cfg: Arc<NodeConfig> = Arc::new(
            serde_json::from_value(json!({
                "stateDir":path,
                "incus":{"socket":fake.socket()},
                "listen":{"unix":path.join("arca.sock")},
                "tokens":{"hashDir":path.join("tokens")},
                "kernel":{"projects":[PROJECT],"droiddProjects":[],"serviceCidr":"192.0.2.0/24"},
                "approval":{"linkedHosts":[{"name":"peer","socket":peer_socket,"tokenFile":token}]},
                "groupTunnels":[{
                    "group":"web","accountId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "tunnelId":TUNNEL,"tunnelService":CONNECTOR,"tunnelPort":9080,
                    "owner":false,"originHost":"edge"
                }],
            }))
            .unwrap(),
        );
        let templates = path.join("templates");
        fs::create_dir(&templates).unwrap();
        for (name, template) in [
            (
                "arca-edge.sh",
                include_str!("../../../../../templates/arca-edge.sh"),
            ),
            (
                "cloudflare-tunnel.json",
                include_str!("../../../../../templates/cloudflare-tunnel.json"),
            ),
        ] {
            fs::write(templates.join(name), template).unwrap();
        }
        let mut edge: Value =
            serde_json::from_str(include_str!("../../../../../templates/arca-edge.json")).unwrap();
        edge.as_object_mut().unwrap().remove("privatePort");
        fs::write(templates.join("arca-edge.json"), edge.to_string()).unwrap();
        fs::write(
            templates.join("app.json"),
            json!({
                "name":"app","kind":"oci","image":"registry.example.com/app","digest":OLD,
                "ports":[8000],"health":{"port":8000},"autostart":true,
            })
            .to_string(),
        )
        .unwrap();
        let mut plugins = PluginSet::new();
        plugins.add::<arca_netproject::NetProject>().unwrap();
        plugins.add::<service::Service>().unwrap();
        plugins.add::<Group>().unwrap();
        let verifier = ApprovalVerifier::new(
            "node".into(),
            OwnerKeys::new(
                SshSigVerifier::new(vec![]),
                PasskeyVerifier::refusing(arca_approval::ApprovalRefusal::NoVerifier),
            ),
            FileNonces::open(&path.join("nonces")).unwrap(),
        );
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                path,
                NodeKey::load_or_create(&path.join("node.key")).unwrap(),
                plugins,
                verifier,
                "node".into(),
                None,
                |retained| {
                    Ok(Box::new(
                        IncusProvider::new(
                            fake.socket().into(),
                            Family {
                                projects: vec![PROJECT.into()],
                                scratch: false,
                                droidd_projects: vec![],
                                reserved_cidrs: vec![],
                            },
                            path.join("secrets"),
                            retained,
                        )
                        .unwrap(),
                    ))
                },
                NOW,
            )
            .unwrap(),
        ));
        let local_node = kernel.lock().unwrap().node_id();
        let peer_node = NodeId([1; 32]);
        let record = Record::from_args(&json!({
            "id":"grp_00000000000000000000000000000001","name":"web","mode":"active",
            "coordinator":if coordinator_local {local_node} else {peer_node},
            "members":[{"node":local_node,"service":"app"},{"node":peer_node,"service":"app"}],
            "rollout":{"order":[local_node,peer_node],"settleSeconds":0},
        }))
        .unwrap();
        let healthy = Arc::new(AtomicBool::new(true));
        let local_health = healthy.clone();
        let options = UpdateOptions {
            probe: Arc::new(move |_, _, _, _, _| local_health.load(Ordering::Relaxed)),
            pace: Duration::from_millis(10),
        };
        let clock: Clock = Arc::new(|| NOW);
        let handlers = service_handlers_updating(
            kernel.clone(),
            clock.clone(),
            cfg.clone(),
            None,
            options.clone(),
        );
        let doctor = Caller {
            token_id: "doctor".into(),
            scope: Scope::Doctor,
            tools: None,
            limits: Default::default(),
        };
        let call = |verb, args| {
            handlers
                .iter()
                .find(|(name, _)| *name == verb)
                .unwrap()
                .1
                .call(args, &doctor)
                .unwrap()
        };
        for (name, template, start) in [
            ("edge", "arca-edge", false),
            ("app", "app", true),
            (CONNECTOR, "cloudflare-tunnel", false),
        ] {
            call(
                "service_create",
                json!({"name":name,"template":template,"start":start}),
            );
        }
        kernel
            .lock()
            .unwrap()
            .propose(
                vec![EntryChange::Put(service_entry(
                    "group-web",
                    Group::ID,
                    json!(record),
                ))],
                NOW,
            )
            .unwrap();
        assert_eq!(call("ingress_sync", json!({}))["cloudflare_synced"], true);
        fake.set_instance_status(PROJECT, CONNECTOR, "Running");
        let peer = Peer::start(peer_socket, path, &record, peer_node);
        let groups = Groups::new(kernel, clock, cfg, options, &handlers);
        Self {
            groups,
            record,
            fake,
            local_node,
            healthy,
            peer,
            _dir: dir,
        }
    }

    pub(in crate::group) fn set_peer_reachable(&self, reachable: bool) {
        self.peer.state.lock().unwrap().reachable = reachable;
    }

    fn run(&self, connector_timeout: Duration) -> Run<'_> {
        Run {
            groups: &self.groups,
            record: &self.record,
            node: self.local_node,
            shared: json!(self.record.digest()),
            timeout: 1,
            connector_timeout,
        }
    }

    fn event(&self) -> Event {
        Event {
            id: "rollout".into(),
            group: self.record.name.clone(),
            group_id: self.record.id.clone(),
            started_at: NOW,
            new_digest: NEW.into(),
            at: NOW,
            state: Phase::Begin,
            members: self
                .record
                .rollout
                .order
                .iter()
                .map(|node| MemberOutcome {
                    member: self.record.member(*node, None).unwrap().clone(),
                    outcome: Outcome::Untouched,
                    code: None,
                })
                .collect(),
            old_digests: self
                .record
                .members
                .iter()
                .map(|member| (member.node, OLD.into()))
                .collect(),
            reason: None,
            connector: None,
        }
    }

    pub(in crate::group) fn script_ready(&self, exits: impl IntoIterator<Item = i64>) {
        for exit in exits {
            self.fake.script_exec(ExecScript::new(
                ExecCommand::CloudflareReady.argv(),
                exit,
                "",
            ));
        }
    }
}

struct Peer {
    socket: PathBuf,
    state: Arc<Mutex<PeerState>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

struct PeerState {
    image: String,
    reachable: bool,
    active: bool,
    polls_until_ready: usize,
    undrain_polls: usize,
}

impl Peer {
    fn start(socket: PathBuf, dir: &Path, record: &Record, node: NodeId) -> Self {
        let listener = UnixListener::bind(&socket).unwrap();
        let state = Arc::new(Mutex::new(PeerState {
            image: OLD.into(),
            reachable: true,
            active: true,
            polls_until_ready: 0,
            undrain_polls: 0,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let peer_state = state.clone();
        let stopped = stop.clone();
        let journal = Journal::new(dir);
        let group_id = record.id.clone();
        let digest = record.digest();
        let member = record.member(node, None).unwrap().clone();
        let worker = thread::spawn(move || {
            for stream in listener.incoming() {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                let mut stream = stream.unwrap();
                let body = read_request(&mut stream);
                let mut state = peer_state.lock().unwrap();
                if !state.reachable {
                    stream
                        .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                    continue;
                }
                let result = match body["params"]["name"].as_str().unwrap() {
                    "arca_status" => json!({"node":node}),
                    "group_status" => {
                        let mut connector = json!({"tunnelId":TUNNEL,"active":state.active});
                        if let Some(event) = journal.latest(&group_id).unwrap()
                            && let Some(command) = event.connector
                            && command.node == node
                        {
                            connector["ack"] = json!({"id":event.id,"action":command.action});
                            connector["active"] = match command.action {
                                Action::Drain => json!(false),
                                Action::Undrain => {
                                    state.undrain_polls += 1;
                                    if state.undrain_polls > state.polls_until_ready {
                                        state.active = true;
                                    }
                                    json!(state.active)
                                }
                                Action::None => unreachable!(),
                            };
                            if command.action == Action::Drain {
                                state.active = false;
                                state.undrain_polls = 0;
                            }
                        }
                        let mut view =
                            member_view(&member, true, Some(digest.clone()), "running", Some(true));
                        view["imageDigest"] = json!(state.image);
                        view["updating"] = json!(false);
                        view["hasSnapshots"] = json!(false);
                        json!({"id":group_id,"digest":digest,"members":[view],"connector":connector})
                    }
                    "service_update" => {
                        state.image = body["params"]["arguments"]["digest"]
                            .as_str()
                            .unwrap()
                            .into();
                        json!({"updated":true,"digest":state.image})
                    }
                    verb => panic!("unexpected peer verb {verb}"),
                };
                let response =
                    json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":result}})
                        .to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{response}",
                    response.len()
                )
                .unwrap();
            }
        });
        Self {
            socket,
            state,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.socket);
        self.worker.take().unwrap().join().unwrap();
    }
}

fn read_request(stream: &mut UnixStream) -> Value {
    let mut reader = BufReader::new(stream);
    let mut size = None;
    loop {
        let mut line = String::new();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length: ") {
            size = Some(value.trim().parse().unwrap());
        }
    }
    let mut body = vec![0; size.unwrap()];
    reader.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[test]
fn two_member_rollout_waits_for_the_first_connector_before_draining_the_second() {
    for remote_first in [false, true] {
        let mut rig = Rig::new(true);
        if remote_first {
            rig.record.rollout.order.swap(0, 1);
            rig.script_ready([0, 1, 1, 0]);
        } else {
            rig.script_ready([1, 1, 0, 0]);
        }
        // Stay unready through the next member's health and drain checks if
        // the coordinator wrongly advances on the first acknowledgement.
        rig.peer.state.lock().unwrap().polls_until_ready = 3;
        let run = rig.run(Duration::from_secs(3));
        let mut event = rig.event();
        assert_eq!(run.preflight().unwrap(), event.old_digests);
        let reason = run.roll(&mut event);
        assert_eq!(
            reason,
            None,
            "remote first: {remote_first}; member results: {}",
            json!(event.members)
        );
        assert!(
            event
                .members
                .iter()
                .all(|member| member.outcome == Outcome::Updated)
        );
        assert_eq!(rig.peer.state.lock().unwrap().image, NEW);
        assert_eq!(run.member_view(rig.local_node)["imageDigest"], NEW);
        let mut commands = Vec::new();
        rig.groups
            .rollouts
            .read(|row| {
                if let Some(command) = row.connector {
                    commands.push((command.node, command.action));
                }
            })
            .unwrap();
        let [first, second] = rig.record.rollout.order[..] else {
            panic!("two members")
        };
        assert_eq!(
            commands,
            [
                (first, Action::Drain),
                (first, Action::Undrain),
                (second, Action::Drain),
                (second, Action::Undrain),
            ]
        );
    }
}

#[test]
fn undrain_times_out_when_the_local_or_remote_connector_never_becomes_active() {
    let rig = Rig::new(true);
    let run = rig.run(Duration::from_millis(600));
    let event = rig.event();
    for row in &event.members {
        let member = &row.member;
        // An unscripted local readiness exec exits 127. The remote acknowledges
        // Undrain but its simulated cloudflared also stays unready.
        rig.peer.state.lock().unwrap().polls_until_ready = usize::MAX;
        if member.node != rig.local_node {
            rig.script_ready([0]);
        }
        assert!(run.connector(&event, member, Action::Drain, false).is_ok());
        let started = Instant::now();
        let error = run
            .connector(&event, member, Action::Undrain, false)
            .expect_err("an unready connector must time out");
        assert!(error.outcome == Outcome::Unknown);
        assert_eq!(error.code, "GroupConnectorUnavailable");
        assert!(started.elapsed() >= run.connector_timeout);
    }
}

#[test]
fn revert_restores_the_old_image_without_another_active_connector() {
    let rig = Rig::new(true);
    let run = rig.run(Duration::from_secs(3));
    let mut event = rig.event();
    let member = &event.members[0].member;
    run.change(member, OLD, NEW)
        .unwrap_or_else(|error| panic!("{}", error.code));
    event.members[0].outcome = Outcome::Updated;
    rig.peer.state.lock().unwrap().active = false;
    rig.script_ready([0]);

    run.revert(&mut event);

    assert!(
        event.members[0].outcome == Outcome::Reverted,
        "{}",
        json!(event.members[0])
    );
    assert_eq!(run.member_view(rig.local_node)["imageDigest"], OLD);
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), 2);
}

#[test]
fn an_acknowledged_drain_can_be_retried_without_another_active_connector() {
    let rig = Rig::new(true);
    let run = rig.run(Duration::from_secs(3));
    let event = rig.event();
    let local = &event.members[0].member;
    assert!(run.connector(&event, local, Action::Drain, false).is_ok());
    rig.peer.state.lock().unwrap().active = false;
    assert!(run.connector(&event, local, Action::Drain, false).is_ok());
    assert_eq!(
        rig.fake.instance_status(PROJECT, CONNECTOR).as_deref(),
        Some("Stopped")
    );
}
