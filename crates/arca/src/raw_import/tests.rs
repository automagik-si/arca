use super::*;
use arca_link::{Link, Network, PairLink, State};
use iroh::EndpointAddr;
use iroh_tickets::endpoint::EndpointTicket;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::PathBuf;

const ID: &str = "svc_0123456789abcdef0123456789abcdef";
const PEER: &str = "exporter";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("pull-{:x}", getrandom::u64().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn node_config(state: &Path) -> Value {
    json!({
        "stateDir": state,
        "listen": {"unix": state.join("arca.sock")},
        "tokens": {"hashDir": state.join("tokens")},
        "kernel": {"droiddProjects": []}
    })
}

fn exporter_config(path: &Path, helper: Value) -> Value {
    let mut config = node_config(path);
    config["incus"] = json!({"socket": path.join("incus.sock")});
    config["kernel"]["projects"] = json!(["apps"]);
    config["kernel"]["workspaceMicrovm"] = json!({"rootfs": "workspace.ext4"});
    config["workloads"] = json!({
        "listen": SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
        "app": {"name": "apps", "settings": {
            "subnet": format!("{}/28", Ipv4Addr::from([10, 0, 0, 0])),
            "uidRange": 1, "dns": [Ipv4Addr::LOCALHOST], "egress": [Ipv4Addr::LOCALHOST],
            "kernel": "vmlinux",
            "supervisor": "workload.ext4", "scratch": "empty.ext4",
            "helper": helper, "maxInstances": 2
        }}
    });
    config
}

fn exporter(path: &Path, helper: Value) -> NodeConfig {
    serde_json::from_value(exporter_config(path, helper)).unwrap()
}

#[test]
fn fc_migrate_registration_on_hybrid_and_pure_firecracker_nodes() {
    let mut config = exporter(Path::new("."), json!(["helper"]));
    let registered = |config: &NodeConfig| {
        protocols(config)
            .into_iter()
            .map(|(alpn, _)| alpn)
            .collect::<Vec<_>>()
    };
    assert!(config.incus.is_some());
    assert_eq!(
        registered(&config),
        [ALPN, EXPORT_ALPN, arca_fc_migrate::transport::MIGRATE_ALPN]
    );
    config.incus = None;
    assert_eq!(
        registered(&config),
        [
            ALPN,
            EXPORT_ALPN,
            arca_fc_migrate::transport::MIGRATE_ALPN,
            b"arca/vm-move/1"
        ]
    );
    let workloads = config.workloads.take();
    assert!(registered(&config).is_empty());
    config.workloads = workloads;
    config.kernel.workspace_microvm = None;
    assert!(registered(&config).is_empty());
}

fn disk() -> Vec<u8> {
    let mut bytes = vec![42; raw_image::CHUNK * 2 + 9];
    bytes[1080..1082].copy_from_slice(&[0x53, 0xef]);
    bytes
}

fn cli(config: &Path, output: &Path, resume: bool) -> Result<Value, String> {
    let mut args = vec![
        "vm-import".into(),
        "pull".into(),
        PEER.into(),
        ID.into(),
        output.to_str().unwrap().into(),
        "--config".into(),
        config.to_str().unwrap().into(),
    ];
    if resume {
        args.push("--resume".into());
    }
    crate::run(&args)
        .map(|reply| reply.unwrap())
        .map_err(|error| format!("{error:?}"))
}

fn receipt(bytes: &[u8]) -> Value {
    json!({"ok":true,"id":ID,"bytes":bytes.len(),"sha256":hex::encode(Sha256::digest(bytes))})
}

async fn pair(sender: State, receiver: State, config: &NodeConfig) -> (Link, Link) {
    let source = Link::start_with_protocols(
        sender.clone(),
        arca_link::Config {
            name: Some(PEER.into()),
            ..Default::default()
        },
        Network::local(),
        protocols(config),
    )
    .await
    .unwrap();
    let destination = Link::start(receiver, Default::default(), Network::local())
        .await
        .unwrap();
    let mut invite = sender.pair(10).unwrap().link;
    invite.truncate(invite.find("&t=").unwrap() + 3);
    let addr = EndpointAddr::new(source.endpoint().id())
        .with_ip_addr(source.endpoint().bound_sockets()[0]);
    invite.push_str(&EndpointTicket::new(addr).to_string());
    destination
        .join(&PairLink::parse(&invite).unwrap())
        .await
        .unwrap();
    (source, destination)
}

#[tokio::test]
async fn cli_pulls_through_paired_link_from_a_hybrid_node() {
    timeout(Duration::from_secs(90), async {
        let scratch = Scratch::new();
        let receiver = State::new(scratch.0.join("r")).unwrap();
        let sender = State::new(scratch.0.join("s")).unwrap();
        let config_path = scratch.0.join("node.json");
        fs::write(&config_path, node_config(receiver.dir()).to_string()).unwrap();
        let bytes = disk();
        let expected = receipt(&bytes);
        let mut reply = Vec::new();
        raw_image::write_frame(
            &mut reply,
            &json!({"ok":true,"id":ID,"bytes":bytes.len(),"offset":0}),
        )
        .unwrap();
        reply.extend_from_slice(&bytes);
        raw_image::write_frame(&mut reply, &expected).unwrap();
        fs::write(scratch.0.join("reply"), reply).unwrap();
        let mut request = Vec::new();
        raw_image::write_frame(
            &mut request,
            &raw_image::ExportRequest {
                id: ID.into(),
                offset: 0,
                prefix_sha256: None,
            },
        )
        .unwrap();
        fs::write(scratch.0.join("request"), request).unwrap();
        let script = format!(
            r#"test "$2" = workspace && test "$3" = export-disk && test "$4" = {ID} &&
               cmp "$1/request" - && cat "$1/reply""#,
        );
        let config = exporter(
            sender.dir(),
            json!(["sh", "-ec", script, "export-fixture", scratch.0,]),
        );
        let (source, destination) = pair(sender, receiver, &config).await;

        let output = scratch.0.join("disk.ext4");
        let path = output.clone();
        let reply = tokio::task::spawn_blocking(move || cli(&config_path, &path, false))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, expected);
        assert_eq!(fs::read(&output).unwrap(), bytes);
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!output.with_extension("ext4.part").exists());
        source.shutdown().await;
        destination.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_move_request_goes_over_the_real_link_between_paired_nodes_only() {
    use crate::handlers::cold_move::link::{AskError, ask, serve};
    timeout(Duration::from_secs(90), async {
        let scratch = Scratch::new();
        let asks = State::new(scratch.0.join("r")).unwrap();
        let answers = State::new(scratch.0.join("s")).unwrap();
        let mut config = exporter(answers.dir(), json!(["helper"]));
        config.incus = None;
        serve(
            answers.dir(),
            Arc::new(|peer, request| Ok(json!([peer, request["op"]]))),
        )
        .unwrap();
        let (one, two) = pair(answers.clone(), asks.clone(), &config).await;
        let dir = asks.dir().to_path_buf();
        let request = || {
            let dir = dir.clone();
            tokio::task::spawn_blocking(move || ask(&dir, PEER, &json!({"op": "fit"})))
        };
        let own = asks.existing_id().unwrap().unwrap().to_string();
        assert_eq!(request().await.unwrap().unwrap(), json!([own, "fit"]));
        // The other node forgets this one, as `arca link remove` does it, and does not answer any more.
        for peer in answers.peers().unwrap() {
            let removed = arca_link::remove_running(&answers, &peer.name).await;
            assert_eq!(removed.unwrap(), 1);
        }
        let after = request().await.unwrap();
        assert!(matches!(after, Err(AskError::Unreachable(_))), "{after:?}");
        one.shutdown().await;
        two.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cli_forwards_fast_export_refusals() {
    timeout(Duration::from_secs(90), async {
        let scratch = Scratch::new();
        let receiver = State::new(scratch.0.join("r")).unwrap();
        let sender = State::new(scratch.0.join("s")).unwrap();
        let config_path = scratch.0.join("node.json");
        fs::write(&config_path, node_config(receiver.dir()).to_string()).unwrap();
        let mut reply = Vec::new();
        raw_image::write_frame(
            &mut reply,
            &json!({"ok":false,"error":"workspace jail still exists"}),
        )
        .unwrap();
        let frame = scratch.0.join("refusal");
        fs::write(&frame, reply).unwrap();
        let config = exporter(
            sender.dir(),
            json!([
                "sh",
                "-ec",
                r#"exec 0<&-; exec cat "$1""#,
                "export-fixture",
                frame
            ]),
        );
        let (source, destination) = pair(sender, receiver, &config).await;
        let output = scratch.0.join("disk.ext4");

        tokio::task::spawn_blocking(move || {
            for attempt in 1..=32 {
                assert_eq!(
                    cli(&config_path, &output, false).unwrap_err(),
                    r#"Runtime("workspace jail still exists")"#,
                    "pull {attempt}"
                );
                assert!(!output.exists());
                assert!(!output.with_extension("ext4.part").exists());
            }
        })
        .await
        .unwrap();
        source.shutdown().await;
        destination.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fc_migrate_cli_relays_a_verified_refusal_through_paired_link() {
    use arca_fc_migrate::{
        host::{HostFacts, Tsc},
        hot_snapshot::{Failure as MigrationFailure, Request, SourceState},
        transport::{FramedStream, MigrateFrame, MigrationStream},
        v2_core::{KeyId, MigrationId},
    };

    async fn encode(frame: MigrateFrame, path: &Path) {
        let mut stream = FramedStream::new(tokio::io::join(tokio::io::empty(), Vec::new()));
        stream.send(frame).await.unwrap();
        fs::write(path, stream.into_inner().into_inner().1).unwrap();
    }

    timeout(Duration::from_secs(30), async {
        let scratch = Scratch::new();
        let source = State::new(scratch.0.join("source")).unwrap();
        let target = State::new(scratch.0.join("target")).unwrap();
        let start = scratch.0.join("start");
        let reply = scratch.0.join("reply");
        let result = scratch.0.join("result");
        let paired_id = scratch.0.join("source-id");
        encode(
            MigrateFrame::HotStart { request: Request {
                workspace: ID.try_into().unwrap(), migration_id: MigrationId([1; 16]),
                source_key: KeyId([2; 32]), host: HostFacts::read("1.18.0", Tsc { khz: 2_000_000, scaling: false }).unwrap(),
                guest_address: None, gateway_mac: None, rootfs_sha256: None, disk_used_bytes: 0,
                memory_mib: 512, precopy_disk: true, precopy_memory: false,
            }},
            &start,
        ).await;
        let cause = "fixture declined before the source paused";
        encode(MigrateFrame::Failed { message: cause.into(), target_stopped: true }, &reply).await;
        encode(MigrateFrame::HotResult { result: Err(MigrationFailure {
            cause: cause.into(), source_state: SourceState::Running,
        }) }, &result).await;

        let target_helper = json!([
            "sh", "-ec",
            r#"test "$5" = hot-receive && test "$7" = "$(cat "$3")"
               head -c "$(wc -c < "$2")" | cmp -s - "$2"
               cat "$1""#,
            "fixture", reply, start, paired_id
        ]);
        let cfg = exporter(target.dir(), target_helper);
        let (target_link, source_link) = pair(target, source.clone(), &cfg).await;
        fs::write(&paired_id, source_link.endpoint().id().to_string()).unwrap();
        let source_helper = json!([
            "sh", "-ec", r#"cat "$1"; cmp -s - "$2"; cat "$3""#,
            "fixture", start, reply, result
        ]);
        let cfg_path = scratch.0.join("source.json");
        let mut config = exporter_config(source.dir(), source_helper);
        config.as_object_mut().unwrap().remove("incus");
        config["kernel"]["projects"] = json!([]);
        config["kernel"]["workspaceMicrovm"]["liveMove"] = json!(true);
        fs::write(&cfg_path, config.to_string()).unwrap();
        let outcome = tokio::task::spawn_blocking(move || {
            crate::run(&[
                "fc-migrate".into(), "send".into(), PEER.into(), ID.into(),
                "--config".into(), cfg_path.to_string_lossy().into_owned(),
            ])
        }).await.unwrap();
        assert!(matches!(
            outcome,
            Err(Failure::Tool(ref reply)) if reply["cause"] == cause && reply["source_state"] == "running"
        ), "unexpected CLI result: {outcome:?}");
        source_link.shutdown().await;
        target_link.shutdown().await;
    }).await.unwrap();
}

#[test]
fn fc_migrate_finish_and_status_are_local_and_the_attested_resume_is_gone() {
    let scratch = Scratch::new();
    let config = scratch.0.join("config.json");
    let helper = json!([
        "sh",
        "-ec",
        r#"test "$2" = workspace && test "$4" = "$1"
           case "$3" in hot-finish) ;; hot-status) echo '{"next":"finish"}';; *) exit 1;; esac"#,
        "fixture",
        ID
    ]);
    let mut cfg = exporter_config(&scratch.0, helper);
    cfg.as_object_mut().unwrap().remove("incus");
    cfg["kernel"]["projects"] = json!([]);
    fs::write(&config, cfg.to_string()).unwrap();
    let run = |words: &[&str]| {
        let mut args = vec!["fc-migrate".to_owned()];
        args.extend(words.iter().map(|word| word.to_string()));
        args.extend(["--config".into(), config.to_string_lossy().into_owned()]);
        crate::run(&args)
    };
    assert_eq!(run(&["finish", ID]).unwrap().unwrap()["finished"], true);
    assert_eq!(run(&["status", ID]).unwrap().unwrap()["next"], "finish");
    for words in [
        &["finish"][..],
        &["status"],
        &["settle", ID],
        &["resolve", ID, "--resume-source"],
    ] {
        assert!(matches!(run(words), Err(Failure::Usage(_))), "{words:?}");
    }
    // Without its setting the live move is not offered, and the helper is not asked.
    for words in [
        &["send", PEER, ID][..],
        &["prepare", PEER, ID, "--network", "{}"],
    ] {
        assert!(
            matches!(run(words), Err(Failure::Refused(why)) if why.contains("liveMove")),
            "{words:?}"
        );
    }
    // A move is settled with one paired host, never on a person's word.
    assert!(matches!(
        run(&["settle", "nobody", ID]),
        Err(Failure::Config(_))
    ));
}

#[tokio::test]
async fn fc_migrate_settles_what_needs_no_answer_while_the_other_host_is_down() {
    use arca_fc_migrate::{
        handover::Settled,
        hot_snapshot::SourceState,
        transport::{FramedStream, MigrateFrame, MigrationStream},
    };
    timeout(Duration::from_secs(30), async {
        let scratch = Scratch::new();
        let source = State::new(scratch.0.join("source")).unwrap();
        let target = State::new(scratch.0.join("target")).unwrap();
        let cfg = exporter(target.dir(), json!(["false"]));
        let (target_link, source_link) = pair(target, source.clone(), &cfg).await;
        target_link.shutdown().await;
        source_link.shutdown().await;

        let result = scratch.0.join("result");
        let mut stream = FramedStream::new(tokio::io::join(tokio::io::empty(), Vec::new()));
        let settled = Settled {
            moved: false,
            source_state: SourceState::Running,
            cleanup_error: None,
        };
        stream
            .send(MigrateFrame::SettleResult {
                result: Ok(settled),
            })
            .await
            .unwrap();
        fs::write(&result, stream.into_inner().into_inner().1).unwrap();
        // The helper sees the end of the stream at once, and only it decides.
        let helper = json!([
            "sh",
            "-ec",
            r#"case "$3" in
               hot-settle) test "$(wc -c)" = 0; cat "$1";;
               hot-send) exit 1;;
               esac"#,
            "fixture",
            result
        ]);
        let mut config = exporter_config(source.dir(), helper);
        config.as_object_mut().unwrap().remove("incus");
        config["kernel"]["projects"] = json!([]);
        config["kernel"]["workspaceMicrovm"]["liveMove"] = json!(true);
        let path = scratch.0.join("source.json");
        fs::write(&path, config.to_string()).unwrap();
        let run = |verb: &str| {
            let words = [
                "fc-migrate",
                verb,
                PEER,
                ID,
                "--config",
                path.to_str().unwrap(),
            ]
            .map(str::to_owned);
            tokio::task::spawn_blocking(move || crate::run(&words))
        };
        let settled = run("settle").await.unwrap().unwrap().unwrap();
        assert_eq!(settled["source_state"], "running");
        assert!(matches!(
            run("send").await.unwrap(),
            Err(Failure::Runtime(_))
        ));
    })
    .await
    .unwrap();
}
