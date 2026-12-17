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

fn exporter(path: &Path, helper: Value) -> NodeConfig {
    let mut config = node_config(path);
    config["incus"] = json!({"socket": path.join("incus.sock")});
    config["kernel"]["projects"] = json!(["apps"]);
    config["kernel"]["workspaceMicrovm"] = json!({"rootfs": "workspace.ext4"});
    config["workloads"] = json!({
        "listen": SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
        "app": {"name": "apps", "settings": {
            "subnet": "unused",
            "uidRange": 1, "dns": [], "egress": [], "kernel": "vmlinux",
            "supervisor": "workload.ext4", "scratch": "empty.ext4",
            "helper": helper, "maxInstances": 2
        }}
    });
    serde_json::from_value(config).unwrap()
}

#[test]
fn hybrid_and_pure_firecracker_nodes_register_both_protocols() {
    let mut config = exporter(Path::new("."), json!(["helper"]));
    let registered = |config: &NodeConfig| {
        protocols(config)
            .into_iter()
            .map(|(alpn, _)| alpn)
            .collect::<Vec<_>>()
    };
    assert!(config.incus.is_some());
    assert_eq!(registered(&config), [ALPN, EXPORT_ALPN]);
    config.incus = None;
    assert_eq!(registered(&config), [ALPN, EXPORT_ALPN]);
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
