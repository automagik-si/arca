//! The live node only serves onboarding to its local listeners.

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use arca_link::{Config, Link, Network, PairLink, State};
use serde_json::json;

struct Node {
    child: Child,
    dir: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn ready<T>(node: &mut Node, mut connect: impl FnMut() -> std::io::Result<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(connection) = connect() {
            return connection;
        }
        assert!(
            node.child.try_wait().unwrap().is_none(),
            "node exited during startup"
        );
        assert!(Instant::now() < deadline, "node listener did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn get(mut stream: impl Read + Write, host: &str, path: &str) -> u16 {
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut head = [0; 12];
    stream.read_exact(&mut head).unwrap();
    std::str::from_utf8(&head[9..12]).unwrap().parse().unwrap()
}

struct LinkProcess(Child);

impl Drop for LinkProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn onboarding_is_mounted_on_loopback_and_owner_unix_but_absent_from_proxy_and_link_relay() {
    let dir = std::env::temp_dir().join(format!("arca-onboard-serve-{}", std::process::id()));
    let tokens = dir.join("tokens");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&tokens)
        .unwrap();
    let unix = dir.join("node.sock");
    // Reserve two distinct ports until the config is ready.
    let loopback_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let loopback = loopback_port.local_addr().unwrap();
    let proxy = proxy_port.local_addr().unwrap();
    let config = dir.join("node.json");
    fs::write(&config, json!({
        "stateDir": dir,
        "incus": { "socket": dir.join("absent-incus.sock") },
        "listen": { "unix": unix, "loopback": loopback, "proxy": { "addr": proxy, "peer": Ipv4Addr::LOCALHOST } },
        "tokens": { "hashDir": tokens },
        "kernel": { "droiddProjects": [] },
        "link": { "name": "owner", "localOnly": true }
    }).to_string()).unwrap();
    drop((loopback_port, proxy_port));

    let child = Command::new(env!("CARGO_BIN_EXE_arca"))
        .args(["serve", "--config"])
        .arg(&config)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut node = Node { child, dir };
    let host = loopback.to_string();
    for route in ["/onboard", "/api/local/bootstrap"] {
        let owner = ready(&mut node, || UnixStream::connect(&unix));
        assert_eq!(get(owner, "localhost", route), 200, "{route}");
        let door = ready(&mut node, || TcpStream::connect(loopback));
        assert_eq!(get(door, &host, route), 200, "{route}");
        let reverse_proxy = ready(&mut node, || TcpStream::connect(proxy));
        assert_eq!(get(reverse_proxy, &host, route), 404, "{route}");
    }

    let link_process = Command::new(env!("CARGO_BIN_EXE_arca"))
        .args(["link", "serve", "--config"])
        .arg(&config)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut external = LinkProcess(link_process);
    let owner = State::new(&node.dir).unwrap();
    let caller = State::new(node.dir.join("caller")).unwrap();
    let link = Link::start(caller, Config::default(), Network::local())
        .await
        .unwrap();
    let pairing = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            assert!(external.0.try_wait().unwrap().is_none());
            if let Ok(pairing) = owner.pair(1) {
                break pairing.link;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        link.join(&PairLink::parse(&pairing).unwrap())
            .await
            .unwrap();
        let connection = link.connect("owner", b"arca/mcp/1").await.unwrap();
        for path in ["/onboard", "/api/local/bootstrap"] {
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            send.write_all(request.as_bytes()).await.unwrap();
            let raw = recv.read_to_end(4096).await.unwrap();
            send.finish().unwrap();
            let raw = String::from_utf8(raw).unwrap();
            assert_eq!(raw.split_whitespace().nth(1), Some("404"), "{path}: {raw}");
        }
    })
    .await
    .unwrap();
    let local = UnixStream::connect(&unix).unwrap();
    assert_eq!(get(local, "localhost", "/onboard"), 200);
    link.shutdown().await;
}
