use arca_link::{Config, Link, Network, PAIR_ALPN, PairLink, State};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::EndpointAddr;
use iroh_tickets::endpoint::EndpointTicket;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{net::UnixListener, time::timeout};

const FORWARD: &[u8] = b"test/1";
/// The bound on a test that starts nodes and waits out the server's 10-second accept deadline. It only keeps a broken
/// test from waiting for ever: what the test checks never depends on it, and starting two nodes on a loaded machine
/// once took most of a 14-second bound before the deadline had even begun.
const LOADED: Duration = Duration::from_secs(90);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).unwrap();
        let path =
            std::env::temp_dir().join(format!("arca-link-{}", URL_SAFE_NO_PAD.encode(bytes)));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn state(&self) -> State {
        State::new(&self.0).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn node(temp: &Temp, name: &str, echo: bool) -> Link {
    let forward = if echo {
        BTreeMap::from([("test/1".to_string(), temp.0.join("echo.sock"))])
    } else {
        BTreeMap::new()
    };
    Link::start(
        temp.state(),
        Config {
            name: Some(name.to_string()),
            forward,
            ..Config::default()
        },
        Network::local(),
    )
    .await
    .unwrap()
}
fn addr(node: &Link) -> EndpointAddr {
    EndpointAddr::new(node.endpoint().id()).with_ip_addr(node.endpoint().bound_sockets()[0])
}
fn invite(temp: &Temp, node: &Link) -> String {
    let mut output = temp.state().pair(10).unwrap();
    // Production status uses endpoint.addr(); tests explicitly ticket the bound local address.
    let offset = output.link.find("&t=").unwrap();
    output.link.truncate(offset + 3);
    output
        .link
        .push_str(&EndpointTicket::new(addr(node)).to_string());
    output.link
}
async fn paired(temp: &Temp, host: &Link, guest: &Link) -> String {
    let text = invite(temp, host);
    guest.join(&PairLink::parse(&text).unwrap()).await.unwrap();
    text
}
async fn echo(listener: UnixListener) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            break;
        };
        tokio::spawn(async move {
            let (mut read, mut write) = socket.split();
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
    }
}

#[tokio::test]
async fn pair_forward_remove_and_mesh_membership() {
    timeout(Duration::from_secs(20), async {
        let (a, b, c) = (Temp::new(), Temp::new(), Temp::new());
        let listener = UnixListener::bind(a.0.join("echo.sock")).unwrap();
        let echo_task = tokio::spawn(echo(listener));
        let host = node(&a, "first", true).await;
        let guest = node(&b, "second & unicode λ", true).await;
        let third = node(&c, "third", false).await;
        // The command's pair path creates status-backed state and the URI consumed by join.
        let text = paired(&a, &host, &guest).await;
        assert_eq!(
            b.state().peers().unwrap()[0].id,
            host.endpoint().id().to_string()
        );
        assert_eq!(a.state().peers().unwrap()[0].name, "second & unicode λ");
        assert!(!a.0.join("pairing.json").exists());
        assert!(
            guest.join(&PairLink::parse(&text).unwrap()).await.is_err(),
            "a consumed code cannot be reused"
        );

        let conn = guest
            .endpoint()
            .connect(addr(&host), FORWARD)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let bytes: Vec<_> = (0..=255).cycle().take(256 * 1024).collect();
        let send_task = tokio::spawn(async move {
            send.write_all(&bytes).await.unwrap();
            send.finish().unwrap();
            bytes
        });
        let echoed = recv.read_to_end(512 * 1024).await.unwrap();
        assert_eq!(echoed, send_task.await.unwrap());

        // A second stream stays live until membership is removed.
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"open").await.unwrap();
        let mut data = [0; 4];
        recv.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"open");
        paired(&b, &guest, &third).await;
        assert!(
            b.state()
                .peers()
                .unwrap()
                .iter()
                .any(|p| p.id == third.endpoint().id().to_string())
        );
        guest.sync_peers().await.unwrap();
        host.sync_peers().await.unwrap();
        third.sync_peers().await.unwrap();
        assert!(
            a.state()
                .peers()
                .unwrap()
                .iter()
                .any(|p| p.id == third.endpoint().id().to_string())
        );
        assert!(
            c.state()
                .peers()
                .unwrap()
                .iter()
                .any(|p| p.id == host.endpoint().id().to_string())
        );

        assert_eq!(a.state().remove("second & unicode λ").unwrap(), 1);
        host.refresh_peers();
        let closed = conn.closed().await;
        assert!(closed.to_string().contains("not paired"), "{closed}");
        assert!(recv.read_exact(&mut data).await.is_err());
        host.shutdown().await;
        guest.shutdown().await;
        third.shutdown().await;
        assert!(!a.0.join("status.json").exists());
        echo_task.abort();
    })
    .await
    .expect("local link test deadline");
}

#[tokio::test]
async fn codes_expire_and_wrong_guesses_are_counted() {
    timeout(Duration::from_secs(20), async {
        let (a, b) = (Temp::new(), Temp::new());
        let host = node(&a, "first", false).await;
        let guest = node(&b, "second", false).await;
        let text = invite(&a, &host);
        let mut wrong = text.clone();
        let start = wrong.find("&c=").unwrap() + 3;
        let end = wrong[start..].find('&').unwrap() + start;
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let random = URL_SAFE_NO_PAD.encode(random);
        wrong.replace_range(start..end, &random);
        for _ in 0..3 {
            assert!(guest.join(&PairLink::parse(&wrong).unwrap()).await.is_err());
        }
        let pending: serde_json::Value =
            serde_json::from_slice(&fs::read(a.0.join("pairing.json")).unwrap()).unwrap();
        assert_eq!(pending["failures"], 3);
        assert_eq!(pending["tries"][guest.endpoint().id().to_string()], 3);
        assert!(
            guest.join(&PairLink::parse(&text).unwrap()).await.is_err(),
            "peer is exhausted even with the correct code"
        );
        let mut pending = pending;
        pending["tries"] = serde_json::json!({});
        pending["failures"] = serde_json::json!(1000);
        fs::write(
            a.0.join("pairing.json"),
            serde_json::to_vec(&pending).unwrap(),
        )
        .unwrap();
        assert!(
            guest.join(&PairLink::parse(&text).unwrap()).await.is_err(),
            "code-wide limit"
        );
        a.state().pair_at(1, 0).unwrap();
        let pending: serde_json::Value =
            serde_json::from_slice(&fs::read(a.0.join("pairing.json")).unwrap()).unwrap();
        let expired = format!(
            "arca://pair?v=1&n=first&c={}&t={}",
            pending["code"].as_str().unwrap(),
            EndpointTicket::new(addr(&host))
        );
        assert!(
            guest
                .join(&PairLink::parse(&expired).unwrap())
                .await
                .is_err()
        );
        assert!(a.state().peers().unwrap().is_empty());
        assert!(b.state().peers().unwrap().is_empty());
        let fresh = paired(&a, &host, &guest).await;
        assert!(PairLink::parse(&fresh).is_ok());
        host.shutdown().await;
        guest.shutdown().await;
    })
    .await
    .expect("pair test deadline");
}

#[tokio::test]
async fn unknown_peer_never_opens_local_socket_and_disk_admission_is_live() {
    timeout(Duration::from_secs(20), async {
        let (a, b) = (Temp::new(), Temp::new());
        let listener = UnixListener::bind(a.0.join("echo.sock")).unwrap();
        let host = node(&a, "first", true).await;
        let guest = node(&b, "second", false).await;
        let connection = guest
            .endpoint()
            .connect(addr(&host), FORWARD)
            .await
            .unwrap();
        assert!(connection.closed().await.to_string().contains("not paired"));
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        paired(&a, &host, &guest).await;
        // No sweep is needed for admission on the next connection.
        a.state().remove("second").unwrap();
        let connection = guest
            .endpoint()
            .connect(addr(&host), FORWARD)
            .await
            .unwrap();
        assert!(connection.closed().await.to_string().contains("not paired"));
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        host.shutdown().await;
        guest.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn malformed_pair_lines_and_running_join_are_bounded() {
    timeout(Duration::from_secs(20), async {
        let (a, b) = (Temp::new(), Temp::new());
        let host = node(&a, "first λ &", false).await;
        let guest = node(&b, "second", false).await;
        let text = invite(&a, &host);
        assert_eq!(PairLink::parse(&text).unwrap().name, "first λ &");
        let peer = arca_link::join_running(&b.state(), &text).await.unwrap();
        assert_eq!(peer.id, host.endpoint().id().to_string());
        // The same endpoint key is used through local control.
        assert_eq!(
            a.state().peers().unwrap()[0].id,
            guest.endpoint().id().to_string()
        );
        let conn = guest
            .endpoint()
            .connect(addr(&host), PAIR_ALPN)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&vec![b'x'; 4096]).await.unwrap();
        send.finish().unwrap();
        assert!(recv.read_to_end(4096).await.is_err());
        // A successful pairing connection is also revoked if its caller leaves it open.
        let fresh = invite(&a, &host);
        let code = fresh
            .split("&c=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();
        let paired_conn = guest
            .endpoint()
            .connect(addr(&host), PAIR_ALPN)
            .await
            .unwrap();
        let (mut send, mut recv) = paired_conn.open_bi().await.unwrap();
        let mut request =
            serde_json::to_vec(&serde_json::json!({"code": code, "device": "second"})).unwrap();
        request.push(b'\n');
        send.write_all(&request).await.unwrap();
        send.finish().unwrap();
        let reply: serde_json::Value =
            serde_json::from_slice(&recv.read_to_end(4096).await.unwrap()).unwrap();
        assert_eq!(reply["ok"], true);
        a.state().remove("second").unwrap();
        host.refresh_peers();
        assert!(
            paired_conn
                .closed()
                .await
                .to_string()
                .contains("not paired")
        );
        host.shutdown().await;
        guest.shutdown().await;
    })
    .await
    .unwrap();
}

#[test]
fn state_is_private_keys_are_stable_and_stale_status_is_refused() {
    let temp = Temp::new();
    let state = temp.state();
    let first = state.secret().unwrap();
    assert_eq!(first.public(), state.secret().unwrap().public());
    assert_eq!(fs::read(temp.0.join("secret.key")).unwrap().len(), 32);
    assert_eq!(
        fs::metadata(temp.0.join("secret.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(state.pair(10).is_err());
    fs::write(temp.0.join("status.json"), b"{}").unwrap();
    assert!(state.status().is_err());
    for text in [
        "",
        "arca://pair?",
        "arca://pair?v=2&n=x&c=secret&t=bad",
        "arca://pair?v=1&v=1",
        "arca://pair?n=%zz",
    ] {
        let error = PairLink::parse(text).err().unwrap();
        assert_eq!(error.to_string(), "invalid pairing link");
    }
}

#[tokio::test]
async fn first_stream_and_first_pair_line_have_an_accept_deadline() {
    timeout(LOADED, async {
        let (a, b) = (Temp::new(), Temp::new());
        let host = node(&a, "first", false).await;
        let guest = node(&b, "second", false).await;
        let no_stream = guest
            .endpoint()
            .connect(addr(&host), PAIR_ALPN)
            .await
            .unwrap();
        let partial_line = guest
            .endpoint()
            .connect(addr(&host), PAIR_ALPN)
            .await
            .unwrap();
        let (mut send, _recv) = partial_line.open_bi().await.unwrap();
        send.write_all(b"{").await.unwrap();
        // The deadline is timed from here, after the node startups a loaded machine makes slow. Both connections were
        // accepted before this, so the server's 10-second deadline has at most 10 seconds left; the margin is for the
        // load, and a deadline made much longer is still caught.
        let connected = Instant::now();
        // Each is closed by the server's accept deadline, and says so: a close for any other reason is not this one.
        let (first, second) = tokio::join!(no_stream.closed(), partial_line.closed());
        let waited = connected.elapsed();
        assert!(first.to_string().contains("too slow"), "{first}");
        assert!(second.to_string().contains("too slow"), "{second}");
        assert!(
            waited < Duration::from_secs(30),
            "the accept deadline closed the idle connections only {waited:?} after they were made"
        );
        host.shutdown().await;
        guest.shutdown().await;
    })
    .await
    .expect("accept deadline must close both idle connections");
}

#[tokio::test]
async fn pairing_sanitizes_device_names_before_storing() {
    timeout(LOADED, async {
        let (a, b) = (Temp::new(), Temp::new());
        let host = node(&a, "first", false).await;
        let guest = node(&b, "second", false).await;
        let controls: String = (0..=31).map(char::from).collect();
        for (device, expected) in [
            (
                format!("{controls}{}\u{001f}", "λ".repeat(61)),
                "λ".repeat(60),
            ),
            (controls, "device".to_string()),
            (String::new(), "device".to_string()),
        ] {
            let text = invite(&a, &host);
            let code = text.split("&c=").nth(1).unwrap().split('&').next().unwrap();
            let connection = guest
                .endpoint()
                .connect(addr(&host), PAIR_ALPN)
                .await
                .unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            let mut bytes =
                serde_json::to_vec(&serde_json::json!({"code": code, "device": device})).unwrap();
            bytes.push(b'\n');
            send.write_all(&bytes).await.unwrap();
            send.finish().unwrap();
            let reply: serde_json::Value =
                serde_json::from_slice(&recv.read_to_end(4096).await.unwrap()).unwrap();
            assert_eq!(reply["ok"], true);
            assert_eq!(a.state().peers().unwrap()[0].name, expected);
            connection.close(0u32.into(), b"done");
        }
        host.shutdown().await;
        guest.shutdown().await;
    })
    .await
    .expect("name sanitation test deadline");
}

fn assert_members(temp: &Temp, nodes: &[&Link]) {
    let peers = temp.state().peers().unwrap();
    assert_eq!(peers.len(), nodes.len(), "{peers:?}");
    for node in nodes {
        let peer = peers
            .iter()
            .find(|p| p.id == node.endpoint().id().to_string())
            .unwrap();
        assert!(peer.ticket.is_some());
        assert_eq!(peer.addr().unwrap().id, node.endpoint().id());
    }
}

#[tokio::test]
async fn three_members_mesh_tickets_allow_guest_to_guest_forwarding() {
    timeout(Duration::from_secs(30), async {
        let (a, b, c) = (Temp::new(), Temp::new(), Temp::new());
        let listener = UnixListener::bind(c.0.join("echo.sock")).unwrap();
        let echo_task = tokio::spawn(echo(listener));
        let first = node(&a, "first", false).await;
        let second = node(&b, "second", false).await;
        let third = node(&c, "third", true).await;
        paired(&a, &first, &second).await;
        paired(&a, &first, &third).await;
        first.sync_peers().await.unwrap();
        second.sync_peers().await.unwrap();
        third.sync_peers().await.unwrap();
        assert_members(&a, &[&second, &third]);
        assert_members(&b, &[&first, &third]);
        assert_members(&c, &[&first, &second]);
        let peer = b
            .state()
            .peers()
            .unwrap()
            .into_iter()
            .find(|p| p.id == third.endpoint().id().to_string())
            .unwrap();
        let connection = second
            .endpoint()
            .connect(peer.addr().unwrap(), FORWARD)
            .await
            .unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(b"mesh bytes").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(100).await.unwrap(), b"mesh bytes");
        first.shutdown().await;
        second.shutdown().await;
        third.shutdown().await;
        echo_task.abort();
    })
    .await
    .expect("three member deadline");
}

#[tokio::test]
async fn offline_member_startup_catches_joins_and_removals_without_resurrection() {
    timeout(Duration::from_secs(60), async {
        // Offline local peers drop UDP on loopback until the per-peer exchange timeout fires;
        // live loopback exchanges finish in milliseconds, so 750 ms gives wide headroom while
        // keeping offline-peer syncs fast.
        let peer_timeout = Duration::from_millis(750);
        let (a, b, c, d) = (Temp::new(), Temp::new(), Temp::new(), Temp::new());
        let echo_task = tokio::spawn(echo(UnixListener::bind(a.0.join("echo.sock")).unwrap()));
        let first = node(&a, "first", true).await;
        let fourth = node(&d, "fourth", false).await;
        paired(&a, &first, &fourth).await;
        fourth.shutdown().await;
        let second = node(&b, "second", false).await;
        let third = node(&c, "third", false).await;
        paired(&a, &first, &second).await;
        paired(&a, &first, &third).await;
        let fourth = node(&d, "fourth", false).await;
        // Explicit exchanges finish asynchronous startup catch-up deterministically.
        fourth.sync_peers_within(peer_timeout).await.unwrap();
        second.sync_peers_within(peer_timeout).await.unwrap();
        third.sync_peers_within(peer_timeout).await.unwrap();
        assert_members(&d, &[&first, &second, &third]);
        assert_members(&b, &[&first, &third, &fourth]);
        assert_members(&c, &[&first, &second, &fourth]);
        let connection = second
            .endpoint()
            .connect(addr(&first), FORWARD)
            .await
            .unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(b"live").await.unwrap();
        let mut bytes = [0; 4];
        recv.read_exact(&mut bytes).await.unwrap();
        fourth.shutdown().await;
        assert_eq!(
            arca_link::remove_running(&a.state(), "second")
                .await
                .unwrap(),
            1
        );
        assert!(connection.closed().await.to_string().contains("not paired"));
        assert!(recv.read_exact(&mut bytes).await.is_err());
        first.sync_peers_within(peer_timeout).await.unwrap();
        third.sync_peers_within(peer_timeout).await.unwrap();
        assert!(
            !c.state()
                .peers()
                .unwrap()
                .iter()
                .any(|p| p.name == "second")
        );
        let fourth = node(&d, "fourth", false).await;
        fourth.sync_peers_within(peer_timeout).await.unwrap();
        assert_members(&d, &[&first, &third]);
        assert!(fs::read(d.0.join("removed.json")).unwrap().len() > 2);
        // A removed member cannot use an old snapshot to reintroduce itself.
        second.sync_peers_within(peer_timeout).await.unwrap();
        fourth.sync_peers_within(peer_timeout).await.unwrap();
        assert_members(&d, &[&first, &third]);
        fourth.shutdown().await;
        let fourth = node(&d, "fourth", false).await;
        fourth.sync_peers_within(peer_timeout).await.unwrap();
        assert_members(&d, &[&first, &third]);
        first.shutdown().await;
        second.shutdown().await;
        third.shutdown().await;
        fourth.shutdown().await;
        echo_task.abort();
    })
    .await
    .expect("offline member deadline");
}

#[tokio::test]
async fn mesh_introductions_cross_a_member_that_is_not_the_pairing_host() {
    timeout(Duration::from_secs(80), async {
        let peer_timeout = Duration::from_millis(750);
        let (a, b, c, d) = (Temp::new(), Temp::new(), Temp::new(), Temp::new());
        let second = node(&b, "second", false).await;
        let third = node(&c, "third", false).await;
        paired(&b, &second, &third).await;
        third.shutdown().await;
        let first = node(&a, "first", false).await;
        let fourth = node(&d, "fourth", false).await;
        paired(&a, &first, &fourth).await;
        paired(&a, &first, &second).await;
        second.sync_peers_within(peer_timeout).await.unwrap();
        assert!(
            b.state()
                .peers()
                .unwrap()
                .iter()
                .any(|p| p.id == fourth.endpoint().id().to_string() && p.ticket.is_some())
        );
        first.shutdown().await;
        fourth.shutdown().await;
        // C still only knows B. A and D are offline throughout C's catch-up,
        // so their records must travel A -> B -> C, never directly from A.
        assert_eq!(c.state().peers().unwrap().len(), 1);
        assert_eq!(
            c.state().peers().unwrap()[0].id,
            second.endpoint().id().to_string()
        );
        let third = node(&c, "third", false).await;
        third.sync_peers_within(peer_timeout).await.unwrap();
        let peers = c.state().peers().unwrap();
        assert_eq!(peers.len(), 3);
        for name in ["first", "second", "fourth"] {
            assert!(peers.iter().any(|p| p.name == name && p.ticket.is_some()));
        }
        second.shutdown().await;
        third.shutdown().await;
    })
    .await
    .expect("transitive mesh deadline");
}

#[tokio::test]
async fn mesh_lines_are_bounded_and_malformed_requests_do_not_mutate_state() {
    timeout(Duration::from_secs(20), async {
        let (a, b) = (Temp::new(), Temp::new());
        let host = node(&a, "first", false).await;
        let guest = node(&b, "second", false).await;
        paired(&a, &host, &guest).await;
        for line in [vec![b'x'; 64 * 1024], b"{bad}\n".to_vec(), b"{}\n".to_vec(), b"{\"peers\":[{\"id\":\"bad\",\"name\":\"x\",\"paired\":0,\"seen\":0}],\"removed\":[]}\n".to_vec()] {
            let connection = guest.endpoint().connect(addr(&host), arca_link::PEERS_ALPN).await.unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&line).await.unwrap();
            send.finish().unwrap();
            assert!(recv.read_to_end(64 * 1024).await.is_err());
            assert_members(&a, &[&guest]);
        }
        let mut boundary = b"{\"peers\":[],\"removed\":[]}".to_vec();
        boundary.resize(64 * 1024 - 1, b' ');
        boundary.push(b'\n');
        let connection = guest.endpoint().connect(addr(&host), arca_link::PEERS_ALPN).await.unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&boundary).await.unwrap();
        send.finish().unwrap();
        assert!(!recv.read_to_end(64 * 1024).await.unwrap().is_empty());
        connection.close(0u32.into(), b"done");
        // A legal snapshot larger than the pairing bound still works.
        let peer = a.state().peers().unwrap().remove(0);
        let snapshot = serde_json::json!({"peers": vec![peer; 20], "removed": []});
        let mut line = serde_json::to_vec(&snapshot).unwrap();
        assert!(line.len() > 4096 && line.len() < 64 * 1024);
        line.push(b'\n');
        let connection = guest.endpoint().connect(addr(&host), arca_link::PEERS_ALPN).await.unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&line).await.unwrap();
        send.finish().unwrap();
        assert!(!recv.read_to_end(64 * 1024).await.unwrap().is_empty());
        host.shutdown().await;
        guest.shutdown().await;
    }).await.unwrap();
}

#[tokio::test]
async fn forwarded_stream_cap_backpressures_and_every_stream_round_trips() {
    timeout(Duration::from_secs(20), async {
        let (a, b) = (Temp::new(), Temp::new());
        let listener = UnixListener::bind(a.0.join("echo.sock")).unwrap();
        let host = node(&a, "first", true).await;
        let guest = node(&b, "second", false).await;
        paired(&a, &host, &guest).await;
        let (accepted, mut accepts) = tokio::sync::mpsc::unbounded_channel();
        let (release, released) = tokio::sync::watch::channel(false);
        let echo_task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    socket = listener.accept() => {
                        let (mut socket, _) = socket.unwrap();
                        accepted.send(()).unwrap();
                        let mut released = released.clone();
                        tasks.spawn(async move {
                            if !*released.borrow_and_update() { released.changed().await.unwrap(); }
                            let (mut read, mut write) = socket.split();
                            tokio::io::copy(&mut read, &mut write).await.unwrap();
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        });
        let connection = guest
            .endpoint()
            .connect(addr(&host), FORWARD)
            .await
            .unwrap();
        let mut streams = tokio::task::JoinSet::new();
        for index in 0..40u8 {
            let connection = connection.clone();
            streams.spawn(async move {
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                send.write_all(&[index]).await.unwrap();
                send.finish().unwrap();
                assert_eq!(recv.read_to_end(10).await.unwrap(), [index]);
            });
        }
        for _ in 0..arca_link::FORWARDED_STREAM_LIMIT {
            accepts.recv().await.unwrap();
        }
        assert!(
            timeout(Duration::from_millis(100), accepts.recv())
                .await
                .is_err(),
            "a seventeenth socket must wait"
        );
        release.send(true).unwrap();
        while let Some(result) = streams.join_next().await {
            result.unwrap();
        }
        // The same connection keeps working after draining the concurrent batch.
        for index in 0..20u8 {
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&[index]).await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(10).await.unwrap(), [index]);
        }
        host.shutdown().await;
        guest.shutdown().await;
        echo_task.abort();
    })
    .await
    .expect("stream cap deadline");
}

#[tokio::test]
async fn pending_connection_guard_refuses_fifth_and_stream_releases_a_slot() {
    timeout(LOADED, async {
        let (a, b) = (Temp::new(), Temp::new());
        let echo_task = tokio::spawn(echo(UnixListener::bind(a.0.join("echo.sock")).unwrap()));
        let host = node(&a, "first", true).await;
        let guest = node(&b, "second", false).await;
        paired(&a, &host, &guest).await;
        let mut pending = Vec::new();
        for _ in 0..4 {
            pending.push(
                guest
                    .endpoint()
                    .connect(addr(&host), FORWARD)
                    .await
                    .unwrap(),
            );
        }
        // The fifth is refused by the guard at once. That is told by how it ends, not by the clock: one the guard let in
        // would sit pending until the accept deadline closed it as too slow.
        match guest.endpoint().connect(addr(&host), FORWARD).await {
            Err(_) => {}
            Ok(connection) => {
                let reason = connection.closed().await;
                assert!(
                    !reason.to_string().contains("too slow"),
                    "the fifth pending connection was let in and only the deadline closed it: {reason}"
                );
            }
        }
        let (mut send, mut recv) = pending[0].open_bi().await.unwrap();
        send.write_all(b"trust").await.unwrap();
        let mut bytes = [0; 5];
        recv.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"trust");
        let admitted = guest
            .endpoint()
            .connect(addr(&host), FORWARD)
            .await
            .unwrap();
        let (mut send, mut recv) = admitted.open_bi().await.unwrap();
        send.write_all(b"next").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(10).await.unwrap(), b"next");
        host.shutdown().await;
        guest.shutdown().await;
        echo_task.abort();
    })
    .await
    .expect("pending guard test deadline");
}

#[tokio::test]
async fn all_link_state_files_have_private_modes() {
    let (a, b) = (Temp::new(), Temp::new());
    let host = node(&a, "first", false).await;
    let guest = node(&b, "second", false).await;
    paired(&a, &host, &guest).await;
    a.state().pair(10).unwrap();
    a.state().remove("second").unwrap();
    for name in [
        "secret.key",
        "peers.json",
        "status.json",
        "pairing.json",
        "removed.json",
    ] {
        assert_eq!(
            fs::metadata(a.0.join(name)).unwrap().permissions().mode() & 0o777,
            0o600,
            "{name}"
        );
    }
    host.shutdown().await;
    guest.shutdown().await;
}

#[test]
fn state_directory_is_created_private_and_refuses_group_or_other_permissions() {
    let temp = Temp::new();
    let dir = temp.0.join("new");
    State::new(&dir).unwrap();
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for mode in [0o701, 0o702, 0o704, 0o710, 0o720, 0o740] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        let error = State::new(&dir).err().unwrap();
        assert!(matches!(error, arca_link::Error::Config(_)));
        assert_eq!(
            error.to_string(),
            "link state directory must have mode 0700"
        );
    }
}

#[tokio::test]
async fn online_mesh_removal_reaches_all_members_and_closes_forwarded_stream() {
    timeout(Duration::from_secs(30), async {
        let (a, b, c, d) = (Temp::new(), Temp::new(), Temp::new(), Temp::new());
        let echo_task = tokio::spawn(echo(UnixListener::bind(a.0.join("echo.sock")).unwrap()));
        let first = node(&a, "first", true).await;
        let second = node(&b, "second", false).await;
        let third = node(&c, "third", false).await;
        let fourth = node(&d, "fourth", false).await;
        paired(&a, &first, &second).await;
        paired(&a, &first, &third).await;
        paired(&a, &first, &fourth).await;
        first.sync_peers().await.unwrap();
        let connection = second
            .endpoint()
            .connect(addr(&first), FORWARD)
            .await
            .unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(b"live").await.unwrap();
        let mut bytes = [0; 4];
        recv.read_exact(&mut bytes).await.unwrap();
        assert_eq!(
            arca_link::remove_running(&a.state(), "second")
                .await
                .unwrap(),
            1
        );
        assert!(connection.closed().await.to_string().contains("not paired"));
        assert!(recv.read_exact(&mut bytes).await.is_err());
        first.sync_peers().await.unwrap();
        third.sync_peers().await.unwrap();
        fourth.sync_peers().await.unwrap();
        assert_members(&a, &[&third, &fourth]);
        assert_members(&c, &[&first, &fourth]);
        assert_members(&d, &[&first, &third]);
        first.shutdown().await;
        second.shutdown().await;
        third.shutdown().await;
        fourth.shutdown().await;
        echo_task.abort();
    })
    .await
    .expect("online removal deadline");
}

#[tokio::test]
async fn startup_returns_while_initial_mesh_sync_waits_for_a_silent_peer() {
    let temp = Temp::new();
    let silent = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .relay_mode(iroh::RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            0,
        )))
        .unwrap()
        .bind()
        .await
        .unwrap();
    let peer = arca_link::Peer {
        id: silent.id().to_string(),
        name: "silent".to_string(),
        paired: 1,
        seen: 1,
        ticket: Some(
            EndpointTicket::new(
                EndpointAddr::new(silent.id()).with_ip_addr(silent.bound_sockets()[0]),
            )
            .to_string(),
        ),
    };
    fs::write(
        temp.0.join("peers.json"),
        serde_json::to_vec(&vec![peer]).unwrap(),
    )
    .unwrap();
    fs::set_permissions(temp.0.join("peers.json"), fs::Permissions::from_mode(0o600)).unwrap();
    let link = timeout(Duration::from_secs(2), node(&temp, "first", false))
        .await
        .expect("startup must return without waiting for its peer");
    // Observe the automatic first sync, leaving the handshake unanswered.
    let _incoming = timeout(Duration::from_secs(2), silent.accept())
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(6), link.shutdown())
        .await
        .expect("shutdown cancels the pending startup sync");
    silent.close().await;
}

fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
async fn node_with(temp: &Temp, name: &str, config: Config) -> Link {
    Link::start(
        temp.state(),
        Config {
            name: Some(name.to_string()),
            ..config
        },
        Network::local(),
    )
    .await
    .unwrap()
}
/// Pair the guest with the host, drop the host's address from the guest's record and restart the guest, so the
/// only address a fresh endpoint holds for the host is the one its config names.
async fn paired_and_restarted(
    temp: &Temp,
    host_temp: &Temp,
    host: &Link,
    guest: Link,
    config: Config,
) -> Link {
    paired(host_temp, host, &guest).await;
    guest.shutdown().await;
    let path = temp.0.join("peers.json");
    let mut peers: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for peer in peers.as_array_mut().unwrap() {
        peer.as_object_mut().unwrap().remove("ticket");
    }
    fs::write(&path, serde_json::to_vec(&peers).unwrap()).unwrap();
    node_with(temp, "guest", config).await
}

#[tokio::test]
async fn a_named_address_is_dialled_and_reported_as_the_direct_path() {
    timeout(Duration::from_secs(20), async {
        let (a, b) = (Temp::new(), Temp::new());
        let port = free_port();
        let host = node_with(
            &a,
            "host",
            Config {
                port: Some(port),
                ..Config::default()
            },
        )
        .await;
        let named: std::net::SocketAddr = host.endpoint().bound_sockets()[0];
        assert_eq!(named.port(), port, "link.port fixes the bound port");
        let first = node(&b, "guest", false).await;
        let config = Config {
            peers: BTreeMap::from([("host".to_string(), vec![named])]),
            ..Config::default()
        };
        let guest = paired_and_restarted(&b, &a, &host, first, config).await;
        assert_eq!(b.state().peers().unwrap()[0].ticket, None);
        let conn = guest.connect("host", PAIR_ALPN).await.unwrap();
        let paths = guest.paths();
        let path = paths.get("host").expect("the host has a path");
        assert_eq!(path.via, "direct");
        assert_eq!(path.addr.as_deref(), Some(named.to_string().as_str()));
        assert!(path.named);
        // Once the connection is closed nothing is in use, whatever iroh remembers of the address.
        conn.close(0u32.into(), b"done");
        conn.closed().await;
        // The start-up membership sync may still hold a connection of its own; it ends within moments.
        for _ in 0..100 {
            if guest.paths().get("host").is_some_and(|p| p.via == "idle") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let paths = guest.paths();
        let path = paths.get("host").expect("a paired peer is always listed");
        assert_eq!(
            (path.via.as_str(), path.addr.as_deref(), path.named),
            ("idle", None, false)
        );
        guest.shutdown().await;
        host.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_named_address_that_does_not_answer_falls_back_to_the_recorded_one() {
    timeout(Duration::from_secs(20), async {
        let (a, b) = (Temp::new(), Temp::new());
        let host = node(&a, "host", false).await;
        let first = node(&b, "guest", false).await;
        paired(&a, &host, &first).await;
        first.shutdown().await;
        // The record keeps its ticket; the config names a port nothing listens on.
        let dead: std::net::SocketAddr = ([127, 0, 0, 1], free_port()).into();
        let config = Config {
            peers: BTreeMap::from([("host".to_string(), vec![dead])]),
            ..Config::default()
        };
        let guest = node_with(&b, "guest", config).await;
        let conn = guest.connect("host", PAIR_ALPN).await.unwrap();
        let paths = guest.paths();
        let path = paths.get("host").expect("the host has a path");
        let real = host.endpoint().bound_sockets()[0].to_string();
        assert_eq!(
            (path.via.as_str(), path.addr.as_deref(), path.named),
            ("direct", Some(real.as_str()), false)
        );
        conn.close(0u32.into(), b"done");
        guest.shutdown().await;
        host.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn without_the_keys_a_peer_with_no_address_cannot_be_dialled() {
    timeout(Duration::from_secs(20), async {
        let (a, b) = (Temp::new(), Temp::new());
        let host = node(&a, "host", false).await;
        let first = node(&b, "guest", false).await;
        let guest = paired_and_restarted(&b, &a, &host, first, Config::default()).await;
        let result = timeout(Duration::from_secs(3), guest.connect("host", PAIR_ALPN)).await;
        assert!(
            !matches!(result, Ok(Ok(_))),
            "no named address and no ticket: no path"
        );
        let paths = guest.paths();
        assert!(
            paths
                .get("host")
                .is_none_or(|p| p.via == "idle" && !p.named)
        );
        guest.shutdown().await;
        host.shutdown().await;
    })
    .await
    .unwrap();
}

#[test]
fn config_refuses_bad_addresses_and_ports() {
    for (text, why) in [
        (r#"{"peers":{"host":["192.0.2.10"]}}"#, "no port"),
        (
            r#"{"peers":{"host":["not-an-address:7000"]}}"#,
            "not an address",
        ),
        (r#"{"peers":{"host":["192.0.2.10:0"]}}"#, "port zero"),
        (r#"{"peers":{"host":["0.0.0.0:7000"]}}"#, "unspecified"),
        (r#"{"peers":{"host":["224.0.0.1:7000"]}}"#, "multicast"),
        (r#"{"peers":{"host":[]}}"#, "empty list"),
        (r#"{"peers":{"":["192.0.2.10:7000"]}}"#, "empty name"),
        (r#"{"port":0}"#, "port zero"),
        (r#"{"port":70000}"#, "port out of range"),
    ] {
        let refused = serde_json::from_str::<Config>(text).is_err()
            || serde_json::from_str::<Config>(text)
                .unwrap()
                .check()
                .is_err();
        assert!(refused, "{why}: {text}");
    }
    let good: Config = serde_json::from_str(
        r#"{"port":7000,"peers":{"host":["192.0.2.10:7000","[2001:db8::1]:7000"]}}"#,
    )
    .unwrap();
    good.check().unwrap();
    assert_eq!(good.port, Some(7000));
}

#[test]
fn without_the_keys_the_config_is_unchanged() {
    let config: Config = serde_json::from_str("{}").unwrap();
    assert_eq!(config, Config::default());
    assert!(config.peers.is_empty() && config.port.is_none());
    config.check().unwrap();
}

#[tokio::test]
async fn a_fixed_port_that_is_taken_is_named_in_the_error() {
    let holder = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = holder.local_addr().unwrap().port();
    let temp = Temp::new();
    let result = Link::start(
        temp.state(),
        Config {
            port: Some(port),
            ..Config::default()
        },
        Network::local(),
    )
    .await;
    let message = result
        .err()
        .expect("a taken port stops the start")
        .to_string();
    assert!(message.contains(&port.to_string()), "{message}");
}

#[path = "support/loopback.rs"]
mod loopback;

#[tokio::test]
async fn path_now_reports_selected_named_path_with_two_open_paths() {
    use arca_link::{ConnectionHandler, Handler};
    use iroh::{Endpoint, RelayMode, TransportAddr, endpoint::presets};
    use std::{net::SocketAddr, sync::Arc};

    const PROBE: &[u8] = b"path-test/1";
    timeout(Duration::from_secs(15), async {
        let (a, b) = (Temp::new(), Temp::new());
        let (host_wire, guest_wire) = (loopback::Wire::new(), loopback::Wire::new());
        let named: SocketAddr = (std::net::Ipv4Addr::new(127, 0, 0, 2), free_port()).into();
        let network = |wire: &loopback::Wire, addr| {
            Network::configured(
                Endpoint::builder(presets::Minimal)
                    .relay_mode(RelayMode::Disabled)
                    .clear_ip_transports()
                    .bind_addr(addr)
                    .unwrap()
                    .add_custom_transport(wire.transport()),
            )
        };
        let handler: ConnectionHandler = Arc::new(|_| Box::pin(async { Ok(()) }));
        let host = Link::start_with_protocols(
            a.state(),
            Config {
                name: Some("host".into()),
                ..Config::default()
            },
            network(&host_wire, named),
            [(PROBE, Handler::Connection(handler.clone()))],
        )
        .await
        .unwrap();
        let guest = Link::start_with_protocols(
            b.state(),
            Config {
                peers: BTreeMap::from([("host".into(), vec![named])]),
                ..Config::default()
            },
            network(&guest_wire, ([127, 0, 0, 1], 0).into()),
            [(PROBE, Handler::Connection(handler))],
        )
        .await
        .unwrap();
        // Let the initial membership exchange finish without peers. Use the backup as the
        // only dial address, then advertise the named IP to iroh on that established session.
        tokio::time::sleep(Duration::from_millis(50)).await;
        for (temp, id, name) in [
            (&a, guest.endpoint().id(), "guest"),
            (&b, host.endpoint().id(), "host"),
        ] {
            let peer = arca_link::Peer {
                id: id.to_string(),
                name: name.into(),
                paired: 1,
                seen: 1,
                ticket: None,
            };
            let peers = temp.0.join("peers.json");
            fs::write(&peers, serde_json::to_vec(&[peer]).unwrap()).unwrap();
            fs::set_permissions(peers, fs::Permissions::from_mode(0o600)).unwrap();
        }
        // Wait for the poll to load the fixtures without a mesh dial introducing the named IP.
        host.paired_peers()
            .wait_for(|peers| peers.contains_key(&guest.endpoint().id()))
            .await
            .unwrap();
        guest
            .paired_peers()
            .wait_for(|peers| peers.contains_key(&host.endpoint().id()))
            .await
            .unwrap();
        let backup = EndpointAddr::from_parts(host.endpoint().id(), [host_wire.address()]);
        let conn = guest.endpoint().connect(backup, PROBE).await.unwrap();
        assert_eq!(
            conn.paths().iter().next().unwrap().remote_addr(),
            &host_wire.address()
        );
        let direct = EndpointAddr::new(host.endpoint().id()).with_ip_addr(named);
        // The second dial only introduces the address. The pairing ALPN is exempt from
        // tracking, so PathNow can select only a path from the first connection.
        let dialing = tokio::spawn({
            let endpoint = guest.endpoint().clone();
            async move {
                if let Ok(connection) = endpoint.connect(direct, PAIR_ALPN).await {
                    connection.close(0u32.into(), b"address learned");
                }
            }
        });
        loop {
            let paths = conn.paths();
            let selected = paths.iter().find(|path| path.is_selected());
            if let Some(selected) = selected
                && selected.remote_addr() == &TransportAddr::Ip(named)
                && paths.iter().next().is_some_and(|path| !path.is_selected())
            {
                let path = &guest.paths()["host"];
                let TransportAddr::Ip(selected) = selected.remote_addr() else {
                    unreachable!()
                };
                assert_eq!(*selected, named);
                assert_eq!(path.addr.as_deref(), Some(selected.to_string().as_str()));
                assert!(path.named);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            arca_link::remove_running(&b.state(), "host").await.unwrap(),
            1
        );
        assert_eq!(
            conn.closed().await,
            iroh::endpoint::ConnectionError::LocallyClosed
        );
        dialing.abort();
        guest.shutdown().await;
        host.shutdown().await;
    })
    .await
    .expect("the named path must be selected while the backup remains first");
}

type Held = (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<bool>);

/// Holds the link's files as another process or a busy disk can, until told to let go. It lets go after `at_most` in
/// any case, so that a runtime that stands still fails its test and does not hang it. Then the thread returns `false`.
fn hold_files(temp: &Temp, at_most: Duration) -> Held {
    let lock = fs::File::open(temp.0.join(".link.lock")).unwrap();
    lock.lock().unwrap();
    let (let_go, told) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let told = told.recv_timeout(at_most).is_ok();
        drop(lock);
        told
    });
    (let_go, holder)
}

/// The link looks at its files every two seconds, so in this time a regular look begins.
const LOOKED: Duration = Duration::from_millis(2500);

/// Holds the files of a link that has started, and returns once one of its regular looks waits for them.
async fn hold_a_look(temp: &Temp) -> Held {
    // A look writes this file last. Once it is there, the start and the first look are over.
    let paths = temp.0.join("paths.json");
    let first = async {
        while !paths.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(LOADED, first)
        .await
        .expect("the link never looked at its files");
    let held = hold_files(temp, Duration::from_secs(20));
    tokio::time::sleep(LOOKED).await;
    // Every look replaces the file, so a look was due and does not get on if the file stays as it is.
    let written = || fs::metadata(&paths).unwrap().modified().unwrap();
    let before = written();
    tokio::time::sleep(LOOKED).await;
    assert_eq!(before, written(), "no look waits for the held files");
    held
}

async fn closes(endpoint: &iroh::Endpoint) {
    let closed = async {
        while !endpoint.is_closed() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(5), closed)
        .await
        .expect("a link that stops closes its endpoint without waiting for its files");
}

/// The link once waited for its files on the runtime's own thread, and nothing else in the process ran meanwhile: no
/// connection, and no heartbeat to the other machines.
#[tokio::test]
async fn a_link_that_waits_for_its_files_leaves_the_runtime_free() {
    let temp = Temp::new();
    let link = node(&temp, "held", false).await;
    let (let_go, holder) = hold_a_look(&temp).await;
    let _ = let_go.send(());
    assert!(
        holder.join().unwrap(),
        "the runtime stood still while the link waited for its files"
    );
    link.shutdown().await;
}

/// Work on the files cannot be cut off once it has begun. A link that stops waits for it, so nothing is written later
/// and the next link finds the directory free.
#[tokio::test]
async fn a_link_that_stops_leaves_no_work_on_its_files_behind() {
    let temp = Temp::new();
    let link = node(&temp, "stopping", false).await;
    let endpoint = link.endpoint().clone();
    let (let_go, holder) = hold_a_look(&temp).await;
    let stopping = tokio::spawn(link.shutdown());
    // With the endpoint closed, only the look that waits for the files is left to hold up the stop.
    closes(&endpoint).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !stopping.is_finished(),
        "the link stopped while a look at its files was still waiting"
    );
    assert!(
        temp.state().status().is_ok(),
        "another link could have taken the directory"
    );
    let _ = let_go.send(());
    assert!(holder.join().unwrap());
    timeout(LOADED, stopping).await.unwrap().unwrap();
    let nothing_left = |when: &str| {
        for name in ["status.json", "paths.json", ".link-control.sock"] {
            assert!(!temp.0.join(name).exists(), "{name} is there {when}");
        }
    };
    nothing_left("after the stop");
    assert_eq!(
        temp.state().status().unwrap_err().to_string(),
        "link serve is not running"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    nothing_left("some time after the stop");
    let next = node(&temp, "next", false).await;
    next.shutdown().await;
}

#[tokio::test]
async fn a_link_told_to_stop_while_its_start_waits_for_the_files_closes_at_once() {
    let temp = Temp::new();
    let link = node(&temp, "starting", false).await;
    let endpoint = link.endpoint().clone();
    // The link's task has not run yet, so the first thing it does is wait for these files.
    let (let_go, holder) = hold_files(&temp, Duration::from_secs(20));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let stopping = tokio::spawn(link.shutdown());
    closes(&endpoint).await;
    let _ = let_go.send(());
    assert!(holder.join().unwrap());
    timeout(LOADED, stopping).await.unwrap().unwrap();
    assert!(!temp.0.join("status.json").exists());
}

/// Pairing and removal have deadlines for the network, and the longest is 15 seconds. A slow disk once ran into them:
/// the caller heard that the change had failed, and then the disk made it.
#[tokio::test]
async fn a_change_that_the_disk_makes_late_is_not_reported_as_failed() {
    timeout(LOADED, async {
        let (a, b, c) = (Temp::new(), Temp::new(), Temp::new());
        let first = node(&a, "first", false).await;
        let second = node(&b, "second", false).await;
        let third = node(&c, "third", false).await;
        paired(&a, &first, &second).await;
        let text = invite(&c, &third);
        let state = b.state();
        let names = || -> Vec<String> {
            let peers = state.peers().unwrap();
            peers.into_iter().map(|peer| peer.name).collect()
        };
        let (let_go, holder) = hold_files(&b, LOADED);
        let release = async {
            tokio::time::sleep(Duration::from_secs(16)).await;
            let before = names();
            let _ = let_go.send(());
            before
        };
        let (removed, joined, before) = tokio::join!(
            arca_link::remove_running(&state, "first"),
            arca_link::join_running(&state, &text),
            release
        );
        assert!(holder.join().unwrap());
        assert_eq!(
            before,
            ["first"],
            "the disk made a change while it was held"
        );
        assert_eq!(removed.unwrap(), 1);
        assert_eq!(joined.unwrap().name, "third");
        assert_eq!(names(), ["third"]);
        first.shutdown().await;
        second.shutdown().await;
        third.shutdown().await;
    })
    .await
    .expect("late change test deadline");
}

/// Returns once a regular look at the files has just ended. The next one begins two seconds later, so what asks for the
/// files now is the first to wait for them.
async fn a_look_ends(temp: &Temp) {
    let paths = temp.0.join("paths.json");
    let written = || fs::metadata(&paths).and_then(|file| file.modified()).ok();
    let before = written();
    let next = async {
        while written() == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(LOADED, next)
        .await
        .expect("the link never looked at its files");
}

/// A host whose files were held once paired a guest that had given up: the guest's caller heard that nothing was
/// paired, and the host used up the code and listed the guest.
#[tokio::test]
async fn a_host_does_not_pair_a_guest_that_gave_up_while_its_files_were_held() {
    timeout(LOADED, async {
        let (a, b) = (Temp::new(), Temp::new());
        let host = node(&a, "first", false).await;
        let guest = node(&b, "second", false).await;
        let text = invite(&a, &host);
        let link = PairLink::parse(&text).unwrap();
        let code = || fs::read(a.0.join("pairing.json")).unwrap();
        let before = code();
        a_look_ends(&a).await;
        let (let_go, holder) = hold_files(&a, LOADED);
        let begun = Instant::now();
        assert!(guest.join(&link).await.is_err());
        assert!(
            begun.elapsed() >= Duration::from_secs(10),
            "the guest did not wait for the held files"
        );
        // The host needs a moment to hear that the guest is gone.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = let_go.send(());
        assert!(holder.join().unwrap());
        // The host works on its files in the order it was asked, so once this is answered the pairing is over.
        assert_eq!(
            arca_link::remove_running(&a.state(), "nobody")
                .await
                .unwrap(),
            0
        );
        assert!(a.state().peers().unwrap().is_empty());
        assert!(b.state().peers().unwrap().is_empty());
        assert_eq!(code(), before, "the code was used up or counted against");
        guest.join(&link).await.unwrap();
        assert_members(&a, &[&guest]);
        assert_members(&b, &[&host]);
        guest.shutdown().await;
        host.shutdown().await;
    })
    .await
    .expect("abandoned pairing test deadline");
}

/// A link that stopped once dropped the local requests it had taken. The caller of a removal heard that it had failed,
/// and then the disk made it.
#[tokio::test]
async fn a_link_that_stops_answers_a_removal_it_has_begun() {
    timeout(LOADED, async {
        let (a, b) = (Temp::new(), Temp::new());
        let host = node(&a, "first", false).await;
        let guest = node(&b, "second", false).await;
        paired(&a, &host, &guest).await;
        let endpoint = host.endpoint().clone();
        let (let_go, holder) = hold_files(&a, LOADED);
        let state = a.state();
        let removing =
            tokio::spawn(async move { arca_link::remove_running(&state, "second").await });
        // The link has the request by then, and the held files keep it from the change.
        tokio::time::sleep(Duration::from_secs(1)).await;
        // This client never says what it wants. The link must not wait for it.
        let idle = tokio::net::UnixStream::connect(a.0.join(".link-control.sock"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let stopping = tokio::spawn(host.shutdown());
        closes(&endpoint).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!stopping.is_finished(), "the link left the removal behind");
        assert!(!removing.is_finished(), "the removal was cut off");
        let _ = let_go.send(());
        assert!(holder.join().unwrap());
        assert_eq!(removing.await.unwrap().unwrap(), 1);
        timeout(Duration::from_secs(5), stopping)
            .await
            .expect("the link waited for a client that asked for nothing")
            .unwrap();
        assert!(a.state().peers().unwrap().is_empty());
        assert!(!a.0.join("status.json").exists());
        drop(idle);
        guest.shutdown().await;
    })
    .await
    .expect("removal during stop test deadline");
}

/// Only the connections that others opened were on record, so a removed peer kept those that this node had opened.
#[tokio::test]
async fn a_removal_closes_the_connections_this_node_opened() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    const MCP: &str = "arca/mcp/1";
    timeout(LOADED, async {
        let (a, b) = (Temp::new(), Temp::new());
        let socket = a.0.join("echo.sock");
        let echo_task = tokio::spawn(echo(UnixListener::bind(&socket).unwrap()));
        let config = Config {
            forward: BTreeMap::from([(MCP.to_string(), socket)]),
            ..Config::default()
        };
        let host = node_with(&a, "first", config).await;
        let guest = node(&b, "second", false).await;
        paired(&a, &host, &guest).await;

        let opened = guest.connect("first", MCP.as_bytes()).await.unwrap();
        let (mut send, mut recv) = opened.open_bi().await.unwrap();
        let mut bytes = [0; 4];
        send.write_all(b"live").await.unwrap();
        recv.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"live");

        // The same for a connection opened for another local process.
        let control = tokio::net::UnixStream::connect(b.0.join(".link-control.sock"))
            .await
            .unwrap();
        let mut dialled = BufReader::new(control);
        dialled.write_all(b"{\"dial\":\"first\"}\n").await.unwrap();
        let mut reply = String::new();
        dialled.read_line(&mut reply).await.unwrap();
        assert_eq!(reply, "{\"ok\":true}\n");
        dialled.write_all(b"ping").await.unwrap();
        dialled.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ping");

        assert_eq!(
            arca_link::remove_running(&b.state(), "first")
                .await
                .unwrap(),
            1
        );
        // The removal is answered after its sweep, so nothing is left to wait for.
        assert_eq!(
            opened.close_reason(),
            Some(iroh::endpoint::ConnectionError::LocallyClosed),
            "the removed peer is still connected"
        );
        let left = timeout(Duration::from_secs(5), dialled.read(&mut bytes))
            .await
            .expect("the removed peer still serves a local process");
        assert!(matches!(left, Ok(0) | Err(_)), "{left:?}");
        guest.shutdown().await;
        host.shutdown().await;
        echo_task.abort();
    })
    .await
    .expect("outbound removal test deadline");
}

#[tokio::test]
async fn gossip_dial_requires_cached_pairing_and_updates_seen() {
    use arca_link::{ConnectionHandler, Handler};
    use iroh::{
        Endpoint, RelayMode,
        endpoint::{ConnectError, ConnectWithOptsError, presets},
    };
    use std::sync::Arc;

    const GOSSIP: &[u8] = b"/iroh-gossip/1";
    timeout(Duration::from_secs(15), async {
        let temp = Temp::new();
        let state = temp.state();
        let handler: ConnectionHandler = Arc::new(|_| Box::pin(async { Ok(()) }));
        let link = Link::start_with_protocols(
            state.clone(),
            Config::default(),
            Network::local(),
            [(GOSSIP, Handler::Connection(handler))],
        )
        .await
        .unwrap();
        let outside = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .alpns(vec![GOSSIP.to_vec()])
            .bind()
            .await
            .unwrap();
        let address = EndpointAddr::new(outside.id()).with_ip_addr(outside.bound_sockets()[0]);
        let accepting = tokio::spawn({
            let outside = outside.clone();
            async move {
                loop {
                    // Refresh may also try the membership ALPN, which this endpoint lacks.
                    if let Ok(connection) = outside.accept().await.unwrap().await {
                        return connection;
                    }
                }
            }
        });
        let rejected = link.endpoint().connect(address.clone(), GOSSIP).await;
        assert!(
            matches!(
                rejected,
                Err(ConnectError::Connect {
                    source: ConnectWithOptsError::LocallyRejected { .. },
                    ..
                })
            ),
            "{rejected:?}"
        );
        assert!(!accepting.is_finished());

        let peers = temp.0.join("peers.json");
        let peer = arca_link::Peer {
            id: outside.id().to_string(),
            name: "outside".into(),
            paired: 1,
            seen: 1,
            ticket: None,
        };
        fs::write(&peers, serde_json::to_vec(&[peer]).unwrap()).unwrap();
        fs::set_permissions(peers, fs::Permissions::from_mode(0o600)).unwrap();
        link.refresh_peers();
        let outgoing = link.endpoint().connect(address, GOSSIP).await.unwrap();
        let incoming = accepting.await.unwrap();
        assert_eq!(incoming.alpn(), GOSSIP);
        assert_eq!(outgoing.remote_id(), outside.id());
        link.refresh_peers();
        assert!(state.peers().unwrap()[0].seen > 1);

        state.remove("outside").unwrap();
        link.refresh_peers();
        assert!(link.paired_peers().borrow().is_empty());
        assert_eq!(
            outgoing.closed().await,
            iroh::endpoint::ConnectionError::LocallyClosed
        );
        link.shutdown().await;
        outside.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn control_dial_defaults_to_mcp_and_admits_the_import_protocol_only_for_paired_peers() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    timeout(LOADED, async {
        let (a, b) = (Temp::new(), Temp::new());
        let mut forward = BTreeMap::new();
        let mut echoes = tokio::task::JoinSet::new();
        for (alpn, marker) in [("arca/mcp/1", b'M'), ("arca/http/1", b'H')] {
            let path = a.0.join(format!("echo-{marker}.sock"));
            let listener = UnixListener::bind(&path).unwrap();
            forward.insert(alpn.to_owned(), path);
            echoes.spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut body = [0; 4];
                stream.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"ping");
                stream.write_u8(marker).await.unwrap();
                stream.write_all(&body).await.unwrap();
            });
        }
        let host = Link::start_with_protocols(
            a.state(),
            Config {
                name: Some("host".into()),
                forward,
                ..Default::default()
            },
            Network::local(),
            [(
                &b"arca/vm-import/1"[..],
                arca_link::Handler::Connection(std::sync::Arc::new(|c| {
                    Box::pin(async move {
                        let (mut send, mut recv) = c.accept_bi().await.unwrap();
                        let mut body = [0; 4];
                        recv.read_exact(&mut body).await.unwrap();
                        assert!(recv.read(&mut [0; 1]).await.unwrap().is_none());
                        send.write_u8(b'I').await.unwrap();
                        send.write_all(&body).await.unwrap();
                        send.finish().unwrap();
                        Ok(())
                    })
                })),
            )],
        )
        .await
        .unwrap();
        let guest = node(&b, "guest", false).await;
        // An unpaired endpoint can know the address and negotiate TLS; it cannot use the handler.
        if let Ok(connection) = guest
            .endpoint()
            .connect(addr(&host), b"arca/vm-import/1")
            .await
            && let Ok((mut send, mut recv)) = connection.open_bi().await
            && send.write_all(b"ping").await.is_ok()
        {
            assert!(recv.read_exact(&mut [0; 5]).await.is_err());
        }
        paired(&a, &host, &guest).await;

        let dial = |request: &'static str| {
            let socket = b.0.join(".link-control.sock");
            async move {
                let mut stream = BufReader::new(UnixStream::connect(socket).await.unwrap());
                stream.write_all(request.as_bytes()).await.unwrap();
                stream.write_all(b"\n").await.unwrap();
                let mut reply = String::new();
                stream.read_line(&mut reply).await.unwrap();
                (
                    stream,
                    serde_json::from_str::<serde_json::Value>(&reply).unwrap(),
                )
            }
        };
        for (request, expected) in [
            (r#"{"dial":"host"}"#, b"Mping"),
            (r#"{"dial":"host","alpn":"arca/vm-import/1"}"#, b"Iping"),
            (r#"{"dial":"host","alpn":"arca/http/1"}"#, b"Hping"),
        ] {
            let (mut stream, reply) = dial(request).await;
            assert_eq!(reply, serde_json::json!({"ok":true}));
            stream.write_all(b"ping").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut body = [0; 5];
            stream.read_exact(&mut body).await.expect(request);
            assert_eq!(&body, expected);
        }
        let (_, denied) = dial(r#"{"dial":"absent","alpn":"arca/pair/1"}"#).await;
        assert!(
            denied["error"]
                .as_str()
                .unwrap()
                .contains("unsupported dial ALPN")
        );
        let (_, denied) = dial(r#"{"dial":"host","alpn":"arca/http/1","extra":true}"#).await;
        assert!(denied["error"].is_string());
        assert!(denied.get("ok").is_none());
        let (_, denied) = dial(r#"{"dial":"host","alpn":null}"#).await;
        assert!(denied["error"].is_string());
        assert!(denied.get("ok").is_none());
        while let Some(result) = echoes.join_next().await {
            result.unwrap();
        }
        guest.shutdown().await;
        host.shutdown().await;
    })
    .await
    .unwrap();
}
