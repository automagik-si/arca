use super::*;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection};

const HOST: &str = "www.example.com";
const NODE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const NOW: u64 = 1_793_361_600_000;
const MINUTE: u64 = 60_000;

/// What a test has in place of the network of its thread: names, servers and the public authorities.
#[derive(Default)]
struct Outside {
    names: BTreeMap<String, Vec<IpAddr>>,
    /// The local port that answers for an address. Nobody is at one that is not here.
    servers: BTreeMap<SocketAddr, u16>,
    /// What answers there from the connection after the next one on.
    later: BTreeMap<SocketAddr, u16>,
    roots: Vec<CertificateDer<'static>>,
    connected: Vec<SocketAddr>,
    /// Called at each lookup.
    during_lookup: Option<Box<dyn Fn()>>,
}

impl Outside {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.names
            .get(host)
            .cloned()
            .ok_or_else(|| "no such name".into())
    }

    fn connect(&mut self, to: SocketAddr) -> io::Result<TcpStream> {
        self.connected.push(to);
        let now = self.servers.get(&to).copied();
        if let Some(port) = self.later.remove(&to) {
            self.servers.insert(to, port);
        }
        match now {
            Some(port) => TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
            None => Err(io::ErrorKind::ConnectionRefused.into()),
        }
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        for root in &self.roots {
            roots.add(root.clone()).unwrap();
        }
        // The verifier takes no empty store.
        if roots.is_empty() {
            roots
                .roots
                .extend_from_slice(webpki_roots::TLS_SERVER_ROOTS);
        }
        roots
    }
}

thread_local! {
    static OUTSIDE: RefCell<Option<Outside>> = const { RefCell::new(None) };
}

fn outside<T>(look: impl FnOnce(&mut Outside) -> T) -> Option<T> {
    OUTSIDE.with(|held| held.borrow_mut().as_mut().map(look))
}

pub(super) fn faked_resolve(host: &str) -> Option<Result<Vec<IpAddr>, String>> {
    outside(|net| {
        if let Some(seen) = &net.during_lookup {
            seen();
        }
        net.resolve(host)
    })
}

pub(super) fn faked_connect(to: SocketAddr) -> Option<io::Result<TcpStream>> {
    outside(|net| net.connect(to))
}

pub(super) fn faked_roots() -> Option<RootCertStore> {
    outside(|net| net.roots())
}

/// The faked network of this thread, until it is dropped.
pub(crate) struct Net(());

impl Drop for Net {
    fn drop(&mut self) {
        OUTSIDE.replace(None);
    }
}

impl Net {
    pub(crate) fn new() -> Self {
        OUTSIDE.replace(Some(Outside::default()));
        Self(())
    }

    pub(crate) fn point(&self, host: &str, addresses: &[IpAddr]) {
        outside(|net| net.names.insert(host.into(), addresses.to_vec()));
    }

    pub(crate) fn put(&self, at: SocketAddr, server: &Server) {
        outside(|net| net.servers.insert(at, server.port));
    }

    /// `server` takes over at `at` after one more connection.
    pub(crate) fn put_later(&self, at: SocketAddr, server: &Server) {
        outside(|net| net.later.insert(at, server.port));
    }

    pub(crate) fn during_lookup(&self, seen: impl Fn() + 'static) {
        outside(|net| net.during_lookup = Some(Box::new(seen)));
    }

    fn take(&self, at: SocketAddr) {
        outside(|net| net.servers.remove(&at));
    }

    pub(crate) fn trust(&self, authority: &Authority) {
        outside(|net| net.roots.push(authority.root.clone()));
    }

    /// Everything that was connected to since the last call.
    pub(crate) fn connected(&self) -> Vec<SocketAddr> {
        outside(|net| std::mem::take(&mut net.connected)).unwrap()
    }
}

/// A certificate authority made by `openssl`: the public one of a test, or the edge's own.
pub(crate) struct Authority {
    pub(crate) dir: PathBuf,
    root: CertificateDer<'static>,
}

impl Drop for Authority {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Authority {
    pub(crate) fn new() -> Self {
        Self::named("test")
    }

    /// The CA that Caddy makes for itself.
    pub(crate) fn of_caddy() -> Self {
        Self::named("Caddy Local Authority - 2026 ECC Root")
    }

    fn named(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "arca-authority-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        // The system's openssl.cnf would add CA:TRUE to every certificate.
        fs::write(dir.join("conf"), "[req]\ndistinguished_name = dn\n[dn]\n").unwrap();
        let mut authority = Self {
            dir,
            root: CertificateDer::from(Vec::new()),
        };
        let subject = format!("/CN={name}");
        authority.root = authority
            .make(
                "ca",
                "60",
                &[
                    "-subj",
                    &subject,
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                ],
            )
            .0;
        authority
    }

    /// One whose root certificate is in the PEM file `ca.pem` of its folder.
    pub(crate) fn reload_root(&mut self) {
        self.openssl(&["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"]);
        self.root = CertificateDer::from(fs::read(self.dir.join("ca.der")).unwrap());
    }

    /// `leaf.pem` and `leaf.key` in the folder, for a server at 127.0.0.1.
    pub(crate) fn local_server(&self) {
        self.make(
            "leaf",
            "60",
            &[
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ],
        );
    }

    fn openssl(&self, args: &[&str]) {
        let made = Command::new("openssl")
            .current_dir(&self.dir)
            .args(args)
            .output()
            .expect("openssl runs");
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
    }

    fn make(
        &self,
        name: &str,
        days: &str,
        extra: &[&str],
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let file = |ending: &str| format!("{name}.{ending}");
        let (key, pem, der, pk8) = (file("key"), file("pem"), file("der"), file("pk8"));
        let mut args = vec![
            "req",
            "-x509",
            "-config",
            "conf",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            days,
            "-keyout",
            &key,
            "-out",
            &pem,
        ];
        if !extra.contains(&"-subj") {
            args.extend(["-subj", "/CN=test"]);
        }
        args.extend(extra);
        self.openssl(&args);
        self.openssl(&["x509", "-in", &pem, "-outform", "DER", "-out", &der]);
        self.openssl(&[
            "pkcs8", "-topk8", "-nocrypt", "-in", &key, "-outform", "DER", "-out", &pk8,
        ]);
        (
            CertificateDer::from(fs::read(self.dir.join(der)).unwrap()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                fs::read(self.dir.join(pk8)).unwrap(),
            )),
        )
    }

    pub(crate) fn certificate(&self, host: &str) -> Arc<CertifiedKey> {
        self.certificate_for(host, "60")
    }

    fn certificate_for(&self, host: &str, days: &str) -> Arc<CertifiedKey> {
        let (leaf, key) = self.make(
            "leaf",
            days,
            &[
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                &format!("subjectAltName=DNS:{host}"),
            ],
        );
        let key = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
        Arc::new(CertifiedKey::new(vec![leaf], key))
    }
}

/// A TLS server on a local port. With no certificate it ends the handshake, as Caddy does for a name it has none for.
#[derive(Clone, Debug)]
pub(crate) struct Server {
    port: u16,
    shows: Arc<Mutex<Option<Arc<CertifiedKey>>>>,
}

#[derive(Debug)]
struct Shows(Arc<Mutex<Option<Arc<CertifiedKey>>>>);

impl ResolvesServerCert for Shows {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.lock().unwrap().clone()
    }
}

impl Server {
    pub(crate) fn new(certificate: Option<Arc<CertifiedKey>>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server = Self {
            port: listener.local_addr().unwrap().port(),
            shows: Arc::new(Mutex::new(certificate)),
        };
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Shows(server.shows.clone()))),
        );
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (Ok(mut stream), config) = (stream, config.clone()) else {
                    return;
                };
                std::thread::spawn(move || {
                    let mut tls = ServerConnection::new(config).unwrap();
                    while tls.is_handshaking() && tls.complete_io(&mut stream).is_ok() {}
                });
            }
        });
        server
    }

    /// One that takes connections and never says a word, as an overloaded edge does.
    pub(crate) fn silent() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server = Self::at(listener.local_addr().unwrap().port());
        std::thread::spawn(move || {
            let held: Vec<_> = listener.incoming().take(64).collect();
            drop(held);
        });
        server
    }

    /// Another program that already answers on a local port.
    pub(crate) fn at(port: u16) -> Self {
        Self {
            port,
            shows: Arc::default(),
        }
    }

    pub(crate) fn show(&self, certificate: Option<Arc<CertifiedKey>>) {
        *self.shows.lock().unwrap() = certificate;
    }
}

fn edge() -> SocketAddr {
    SocketAddr::new(Ipv4Addr::new(192, 0, 2, 20).into(), 443)
}

fn https(address: impl Into<IpAddr>) -> SocketAddr {
    SocketAddr::new(address.into(), 443)
}

/// A name that leads to the edge, which serves it with its own certificate.
struct Site {
    net: Net,
    public: Authority,
    own: Authority,
    server: Server,
}

fn site() -> Site {
    let (net, public, own) = (Net::new(), Authority::new(), Authority::of_caddy());
    let server = Server::new(Some(own.certificate(HOST)));
    net.trust(&public);
    net.point(HOST, &[NODE.into()]);
    net.put(edge(), &server);
    net.put(https(NODE), &server);
    Site {
        net,
        public,
        own,
        server,
    }
}

/// The look for a name that waits: it stays so, and this is why.
fn waits() -> String {
    let held = PortCertificate::Waiting;
    assert_eq!(step(held, HOST, edge(), NOW), held);
    let note = note(held, HOST, edge(), NOW).unwrap();
    assert!(
        note.starts_with("Nothing was asked of the certificate authority"),
        "{note}"
    );
    note
}

const ASKED: PortCertificate = PortCertificate::Requested {
    since: NOW,
    loads: 1,
};

#[test]
fn a_name_that_reaches_this_edge_is_asked_for() {
    let site = site();
    let next = step(PortCertificate::Waiting, HOST, edge(), NOW);
    assert_eq!(
        next,
        PortCertificate::Requested {
            since: NOW,
            loads: 0
        }
    );
    assert_eq!(site.net.connected(), [edge(), https(NODE)]);
    let note = note(PortCertificate::Waiting, HOST, edge(), NOW).unwrap();
    assert!(note.contains("reaches this edge"), "{note}");
}

#[test]
fn a_name_without_an_address_is_not_asked_for() {
    let site = site();
    outside(|net| net.names.clear());
    let note = waits();
    assert!(note.contains("has no address"), "{note}");
    assert!(site.net.connected().is_empty());
}

#[test]
fn a_name_with_an_address_inside_is_not_asked_for_or_connected_to() {
    let site = site();
    for inside in [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.0.9",
        "192.168.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "192.0.0.8",
        "198.18.0.1",
        "::1",
        "::",
        "fe80::1",
        "fd00::1",
        "ff02::1",
        "::ffff:10.0.0.1",
    ] {
        let inside: IpAddr = inside.parse().unwrap();
        site.net.put(https(inside), &site.server);
        site.net.point(HOST, &[NODE.into(), inside]);
        let note = waits();
        assert!(
            note.contains(&format!(
                "points at {inside}, which the internet cannot reach"
            )),
            "{note}"
        );
        assert!(site.net.connected().is_empty(), "{inside}");
    }
}

#[test]
fn a_name_at_another_server_is_not_asked_for() {
    let site = site();
    // Even one with a certificate that browsers trust, as a CDN in front has.
    for other in [&site.public, &site.own] {
        site.net
            .put(https(NODE), &Server::new(Some(other.certificate(HOST))));
        let note = waits();
        assert!(note.contains("is not this edge"), "{note}");
    }
    site.net.put(https(NODE), &Server::new(None));
    assert!(waits().contains("is not this edge"));
}

#[test]
fn every_address_of_the_name_must_be_this_edge() {
    let site = site();
    let stale = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    site.net.point(HOST, &[NODE.into(), stale.into()]);
    assert!(waits().contains("nothing answers there on port 443"));
    site.net
        .put(https(stale), &Server::new(Some(site.own.certificate(HOST))));
    assert!(waits().contains(&format!(
        "points at {stale}, and port 443 there is not this edge"
    )));
}

#[test]
fn a_server_that_copied_the_edges_certificate_does_not_pass_for_it() {
    let site = site();
    let edges = site.own.certificate(HOST);
    site.server.show(Some(edges.clone()));
    let copied = CertifiedKey::new(
        edges.cert.clone(),
        site.own.certificate("other.example.com").key.clone(),
    );
    site.net
        .put(https(NODE), &Server::new(Some(Arc::new(copied))));
    assert!(waits().contains("is not this edge"));
}

#[test]
fn a_closed_port_or_an_edge_that_is_down_is_said_as_such() {
    let site = site();
    site.net.take(https(NODE));
    let note = waits();
    assert!(note.contains("open port 443 to the internet"), "{note}");
    site.net.take(edge());
    assert!(waits().contains("the edge does not answer at 192.0.2.20:443"));
    site.net.put(edge(), &Server::new(None));
    assert!(waits().contains("the edge does not serve www.example.com"));
}

#[test]
fn a_server_that_never_finishes_the_handshake_holds_nothing_up() {
    let net = Net::new();
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = silent.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut stream, _) = silent.accept().unwrap();
        // A handshake record of 16128 bytes, one byte at a time, each well within the deadline, for four seconds.
        for byte in [22, 3, 3, 0x3f, 0].into_iter().chain([0; 95]) {
            if io::Write::write_all(&mut stream, &[byte]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    });
    outside(|net| net.servers.insert(https(NODE), port));
    let start = Instant::now();
    assert!(matches!(
        answer(https(NODE), HOST, Duration::from_millis(300)),
        Answer::Bare
    ));
    assert!(start.elapsed() < Duration::from_secs(3));
    drop(net);
}

#[test]
fn a_request_ends_as_issued_only_with_a_certificate_a_browser_takes() {
    let site = site();
    let at = |now| step(ASKED, HOST, edge(), now);
    assert_eq!(at(NOW + MINUTE), ASKED, "the edge's own CA");
    site.server
        .show(Some(site.public.certificate("other.example.com")));
    assert_eq!(at(NOW + MINUTE), ASKED, "another name's");
    site.server.show(Some(site.public.certificate(HOST)));
    assert_eq!(at(NOW + MINUTE), PortCertificate::ISSUED);
}

#[test]
fn a_request_that_gets_nothing_ends_and_only_a_person_starts_over_after_an_hour() {
    let site = site();
    site.server.show(None);
    let failed = PortCertificate::Failed { since: NOW };
    let at = |held, now| step(held, HOST, edge(), now);
    assert_eq!(at(ASKED, NOW + 10 * MINUTE - 1), ASKED);
    assert_eq!(at(ASKED, NOW + 10 * MINUTE), failed);
    let note = note(failed, HOST, edge(), NOW + 10 * MINUTE).unwrap();
    assert!(note.contains("in 50 minutes"), "{note}");

    // The name reaches the edge, and still the node never asks by itself, nor does a person within the hour.
    site.server.show(Some(site.own.certificate(HOST)));
    site.net.connected();
    assert_eq!(at(failed, NOW + 600 * MINUTE), failed);
    assert!(site.net.connected().is_empty());
    assert_eq!(again(failed, NOW + 60 * MINUTE - 1), failed);
    assert_eq!(again(failed, NOW + 60 * MINUTE), PortCertificate::Waiting);
    for held in [PortCertificate::Waiting, ASKED, PortCertificate::ISSUED] {
        assert_eq!(again(held, NOW + 600 * MINUTE), held);
    }
}

/// Every way a look at the edge fails to say whether the certificate is there.
fn failed_looks(site: &Site, look: impl Fn(&str)) {
    site.net.take(edge());
    look("no connection");
    site.net.put(edge(), &Server::silent());
    look("a handshake that does not finish");
    site.net.put(edge(), &site.server);
    site.server.show(Some(Authority::new().certificate(HOST)));
    look("an authority this node does not know");
}

#[test]
fn no_look_takes_an_issued_certificate_back() {
    let site = site();
    let at = |held| step(held, HOST, edge(), NOW);
    let unseen = PortCertificate::Issued {
        unseen: true,
        ending: false,
    };
    let stays = |what: &str| {
        assert_eq!(at(PortCertificate::ISSUED), unseen, "{what}");
        assert_eq!(at(unseen), unseen, "{what}");
    };
    failed_looks(&site, stays);
    site.server.show(None);
    stays("no certificate");
    site.server.show(Some(site.own.certificate(HOST)));
    stays("the edge's own CA");
    site.server.show(Some(site.public.certificate(HOST)));
    assert_eq!(at(PortCertificate::ISSUED), PortCertificate::ISSUED);
    assert_eq!(at(unseen), PortCertificate::ISSUED);
}

#[test]
fn a_certificate_that_should_have_been_renewed_is_said_before_it_ends() {
    let site = site();
    let look = |days: &str| {
        site.server
            .show(Some(site.public.certificate_for(HOST, days)));
        let held = step(PortCertificate::ISSUED, HOST, edge(), NOW);
        let view = record(&[(HOST, held)]).routes[0].view();
        assert_eq!(view["certificateState"], "issued");
        view["certificateNote"].clone()
    };
    assert_eq!(look("15"), serde_json::Value::Null);
    let note = look("13");
    assert!(
        note.as_str().unwrap().contains("less than two weeks"),
        "{note}"
    );
}

#[test]
fn a_request_ends_only_when_the_edge_shows_that_it_has_no_certificate() {
    let site = site();
    let late = || step(ASKED, HOST, edge(), NOW + 600 * MINUTE);
    failed_looks(&site, |what| assert_eq!(late(), ASKED, "{what}"));
    site.server.show(Some(site.own.certificate(HOST)));
    assert_eq!(late(), PortCertificate::Failed { since: NOW });
}

#[test]
fn all_the_addresses_of_a_name_share_one_deadline() {
    let site = site();
    let silent = Server::silent();
    let addresses: Vec<IpAddr> = (1..=8)
        .map(|last| Ipv4Addr::new(203, 0, 113, last).into())
        .collect();
    for address in &addresses {
        site.net.put(https(*address), &silent);
    }
    // The first one is the edge, so the look goes on to the next.
    site.net.put(https(addresses[0]), &site.server);
    site.net.point(HOST, &addresses);
    let start = Instant::now();
    assert!(reaches(HOST, edge()).is_err());
    assert!(start.elapsed() < CONNECT, "{:?}", start.elapsed());
}

fn record(states: &[(&str, PortCertificate)]) -> EdgeRecord {
    let mut record = EdgeRecord::default();
    for (host, certificate) in states {
        record.put(
            serde_json::from_value(serde_json::json!({
                "hostname":host, "instance":"app", "project":"other", "address":"192.0.2.10", "port":8080,
                "reach":"public", "certificate":certificate,
            }))
            .unwrap(),
        );
    }
    record
}

#[test]
fn what_was_asked_outlives_the_route_for_an_hour_and_stays_bounded() {
    // Its folder goes with it.
    let folder = Authority::new();
    let state = folder.dir.join("state");
    let keep = |states: &[(&str, PortCertificate)], now| {
        Asked::keep(&state, &record(states), now).unwrap();
    };
    let resume = |host: &str, now| Asked::read(&state, now).unwrap().resume(host, now);
    let failed = PortCertificate::Failed { since: NOW };

    // Nothing is written for names that were not asked for.
    keep(&[(HOST, PortCertificate::Waiting)], NOW);
    assert!(!state.exists());

    keep(&[(HOST, ASKED), ("bad.example.com", failed)], NOW);
    // The routes are gone. The request goes on where it was, and ends when it would have.
    keep(&[], NOW);
    assert_eq!(resume(HOST, NOW + MINUTE), ASKED);
    assert_eq!(resume(HOST, NOW + 10 * MINUTE), failed);
    assert_eq!(resume("bad.example.com", NOW + 60 * MINUTE - 1), failed);
    assert_eq!(
        resume("bad.example.com", NOW + 60 * MINUTE),
        PortCertificate::Waiting
    );
    assert_eq!(resume("other.example.com", NOW), PortCertificate::Waiting);

    // One that came is not held against the name, and a name whose hour is over leaves the file.
    keep(&[(HOST, PortCertificate::ISSUED)], NOW + MINUTE);
    assert_eq!(resume(HOST, NOW + MINUTE), PortCertificate::Waiting);
    let end = NOW + 60 * MINUTE;
    let later = PortCertificate::Failed { since: end };
    keep(&[(HOST, later)], end);
    let file = state.join(Asked::FILE);
    assert!(!fs::read_to_string(&file).unwrap().contains("bad."));

    let names: Vec<String> = (0..MAX_ASKED - 1)
        .map(|index| format!("n{index}.example.com"))
        .collect();
    let states: Vec<_> = names.iter().map(|name| (name.as_str(), later)).collect();
    keep(&states, end);
    let room = |now| Asked::read(&state, now).unwrap().room(0);
    assert!(!room(end));
    assert!(room(end + 60 * MINUTE));

    // A file that cannot be read is not taken for an empty one.
    fs::write(&file, "{").unwrap();
    assert!(Asked::read(&state, NOW).is_err());
}
