//! What Arca sees for itself before an edge asks the certificate authority for a name whose DNS is not at Cloudflare,
//! and what comes of the request ([`route::TLS_ALPN`](crate::route::TLS_ALPN)).
//!
//! The authority checks such a name by connecting to its port 443 (the TLS-ALPN-01 challenge), and it limits how often
//! a check may fail. So the edge first serves the name with a certificate of its own CA, and Arca connects to every
//! public address of the name as the authority will. Only when each one answers with that very certificate does port 443
//! of the name lead to this edge, with nothing in between that ends TLS, and only then may Caddy ask.
//!
//! What this cannot see is a firewall that lets this node through and the internet not. The authority then refuses, and
//! the request ends as [`PortCertificate::Failed`] after [`WINDOW`] instead of going on.
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};

use crate::route::PortCertificate;

/// How long Caddy may try for one certificate, in ms. It retries after 1, 3, 5 and 10 minutes, on the authority's
/// staging service after the first failure.
const WINDOW: u64 = 10 * 60_000;
/// How long after a request that failed the next one may start, in ms.
const HOLD: u64 = 60 * 60_000;

const LOOKUP: Duration = Duration::from_secs(5);
const CONNECT: Duration = Duration::from_secs(3);
/// For all the addresses of one name together.
const PROBE: Duration = Duration::from_secs(10);
/// How long the edge has for the certificate of its own CA after the reload that names the site.
const OWN_CERTIFICATE: Duration = Duration::from_secs(3);

/// What answers TLS for a name at an address.
enum Answer {
    /// No connection.
    Nothing,
    /// A connection, and no certificate for the name.
    Bare,
    Certificate {
        leaf: CertificateDer<'static>,
        /// Whether a browser would take it: a public authority's, for this name, valid now.
        trusted: bool,
    },
}

/// The next state of a certificate, as this node sees it by itself. `edge` is where the node reaches the edge's HTTPS
/// port. A request that failed stays so: only a person asks again ([`again`]).
pub(crate) fn step(
    held: PortCertificate,
    host: &str,
    edge: SocketAddr,
    now: u64,
) -> PortCertificate {
    match held {
        PortCertificate::Waiting if reaches(host, edge).is_ok() => PortCertificate::Requested {
            since: now,
            loads: 0,
        },
        PortCertificate::Requested { .. } if issued(host, edge) => PortCertificate::Issued,
        PortCertificate::Requested { since, .. } if now >= since.saturating_add(WINDOW) => {
            PortCertificate::Failed { since }
        }
        // Caddy renews it for the last third of its life. One that ran out, or is gone with the edge's volume, starts
        // over from the look, so a name that left this node is not asked for without end.
        PortCertificate::Issued => match answer(edge, host, CONNECT) {
            Answer::Nothing | Answer::Certificate { trusted: true, .. } => held,
            _ => PortCertificate::Waiting,
        },
        _ => held,
    }
}

/// Whether the edge serves `host` with a certificate a browser takes.
pub(crate) fn issued(host: &str, edge: SocketAddr) -> bool {
    matches!(
        answer(edge, host, CONNECT),
        Answer::Certificate { trusted: true, .. }
    )
}

/// The state after a person adds the same route again: a request that failed long enough ago starts over.
pub(crate) fn again(held: PortCertificate, now: u64) -> PortCertificate {
    match held {
        PortCertificate::Failed { since } if now >= since.saturating_add(HOLD) => {
            PortCertificate::Waiting
        }
        _ => held,
    }
}

/// What a person who added the route has to know or do for its certificate.
pub(crate) fn note(
    held: PortCertificate,
    host: &str,
    edge: SocketAddr,
    now: u64,
) -> Option<String> {
    match held {
        PortCertificate::Waiting => Some(match reaches(host, edge) {
            Ok(()) => format!(
                "{host} reaches this edge. The node asks the certificate authority for it within a minute, and route_list says issued once the certificate is there."
            ),
            Err(why) => format!(
                "Nothing was asked of the certificate authority: {why}. Until then the edge serves the name with a certificate of its own, which browsers do not trust. The node looks again every minute."
            ),
        }),
        PortCertificate::Requested { .. } => Some(format!(
            "The certificate authority was asked for {host}. route_list says issued once the certificate is there, usually in less than a minute."
        )),
        PortCertificate::Failed { since } => Some(format!(
            "The certificate authority was asked for {host} and gave no certificate. Usual causes: port 443 of the name is closed to the internet by a firewall this node does not see, or a CAA record of the domain does not allow letsencrypt.org. Correct it, then run the same route_add again in {} minutes: a name is asked for at most once an hour.",
            since
                .saturating_add(HOLD)
                .saturating_sub(now)
                .div_ceil(60_000)
        )),
        PortCertificate::Issued => None,
    }
}

/// Whether port 443 of every address of `host` is this edge; what is in the way, if not.
fn reaches(host: &str, edge: SocketAddr) -> Result<(), String> {
    let target = if public(edge.ip()) {
        edge.ip().to_string()
    } else {
        format!("the public address whose port 443 leads to {edge}")
    };
    let addresses = resolve(host).map_err(|why| {
        format!("{host} has no address this node can look up ({why}). Its owner points one DNS record at {target}: an A record, or a CNAME to a name that has one")
    })?;
    if let Some(inside) = addresses.iter().find(|address| !public(**address)) {
        return Err(format!(
            "{host} points at {inside}, which the internet cannot reach. Its owner points it at {target}"
        ));
    }
    let start = Instant::now();
    let own = loop {
        match answer(edge, host, CONNECT) {
            Answer::Certificate { leaf, .. } => break leaf,
            Answer::Nothing => return Err(format!("the edge does not answer at {edge}")),
            Answer::Bare if start.elapsed() < OWN_CERTIFICATE => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Answer::Bare => return Err(format!("the edge does not serve {host} at {edge} yet")),
        }
    };
    let start = Instant::now();
    for address in addresses {
        let left = PROBE.saturating_sub(start.elapsed());
        let there = SocketAddr::new(address, 443);
        match answer(there, host, left.min(CONNECT)) {
            Answer::Certificate { leaf, .. } if leaf == own => {}
            Answer::Nothing => {
                return Err(format!(
                    "{host} points at {address}, and nothing answers there on port 443 from this node. If that is this node's address, open port 443 to the internet: in the host's firewall, the provider's, or the router's port forward, which must also work from inside. If not, its owner points it at {target}"
                ));
            }
            _ => {
                return Err(format!(
                    "{host} points at {address}, and port 443 there is not this edge: the record still names another server, or a proxy or CDN in front answers for it. Every A and AAAA record of the name must lead straight to {target}"
                ));
            }
        }
    }
    Ok(())
}

/// Whether the internet can route to `address`.
fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || matches!(
                    v4.octets(),
                    [0 | 240..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, _] | [198, 18..=19, ..]
                ))
        }
        IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000,
    }
}

/// The addresses of `host`, each once. The system's lookup has no deadline of its own, so it runs beside.
fn resolve(host: &str) -> Result<Vec<IpAddr>, String> {
    #[cfg(test)]
    if let Some(found) = tests::faked_resolve(host) {
        return found;
    }
    let (tell, told) = mpsc::channel();
    // The final dot keeps the host's search domains out of it.
    let name = format!("{host}.");
    std::thread::Builder::new()
        .name("arca-lookup".into())
        .spawn(move || {
            let _ = tell.send((name.as_str(), 443).to_socket_addrs().map(Vec::from_iter));
        })
        .map_err(|_| "the lookup could not start".to_string())?;
    let found = told
        .recv_timeout(LOOKUP)
        .map_err(|_| "the lookup got no answer".to_string())?
        .map_err(|error| error.to_string())?;
    let mut addresses: Vec<IpAddr> = found.iter().map(SocketAddr::ip).collect();
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() {
        return Err("no A or AAAA record".into());
    }
    Ok(addresses)
}

fn connect(to: SocketAddr, within: Duration) -> io::Result<TcpStream> {
    #[cfg(test)]
    if let Some(stream) = tests::faked_connect(to) {
        return stream;
    }
    TcpStream::connect_timeout(&to, within)
}

fn roots() -> RootCertStore {
    #[cfg(test)]
    if let Some(roots) = tests::faked_roots() {
        return roots;
    }
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// Makes one TLS handshake for `host` at `to`, sends nothing over it, and says what answered.
fn answer(to: SocketAddr, host: &str, within: Duration) -> Answer {
    // A deadline that has passed is no connection either.
    let within = within.max(Duration::from_millis(1));
    let end = Instant::now() + within;
    let Ok(mut stream) = connect(to, within) else {
        return Answer::Nothing;
    };
    handshake(&mut stream, host, end).map_or(Answer::Bare, |(leaf, trusted)| Answer::Certificate {
        leaf,
        trusted,
    })
}

/// The certificate the other side proves it holds the key of, whoever signed it.
fn handshake(
    stream: &mut TcpStream,
    host: &str,
    end: Instant,
) -> Option<(CertificateDer<'static>, bool)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let seen = Arc::new(Seen {
        browser: WebPkiServerVerifier::builder_with_provider(Arc::new(roots()), provider.clone())
            .build()
            .ok()?,
        trusted: AtomicBool::new(false),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(seen.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).ok()?;
    let mut tls = ClientConnection::new(Arc::new(config), name).ok()?;
    while tls.is_handshaking() {
        // The other side may be anybody's server: one that answers a byte at a time does not hold this up.
        let left = end.checked_duration_since(Instant::now())?;
        stream.set_read_timeout(Some(left)).ok()?;
        stream.set_write_timeout(Some(left)).ok()?;
        while tls.wants_write() {
            tls.write_tls(stream).ok()?;
        }
        if tls.is_handshaking() {
            if tls.read_tls(stream).ok()? == 0 {
                return None;
            }
            tls.process_new_packets().ok()?;
        }
    }
    let leaf = tls.peer_certificates()?.first()?.clone().into_owned();
    Some((leaf, seen.trusted.load(Ordering::Relaxed)))
}

/// Takes any certificate and notes whether a browser would. The signature of the handshake is still checked, so a
/// server that only copied this edge's certificate does not pass for it.
#[derive(Debug)]
struct Seen {
    browser: Arc<WebPkiServerVerifier>,
    trusted: AtomicBool,
}

impl ServerCertVerifier for Seen {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let trusted = self
            .browser
            .verify_server_cert(leaf, chain, name, ocsp, now)
            .is_ok();
        self.trusted.store(trusted, Ordering::Relaxed);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.browser.verify_tls12_signature(message, leaf, signed)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.browser.verify_tls13_signature(message, leaf, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.browser.supported_verify_schemes()
    }
}

#[cfg(test)]
#[path = "own_domain_tests.rs"]
pub(crate) mod tests;
