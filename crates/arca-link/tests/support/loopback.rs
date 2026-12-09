//! A loopback UDP path that iroh treats as a custom transport. It can coexist with an
//! IP path and can drop packets without changing pairing state or stopping endpoints.
use std::{
    collections::BTreeSet,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};

use iroh::{
    TransportAddr,
    endpoint::transports::{CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit},
};
use iroh_base::CustomAddr;
use n0_watcher::{Direct, Watchable};
use tokio::net::UdpSocket;

const TRANSPORT: u64 = 0x6172_6361_7465_7374;

pub struct Wire {
    port: u16,
    transport: Arc<Loopback>,
}

impl Wire {
    pub fn new() -> Self {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let port = socket.local_addr().unwrap().port();
        Self {
            port,
            transport: Arc::new(Loopback {
                socket: Arc::new(UdpSocket::from_std(socket).unwrap()),
                local: Watchable::new(vec![address(port)]),
                cut: Arc::default(),
                blocked: Arc::default(),
            }),
        }
    }

    pub fn transport(&self) -> Arc<dyn CustomTransport> {
        self.transport.clone()
    }

    pub fn address(&self) -> TransportAddr {
        TransportAddr::Custom(address(self.port))
    }

    #[allow(dead_code)]
    pub fn set_cut(&self, cut: bool) {
        self.transport.cut.store(cut, Ordering::SeqCst);
    }

    #[allow(dead_code)]
    pub fn block_ports(&self, peers: impl IntoIterator<Item = u16>) {
        *self.transport.blocked.lock().unwrap() = peers.into_iter().collect();
    }

    #[allow(dead_code)]
    pub fn port(&self) -> u16 {
        self.port
    }
}

fn address(port: u16) -> CustomAddr {
    CustomAddr::from_parts(TRANSPORT, &port.to_be_bytes())
}

#[derive(Debug, Clone)]
struct Loopback {
    socket: Arc<UdpSocket>,
    local: Watchable<Vec<CustomAddr>>,
    cut: Arc<AtomicBool>,
    blocked: Arc<Mutex<BTreeSet<u16>>>,
}

impl Loopback {
    fn blocks(&self, port: u16) -> bool {
        self.cut.load(Ordering::SeqCst) || self.blocked.lock().unwrap().contains(&port)
    }
}

impl CustomTransport for Loopback {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        Ok(Box::new(self.clone()))
    }
}

impl CustomEndpoint for Loopback {
    fn watch_local_addrs(&self) -> Direct<Vec<CustomAddr>> {
        self.local.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(self.clone())
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut buf = tokio::io::ReadBuf::new(&mut bufs[0]);
            let remote = ready!(self.socket.poll_recv_from(cx, &mut buf))?;
            if self.blocks(remote.port()) {
                continue;
            }
            let len = buf.filled().len();
            metas[0] = Default::default();
            metas[0].len = len;
            metas[0].stride = len;
            infos[0] = RecvInfo::new(
                address(remote.port()),
                Some(address(self.socket.local_addr()?.port())),
            );
            return Poll::Ready(Ok(1));
        }
    }
}

impl CustomSender for Loopback {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        addr.id() == TRANSPORT && addr.data().len() == 2
    }

    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        dst: &CustomAddr,
        _: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let port = u16::from_be_bytes(dst.data().try_into().expect("valid destination"));
        if self.blocks(port) {
            return Poll::Ready(Ok(()));
        }
        let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        ready!(self.socket.poll_send_to(cx, transmit.contents, dst))?;
        Poll::Ready(Ok(()))
    }
}
