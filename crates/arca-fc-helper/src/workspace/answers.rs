//! Whether the guest of a workspace answers on its address.
//!
//! The firewall drops what this host sends to a guest, except replies. A packet socket on the guest's tap is outside
//! the firewall, so questions and answers are whole frames here. The host's own network code sees the answers too, and
//! the same firewall keeps it from replying to them. Nothing takes a lock: a stop, a start or a copy round may run at
//! the same time.
use super::migration::{Mac, err, mac};
use super::*;
use rustix::io::Errno;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{RecvFlags, SendFlags, recv, send};
use std::os::fd::OwnedFd;

const TRIES: u32 = 2;
const WAIT: Duration = Duration::from_secs(1);
/// How long a quiet wait goes without a look at the clock.
const SLICE: Duration = Duration::from_millis(50);

const ARP: u16 = 0x0806;
const IPV4: u16 = 0x0800;
const TCP: u8 = 6;
const SSH: u16 = 22;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

#[derive(Debug, Default, PartialEq, Serialize)]
pub(super) struct Answers {
    arp: bool,
    /// The SSH port takes connections.
    ssh: bool,
}

/// `net` is the host's device list, and `open` makes a socket for one EtherType on the device with an index.
pub(super) fn ask(
    jail: &Path,
    net: &Path,
    id: &str,
    address: Ipv4Addr,
    open: impl Fn(i32, u16) -> rustix::io::Result<OwnedFd>,
) -> Result<Answers, String> {
    let network = match fs::read_to_string(network_path(jail)) {
        Ok(network) => network,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Answers::default()),
        Err(error) => return Err(err(error)),
    };
    // A start makes the file before it writes the address.
    let Some(own) = network.split_whitespace().last() else {
        return Ok(Answers::default());
    };
    if own != address.to_string() {
        return Err("the workspace has another address".into());
    }
    let tap = net.join(workspace_tap(id));
    let read = |file| match fs::read_to_string(tap.join(file)) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(err(error)),
    };
    let index = read("ifindex")?
        .map(|text| {
            let trimmed = text.trim();
            (trimmed.bytes().all(|byte| byte.is_ascii_digit()) && !trimmed.is_empty())
                .then(|| trimmed.parse::<i32>().ok())
                .flatten()
                .filter(|&index| index > 0)
                .ok_or_else(|| "the guest tap has no valid ifindex".to_string())
        })
        .transpose()?;
    let tap = read("address")?
        .map(|text| mac(&text).ok_or_else(|| "the guest tap has no valid MAC address".to_string()))
        .transpose()?;
    let (Some(index), Some(tap)) = (index, tap) else {
        return Ok(Answers::default());
    };
    let mut random = [0; 6];
    getrandom::fill(&mut random).map_err(err)?;
    let [a, b, c, d, e, f] = random;
    let call = Call {
        tap,
        // The firewall drops what a guest sends from any other MAC address.
        guest: mac(GUEST_MAC).ok_or("invalid guest MAC address")?,
        address,
        // Above the ports that the kernel gives to this host's own connections.
        port: 61000 + u16::from_be_bytes([a, b]) % 4000,
        sequence: u32::from_be_bytes([c, d, e, f]),
    };
    call.answers(|ethertype| open(index, ethertype))
        .map_err(err)
}

struct Call {
    tap: Mac,
    guest: Mac,
    address: Ipv4Addr,
    port: u16,
    sequence: u32,
}

impl Call {
    fn answers(
        &self,
        open: impl Fn(u16) -> rustix::io::Result<OwnedFd>,
    ) -> rustix::io::Result<Answers> {
        let here = |frame: &[u8]| self.is_here(frame).then_some(());
        let arp_answered =
            match open(ARP).and_then(|socket| exchange(&socket, &self.who_has(), here)) {
                Ok(Some(())) => true,
                Ok(None) => false,
                // A stop took the tap away before any reply proved the guest was reachable.
                Err(Errno::NODEV | Errno::NXIO | Errno::NETDOWN) => false,
                Err(error) => return Err(error),
            };
        if !arp_answered {
            return Ok(Answers::default());
        }
        // ARP already confirmed the guest was reachable: propagate every IPv4/SSH error (including
        // tap disappearance) instead of collapsing the confirmed ARP reply into silence.
        let socket = open(IPV4)?;
        let syn = self.segment(self.sequence, SYN);
        let ssh = exchange(&socket, &syn, |frame| self.port_is_open(frame))? == Some(true);
        if ssh {
            let _ = send(&socket, &self.hang_up(), SendFlags::empty());
        }
        Ok(Answers { arp: true, ssh })
    }

    fn who_has(&self) -> Vec<u8> {
        let ours = (self.tap, WORKSPACE_GATEWAY);
        arp([0xff; 6], 1, ours, ([0; 6], self.address))
    }

    fn is_here(&self, frame: &[u8]) -> bool {
        let ours = (self.tap, WORKSPACE_GATEWAY);
        frame.starts_with(&arp(self.tap, 2, (self.guest, self.address), ours))
    }

    /// A TCP header without data, from the gateway to the guest's SSH port.
    fn segment(&self, sequence: u32, flags: u8) -> Vec<u8> {
        let ends = [WORKSPACE_GATEWAY.octets(), self.address.octets()].concat();
        let ports = [self.port.to_be_bytes(), SSH.to_be_bytes()].concat();
        let sequence = sequence.to_be_bytes();
        let rest = [0, 0, 0, 0, 5 << 4, flags, 0xff, 0xff, 0, 0, 0, 0];
        let mut tcp = [&ports[..], &sequence, &rest].concat();
        let size = tcp.len() as u8;
        let sum = checksum(&[&ends[..], &[0, TCP, 0, size], &tcp].concat());
        tcp[16..18].copy_from_slice(&sum);
        let start = [0x45, 0, 0, 20 + size, 0, 0, 0x40, 0, 64, TCP, 0, 0];
        let mut ip = [&start[..], &ends].concat();
        let sum = checksum(&ip);
        ip[10..12].copy_from_slice(&sum);
        [ethernet(self.guest, self.tap, IPV4), ip, tcp].concat()
    }

    /// Ends the connection that the guest took, so that it does not keep half of one.
    fn hang_up(&self) -> Vec<u8> {
        self.segment(self.sequence.wrapping_add(1), RST)
    }

    /// What the guest says to the SYN. None is a frame that says nothing about it.
    fn port_is_open(&self, frame: &[u8]) -> Option<bool> {
        let ip = frame.strip_prefix(&ethernet(self.tap, self.guest, IPV4)[..])?;
        let header = usize::from(ip.first()? & 0xf) * 4;
        let size = usize::from(u16::from_be_bytes(ip.get(2..4)?.try_into().ok()?));
        let tcp = ip.get(header..size)?;
        let ends = [self.address.octets(), WORKSPACE_GATEWAY.octets()].concat();
        let ports = [SSH.to_be_bytes(), self.port.to_be_bytes()].concat();
        let is_ours = ip[0] >> 4 == 4
            && header >= 20
            // More fragments, or not the first one.
            && u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff == 0
            && ip[9] == TCP
            && ip[12..20] == ends
            && tcp.len() >= 20
            && tcp[..4] == ports
            && tcp[8..12] == self.sequence.wrapping_add(1).to_be_bytes();
        // The TCP checksum is not looked at: a guest leaves it to its virtual network card, which does not fill it in.
        match tcp.get(13)? & (FIN | SYN | RST | ACK) {
            _ if !is_ours => None,
            flags if flags == SYN | ACK => Some(true),
            flags if flags == RST | ACK => Some(false),
            _ => None,
        }
    }
}

/// Send a frame and wait for its answer, which `read` knows from the guest's other traffic.
fn exchange<T>(
    socket: &OwnedFd,
    frame: &[u8],
    read: impl Fn(&[u8]) -> Option<T>,
) -> rustix::io::Result<Option<T>> {
    exchange_with(
        socket,
        frame,
        |bytes| send(socket, bytes, SendFlags::empty()),
        read,
    )
}

fn exchange_with<T>(
    socket: &OwnedFd,
    frame: &[u8],
    mut transmit: impl FnMut(&[u8]) -> rustix::io::Result<usize>,
    read: impl Fn(&[u8]) -> Option<T>,
) -> rustix::io::Result<Option<T>> {
    set_socket_timeout(socket, Timeout::Recv, Some(SLICE))?;
    // Longer than any answer. The rest of a longer frame is dropped.
    let mut buffer = [0; 256];
    let mut sent = false;
    for _ in 0..TRIES {
        match transmit(frame) {
            Ok(size) if size == frame.len() => sent = true,
            Ok(_) => return Err(Errno::MSGSIZE),
            // The queue to the guest is full; wait for traffic and retry before giving up.
            Err(Errno::NOBUFS) => (),
            Err(error) => return Err(error),
        }
        let until = Instant::now() + WAIT;
        while Instant::now() < until {
            match recv(socket, &mut buffer, RecvFlags::empty()) {
                Ok((size, _)) => {
                    if let Some(answer) = read(&buffer[..size]) {
                        return Ok(Some(answer));
                    }
                }
                Err(Errno::AGAIN | Errno::INTR) => (),
                Err(error) => return Err(error),
            }
        }
    }
    if !sent {
        return Err(Errno::NOBUFS);
    }
    Ok(None)
}

fn ethernet(to: Mac, from: Mac, ethertype: u16) -> Vec<u8> {
    [&to[..], &from, &ethertype.to_be_bytes()].concat()
}

/// The frame of an ARP request (1) or reply (2).
fn arp(frame_to: Mac, operation: u8, from: (Mac, Ipv4Addr), to: (Mac, Ipv4Addr)) -> Vec<u8> {
    [
        &ethernet(frame_to, from.0, ARP)[..],
        &[0, 1, 8, 0, 6, 4, 0, operation],
        &from.0,
        &from.1.octets(),
        &to.0,
        &to.1.octets(),
    ]
    .concat()
}

/// The checksum of the IPv4 and TCP headers, over an even number of bytes.
fn checksum(bytes: &[u8]) -> [u8; 2] {
    let (words, _) = bytes.as_chunks();
    let mut sum: u32 = words
        .iter()
        .map(|word| u32::from(u16::from_be_bytes(*word)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!sum as u16).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::spawn;

    const ID: &str = "svc_0123456789abcdef0123456789abcdef";
    const TAP: Mac = [2, 0, 0, 0, 0, 1];
    const GUEST: Mac = [6, 0, 0x0a, 0xd9, 0, 2];
    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

    fn call() -> Call {
        Call {
            tap: TAP,
            guest: GUEST,
            address: ADDRESS,
            port: 61001,
            sequence: 0x0a0b_0c0d,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn arp_reply() -> Vec<u8> {
        let (address, gateway) = (ADDRESS.octets(), WORKSPACE_GATEWAY.octets());
        let kind = [8, 6, 0, 1, 8, 0, 6, 4, 0, 2];
        [&TAP[..], &GUEST, &kind, &GUEST, &address, &TAP, &gateway].concat()
    }

    /// From the guest's SSH port, with one TCP option. Its checksum is not filled in: a virtual device leaves that to
    /// the host.
    fn segment(port: u16, acknowledged: u32, flags: u8) -> Vec<u8> {
        let ip = [0x45, 0, 0, 44, 0, 0, 0x40, 0, 64, 6, 0, 0];
        let tcp = [0x60, flags, 0xff, 0xff, 0, 0, 0, 0, 2, 4, 5, 0xb4];
        [
            &TAP[..],
            &GUEST,
            &[8, 0],
            &ip,
            &ADDRESS.octets(),
            &WORKSPACE_GATEWAY.octets(),
            &[0, 22],
            &port.to_be_bytes(),
            &[1, 2, 3, 4],
            &acknowledged.to_be_bytes(),
            &tcp,
        ]
        .concat()
    }

    #[test]
    fn questions_are_the_frames_that_tcpdump_calls_correct() {
        let call = call();
        assert_eq!(
            hex(&call.who_has()),
            "ffffffffffff02000000000108060001080006040001020000000001a9fe0101000000000000c0000202"
        );
        assert_eq!(
            hex(&call.segment(call.sequence, SYN)),
            "06000ad90002020000000001080045000028000040004006cdcea9fe0101c0000202ee4900160a0b0c0d000000005002ffff3e690000"
        );
        assert_eq!(
            hex(&call.segment(call.sequence + 1, RST)),
            "06000ad90002020000000001080045000028000040004006cdcea9fe0101c0000202ee4900160a0b0c0e000000005004ffff3e660000"
        );
    }

    #[test]
    fn only_the_guests_own_arp_reply_counts() {
        let good = arp_reply();
        let is_here = |frame: &[u8]| call().is_here(frame);
        assert!(is_here(&good));
        assert!(is_here(&[&good[..], &[0; 18]].concat()), "padded");
        for size in 0..good.len() {
            assert!(!is_here(&good[..size]), "cut at {size}");
        }
        for (at, what) in [
            (5, "for another device"),
            (11, "from another device"),
            (13, "another protocol"),
            (21, "a question"),
            (27, "about another device"),
            (31, "about another address"),
            (41, "for another address"),
        ] {
            let mut frame = good.clone();
            frame[at] ^= 1;
            assert!(!is_here(&frame), "{what}");
        }
    }

    #[test]
    fn only_the_answer_to_this_syn_says_whether_the_port_is_open() {
        let call = call();
        let next = call.sequence + 1;
        let open = segment(call.port, next, SYN | ACK);
        assert_eq!(call.port_is_open(&open), Some(true));
        assert_eq!(
            call.port_is_open(&segment(call.port, next, RST | ACK)),
            Some(false)
        );
        for flags in [0, SYN, ACK, RST, SYN | RST | ACK, FIN | ACK] {
            let frame = segment(call.port, next, flags);
            assert_eq!(call.port_is_open(&frame), None, "flags {flags:#x}");
        }
        for wrong in [call.sequence, next + 1, 0] {
            for flags in [SYN | ACK, RST | ACK] {
                let frame = segment(call.port, wrong, flags);
                assert_eq!(call.port_is_open(&frame), None, "number {wrong:#x}");
            }
        }
        for size in 0..open.len() {
            assert_eq!(call.port_is_open(&open[..size]), None, "cut at {size}");
        }
        for (at, bit, what) in [
            (5, 1, "for another device"),
            (11, 1, "from another device"),
            (13, 1, "another protocol"),
            (14, 0x20, "not IPv4"),
            (17, 8, "a packet that ends in the TCP header"),
            (20, 0x20, "a first fragment"),
            (21, 1, "a later fragment"),
            (23, 1, "not TCP"),
            (29, 1, "from another address"),
            (33, 1, "for another address"),
            (35, 1, "from another port"),
            (37, 1, "for another port"),
        ] {
            let mut frame = open.clone();
            frame[at] ^= bit;
            assert_eq!(call.port_is_open(&frame), None, "{what}");
        }
        // A few bytes that say that they are a whole packet.
        let tiny = [&open[..14], &[0x40, 0, 0, 5, 0]].concat();
        assert_eq!(call.port_is_open(&tiny), None);
        // A header with options puts the TCP header further on.
        let mut frame = open;
        frame[14] = 0x46;
        frame[17] += 4;
        frame.splice(34..34, [1; 4]);
        assert_eq!(call.port_is_open(&frame), Some(true));
    }

    #[test]
    fn the_sequence_number_may_wrap() {
        let call = Call {
            sequence: u32::MAX,
            ..call()
        };
        let frame = segment(call.port, 0, SYN | ACK);
        assert_eq!(call.port_is_open(&frame), Some(true));
        assert_eq!(call.hang_up()[38..42], [0; 4]);
    }

    /// Sends a frame from the guest. False when nobody listens any more.
    type Send<'a> = dyn Fn(&[u8]) -> bool + 'a;

    /// The files of a running guest and its tap.
    struct Host(PathBuf);

    impl Drop for Host {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    impl Host {
        fn new(network: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let next = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("answers-{}-{next}", std::process::id()));
            let tap = dir.join("net").join(workspace_tap(ID));
            fs::create_dir_all(&tap).unwrap();
            fs::write(tap.join("ifindex"), "7\n").unwrap();
            fs::write(tap.join("address"), "02:00:00:00:00:01\n").unwrap();
            fs::create_dir(dir.join("jail")).unwrap();
            fs::write(network_path(&dir.join("jail")), network).unwrap();
            Self(dir)
        }

        fn ask(
            &self,
            open: impl Fn(i32, u16) -> rustix::io::Result<OwnedFd>,
        ) -> Result<Answers, String> {
            ask(&self.0.join("jail"), &self.0.join("net"), ID, ADDRESS, open)
        }

        /// Asks a guest that is a thread, and says also which frames that guest got. `guest` is told how many frames
        /// of the same kind came before.
        fn visit(&self, guest: fn(&[u8], usize, &Send<'_>)) -> (Answers, Vec<Vec<u8>>) {
            let threads = RefCell::new(vec![]);
            let start = Instant::now();
            let answers = self.ask(|index, ethertype| {
                assert_eq!(index, 7);
                let (ours, theirs) = socketpair(
                    AddressFamily::UNIX,
                    SocketType::SEQPACKET,
                    SocketFlags::CLOEXEC,
                    None,
                )?;
                threads.borrow_mut().push(spawn(move || {
                    let mut seen: Vec<Vec<u8>> = vec![];
                    let mut buffer = [0; 256];
                    while let Ok((size @ 1.., _)) = recv(&theirs, &mut buffer, RecvFlags::empty()) {
                        let frame = &buffer[..size];
                        assert_eq!(frame[12..14], ethertype.to_be_bytes());
                        guest(frame, seen.len(), &|answer| {
                            send(&theirs, answer, SendFlags::empty()).is_ok()
                        });
                        seen.push(frame.to_vec());
                    }
                    seen
                }));
                Ok(ours)
            });
            assert!(start.elapsed() < Duration::from_secs(5));
            let seen = threads
                .take()
                .into_iter()
                .map(|thread| thread.join().unwrap());
            (answers.unwrap(), seen.flatten().collect())
        }
    }

    fn is_arp(frame: &[u8]) -> bool {
        frame[12..14] == ARP.to_be_bytes()
    }

    /// The answer to a SYN that a guest got.
    fn answer(syn: &[u8], flags: u8) -> Vec<u8> {
        let port = u16::from_be_bytes([syn[34], syn[35]]);
        let sequence = u32::from_be_bytes(syn[38..42].try_into().unwrap());
        segment(port, sequence.wrapping_add(1), flags)
    }

    #[test]
    fn a_guest_with_ssh_answers_and_keeps_no_half_open_connection() {
        let host = Host::new("standalone 192.0.2.2");
        // Neither a start, a stop nor a copy round is in the way: this holds what they hold.
        let _lock = lock_jail(&host.0.join("jail")).unwrap().unwrap();
        let (answers, seen) = host.visit(|frame, before, send| {
            if is_arp(frame) {
                send(&arp_reply());
            } else if before == 0 {
                // Other traffic comes first, also frames longer than any answer.
                let mut other = answer(frame, SYN | ACK);
                other[37] ^= 1;
                send(&other);
                send(&[&other[..], &[0; 1400]].concat());
                send(&answer(frame, SYN | ACK));
            }
        });
        assert_eq!(json!(answers).to_string(), r#"{"arp":true,"ssh":true}"#);
        let [arp, syn, end] = &seen[..] else {
            panic!("{} frames", seen.len());
        };
        assert!(is_arp(arp));
        assert_eq!((syn[47], end[47]), (SYN, RST));
        assert_eq!(syn[34..36], end[34..36], "the same port");
        // Above the ports that a host's own connections use.
        assert!(u16::from_be_bytes([syn[34], syn[35]]) >= 61000);
        // The guest takes an end only at the number that it acknowledged.
        assert_eq!(end[38..42], answer(syn, ACK)[42..46]);
    }

    #[test]
    fn a_refused_connection_is_a_guest_without_ssh() {
        let (answers, seen) = Host::new("192.0.2.2").visit(|frame, _, send| {
            send(&if is_arp(frame) {
                arp_reply()
            } else {
                answer(frame, RST | ACK)
            });
        });
        assert_eq!(json!(answers).to_string(), r#"{"arp":true,"ssh":false}"#);
        assert_eq!(seen.len(), 2, "a clear answer needs no second question");
    }

    #[test]
    fn a_lost_frame_is_sent_again() {
        let (answers, seen) = Host::new("192.0.2.2").visit(|frame, before, send| {
            if before == 1 {
                send(&if is_arp(frame) {
                    arp_reply()
                } else {
                    answer(frame, SYN | ACK)
                });
            }
        });
        assert!(answers.arp && answers.ssh);
        assert_eq!(seen.len(), 5);
        assert_eq!(seen[2], seen[3], "an answer to either counts");
    }

    #[test]
    fn a_busy_guest_that_does_not_answer_ends_the_wait_in_time() {
        let (answers, seen) = Host::new("192.0.2.2").visit(|frame, _, send| {
            if is_arp(frame) {
                send(&arp_reply());
            } else {
                let other = answer(frame, ACK);
                while send(&other) {}
            }
        });
        assert!(answers.arp && !answers.ssh);
        assert!(!seen.iter().any(|frame| !is_arp(frame) && frame[47] == RST));
    }

    #[test]
    fn a_silent_guest_is_not_asked_for_ssh() {
        let (answers, seen) = Host::new("192.0.2.2").visit(|_, _, _| ());
        assert_eq!(answers, Answers::default());
        assert!(seen.len() == 2 && seen.iter().all(|frame| is_arp(frame)));
    }

    #[test]
    fn a_guest_that_does_not_run_does_not_answer() {
        let absent = |_, _| panic!("opened a socket");
        // A start has made the file and not yet written it.
        assert_eq!(Host::new("").ask(absent), Ok(Answers::default()));
        let host = Host::new("192.0.2.2");
        fs::remove_dir_all(host.0.join("net")).unwrap();
        assert_eq!(host.ask(absent), Ok(Answers::default()));
        fs::remove_dir_all(host.0.join("jail")).unwrap();
        assert_eq!(host.ask(absent), Ok(Answers::default()));
    }

    #[test]
    fn a_tap_that_a_stop_takes_away_is_no_error() {
        let host = Host::new("192.0.2.2");
        for gone in [Errno::NODEV, Errno::NXIO, Errno::NETDOWN] {
            assert_eq!(host.ask(|_, _| Err(gone)), Ok(Answers::default()));
        }
        let error = host.ask(|_, _| Err(Errno::PERM)).unwrap_err();
        assert!(error.contains("not permitted"), "{error}");
    }

    #[test]
    fn only_the_guests_own_address_is_asked() {
        for other in ["192.0.2.20", "standalone 192.0.2.3"] {
            let error = Host::new(other)
                .ask(|_, _| panic!("opened a socket"))
                .unwrap_err();
            assert!(error.contains("another address"), "{error}");
        }
    }

    #[test]
    fn an_unreadable_or_corrupt_tap_is_an_error() {
        let absent = |_, _| panic!("opened a socket");
        for file in ["ifindex", "address"] {
            let host = Host::new("192.0.2.2");
            let path = host.0.join("net").join(workspace_tap(ID)).join(file);
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            let error = host.ask(absent).unwrap_err();
            assert!(!error.is_empty(), "unreadable {file}: {error}");
        }
        for (file, bad, needle) in [
            ("ifindex", "not-a-number\n", "valid ifindex"),
            ("ifindex", "0\n", "valid ifindex"),
            ("ifindex", "-1\n", "valid ifindex"),
            ("ifindex", "+7\n", "valid ifindex"),
            ("address", "not-a-mac\n", "valid MAC address"),
            ("address", "2:0:0:0:0:1\n", "valid MAC address"),
            ("address", "02:00:00:00:00:01:02\n", "valid MAC address"),
            ("address", "+2:00:00:00:00:01\n", "valid MAC address"),
        ] {
            let host = Host::new("192.0.2.2");
            let path = host.0.join("net").join(workspace_tap(ID)).join(file);
            fs::write(&path, bad).unwrap();
            let error = host.ask(absent).unwrap_err();
            assert!(
                error.contains(needle),
                "corrupt {file}={bad:?} must fail with {needle:?}, got: {error}"
            );
        }
        // A malformed present file must still fail closed even when its companion file is missing.
        for (bad_file, bad, missing_file, needle) in [
            ("ifindex", "0\n", "address", "valid ifindex"),
            ("address", "2:0:0:0:0:1\n", "ifindex", "valid MAC address"),
        ] {
            let host = Host::new("192.0.2.2");
            let tap = host.0.join("net").join(workspace_tap(ID));
            fs::write(tap.join(bad_file), bad).unwrap();
            fs::remove_file(tap.join(missing_file)).unwrap();
            let error = host.ask(absent).unwrap_err();
            assert!(
                error.contains(needle),
                "{bad_file}={bad:?} with missing {missing_file} must fail closed, got: {error}"
            );
        }
        // Unreadable companion file with the other file missing must also fail closed.
        let host = Host::new("192.0.2.2");
        let tap = host.0.join("net").join(workspace_tap(ID));
        fs::remove_file(tap.join("ifindex")).unwrap();
        fs::remove_file(tap.join("address")).unwrap();
        fs::create_dir(tap.join("address")).unwrap();
        assert!(host.ask(absent).is_err());

        // Single missing file with a valid companion still counts as an absent tap.
        for missing in ["ifindex", "address"] {
            let host = Host::new("192.0.2.2");
            fs::remove_file(host.0.join("net").join(workspace_tap(ID)).join(missing)).unwrap();
            assert_eq!(host.ask(absent), Ok(Answers::default()));
        }
    }

    #[test]
    fn exhausted_nobufs_on_send_is_an_error_not_silence() {
        let (ours, _theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let frame = [0u8; 42];
        let mut attempts = 0u32;
        let result: rustix::io::Result<Option<()>> = exchange_with(
            &ours,
            &frame,
            |_| {
                attempts += 1;
                Err(Errno::NOBUFS)
            },
            |_| None,
        );
        assert_eq!(attempts, TRIES);
        assert_eq!(result, Err(Errno::NOBUFS));

        // If a later try transmits and receives no reply, honest silence still returns Ok(None).
        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let mut attempts = 0u32;
        let result: rustix::io::Result<Option<()>> = exchange_with(
            &ours,
            &frame,
            |bytes| {
                attempts += 1;
                if attempts == 1 {
                    Err(Errno::NOBUFS)
                } else {
                    send(&ours, bytes, SendFlags::empty())
                }
            },
            |_| None,
        );
        drop(theirs);
        assert_eq!(attempts, TRIES);
        assert_eq!(result, Ok(None));

        // Successful first try followed by ENOBUFS on the retry still reports honest silence.
        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let mut attempts = 0u32;
        let result: rustix::io::Result<Option<()>> = exchange_with(
            &ours,
            &frame,
            |bytes| {
                attempts += 1;
                if attempts == 1 {
                    send(&ours, bytes, SendFlags::empty())
                } else {
                    Err(Errno::NOBUFS)
                }
            },
            |_| None,
        );
        drop(theirs);
        assert_eq!(attempts, TRIES);
        assert_eq!(result, Ok(None));

        // A valid reply arriving during an ENOBUFS wait still succeeds immediately.
        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        send(&theirs, &[1, 2, 3], SendFlags::empty()).unwrap();
        let mut attempts = 0u32;
        let result: rustix::io::Result<Option<usize>> = exchange_with(
            &ours,
            &frame,
            |_| {
                attempts += 1;
                Err(Errno::NOBUFS)
            },
            |reply| (reply == [1, 2, 3]).then_some(reply.len()),
        );
        drop(theirs);
        assert_eq!(attempts, 1);
        assert_eq!(result, Ok(Some(3)));

        // A partial send fails closed with MSGSIZE.
        let (ours, _theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let result: rustix::io::Result<Option<()>> =
            exchange_with(&ours, &frame, |_| Ok(frame.len() - 1), |_| None);
        assert_eq!(result, Err(Errno::MSGSIZE));
    }

    #[test]
    fn tap_disappearing_after_arp_is_an_error_not_silence() {
        for gone in [Errno::NODEV, Errno::NXIO, Errno::NETDOWN] {
            let host = Host::new("192.0.2.2");
            let threads = RefCell::new(vec![]);
            let outcome = host.ask(|_, ethertype| {
                if ethertype == IPV4 {
                    return Err(gone);
                }
                let (ours, theirs) = socketpair(
                    AddressFamily::UNIX,
                    SocketType::SEQPACKET,
                    SocketFlags::CLOEXEC,
                    None,
                )?;
                threads.borrow_mut().push(spawn(move || {
                    let mut buffer = [0; 256];
                    if recv(&theirs, &mut buffer, RecvFlags::empty()).is_ok() {
                        let _ = send(&theirs, &arp_reply(), SendFlags::empty());
                    }
                }));
                Ok(ours)
            });
            for thread in threads.take() {
                thread.join().unwrap();
            }
            assert!(
                outcome.is_err(),
                "tap disappearing ({gone:?}) after a confirmed ARP reply must fail closed, got: {outcome:?}"
            );
        }
    }
}
