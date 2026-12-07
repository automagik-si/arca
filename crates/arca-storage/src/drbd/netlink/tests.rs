use std::sync::Mutex;

use super::*;

const FAMILY: u16 = 0x29;
const SEQ: u32 = 55;

#[derive(Clone, Copy)]
pub(in crate::drbd) struct KernelState {
    pub quorum: bool,
    pub disk: u32,
    pub peer_disk: u32,
    pub suspended_quorum: bool,
    pub suspended_fence: bool,
    pub primary_code: i32,
    pub disconnect_code: i32,
}

impl Default for KernelState {
    fn default() -> Self {
        Self {
            quorum: true,
            disk: 9,
            peer_disk: 9,
            suspended_quorum: false,
            suspended_fence: false,
            primary_code: 1,
            disconnect_code: 101,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::drbd) struct Request {
    pub command: u8,
    pub resource: String,
    pub peer: Option<u32>,
    pub force: Option<bool>,
}

pub(in crate::drbd) struct FakeNetlinkTransport {
    pub state: Mutex<KernelState>,
    pub commands: Mutex<Vec<Request>>,
    pub fail_after_requests: Mutex<Option<usize>>,
}

impl FakeNetlinkTransport {
    pub(in crate::drbd) fn new(state: KernelState) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(state),
            commands: Mutex::new(Vec::new()),
            fail_after_requests: Mutex::new(None),
        })
    }
}

impl NetlinkTransport for FakeNetlinkTransport {
    fn exchange(&self, request: &[u8]) -> Result<Vec<Vec<u8>>> {
        let header = Header::parse(request)?;
        let payload = &request[HEADER_SIZE..header.length];
        let command = payload[0];
        assert_eq!(header.flags & NLM_F_REQUEST, NLM_F_REQUEST);
        if header.kind == GENL_ID_CTRL {
            assert_eq!(&payload[..4], &[3, 2, 0, 0]);
            assert_eq!(Attributes::parse(&payload[4..])?.string(2)?, "drbd");
            return Ok(vec![family_reply(header.sequence, "drbd")]);
        }
        assert_eq!(header.kind, FAMILY);
        assert_eq!(&payload[1..4], &[2, 0, 0]);
        assert_eq!(read_u32(&payload[4..8])?, u32::MAX);
        assert_eq!(read_i32(&payload[8..12])?, i32::from(command < 30));
        assert_eq!(
            header.flags & NLM_F_DUMP,
            if command >= 30 { NLM_F_DUMP } else { 0 }
        );
        assert_eq!(read_u16(&payload[14..16])?, 2 | NLA_F_NESTED);
        let attrs = Attributes::parse(&payload[12..])?;
        let context = attrs.nested(2)?;
        let resource = context.string(2)?;
        let peer = context.optional_u32(6)?;
        let force = match command {
            11 => Some(attrs.nested(12)?.bool(1)?),
            14 => Some(attrs.nested(6)?.bool(1)?),
            _ => None,
        };
        {
            let mut commands = self.commands.lock().unwrap();
            let mut fail_after_requests = self.fail_after_requests.lock().unwrap();
            if *fail_after_requests == Some(commands.len()) {
                *fail_after_requests = None;
                return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
            }
            commands.push(Request {
                command,
                resource: resource.into(),
                peer,
                force,
            });
        }
        let mut replies = vec![];
        let mut add = |minor: u32,
                       name: &str,
                       volume: Option<u32>,
                       peer: Option<u32>,
                       group: u16,
                       attributes: &[(u16, &[u8])]| {
            let mut bytes = drbd_body(command, minor, 101);
            let mut context = Vec::new();
            attr(&mut context, 2, format!("{name}\0").as_bytes());
            if let Some(volume) = volume {
                attr(&mut context, 1, &volume.to_ne_bytes());
            }
            if let Some(peer) = peer {
                attr(&mut context, 6, &peer.to_ne_bytes());
            }
            attr(&mut bytes, 2, &context);
            let mut info = Vec::new();
            for (key, value) in attributes {
                attr(&mut info, *key, value);
            }
            attr(&mut bytes, group, &info);
            if command == 33 {
                let mut statistics = Vec::new();
                attr(&mut statistics, 5, &0u64.to_ne_bytes());
                attr(&mut bytes, 22, &statistics);
            }
            replies.push(message(FAMILY, NLM_F_MULTI, header.sequence, &bytes));
        };
        let state = *self.state.lock().unwrap();
        let mutating = match command {
            11 => Some(state.disconnect_code),
            14 => Some(state.primary_code),
            15 => Some(1),
            30 => {
                add(
                    u32::MAX,
                    resource,
                    None,
                    None,
                    15,
                    &[
                        (1, &2u32.to_ne_bytes()),
                        (4, &[u8::from(state.suspended_fence)]),
                        (5, &[u8::from(state.suspended_quorum)]),
                    ],
                );
                None
            }
            31 => {
                add(99, "other-resource", Some(0), None, 16, &[]);
                add(99, resource, Some(0), None, 16, &[]);
                add(10, resource, Some(1), None, 16, &[]);
                add(
                    10,
                    resource,
                    Some(0),
                    None,
                    16,
                    &[
                        (1, &state.disk.to_ne_bytes()),
                        (3, &[u8::from(state.quorum)]),
                    ],
                );
                None
            }
            32 => {
                for peer in [1, 2] {
                    add(
                        u32::MAX,
                        resource,
                        None,
                        Some(peer),
                        17,
                        &[(1, &9u32.to_ne_bytes()), (2, &2u32.to_ne_bytes())],
                    );
                }
                None
            }
            33 => {
                add(10, resource, Some(1), Some(1), 18, &[]);
                add(
                    10,
                    resource,
                    Some(0),
                    Some(1),
                    18,
                    &[
                        (1, &10u32.to_ne_bytes()),
                        (2, &state.peer_disk.to_ne_bytes()),
                    ],
                );
                add(
                    10,
                    resource,
                    Some(0),
                    Some(2),
                    18,
                    &[
                        (1, &10u32.to_ne_bytes()),
                        (2, &0u32.to_ne_bytes()),
                        (6, &[1]),
                    ],
                );
                None
            }
            _ => panic!("unexpected DRBD command {command}"),
        };
        if let Some(code) = mutating {
            replies.push(message(
                FAMILY,
                0,
                header.sequence,
                &drbd_body(command, u32::MAX, code),
            ));
        } else {
            replies.push(message(
                NLMSG_DONE,
                NLM_F_MULTI,
                header.sequence,
                &0i32.to_ne_bytes(),
            ));
        }
        Ok(replies)
    }
}

fn family_reply(sequence: u32, name: &str) -> Vec<u8> {
    let mut body = vec![1, 2, 0, 0];
    attr(&mut body, 1, &FAMILY.to_ne_bytes());
    attr(&mut body, 2, format!("{name}\0").as_bytes());
    attr(&mut body, 3, &2u32.to_ne_bytes());
    message(GENL_ID_CTRL, 0, sequence, &body)
}

fn drbd_body(command: u8, minor: u32, code: i32) -> Vec<u8> {
    let mut body = vec![command, 2, 0, 0];
    body.extend_from_slice(&minor.to_ne_bytes());
    body.extend_from_slice(&code.to_ne_bytes());
    body
}

fn request_header(flags: u16) -> Header {
    Header::parse(&message(FAMILY, flags | NLM_F_REQUEST, SEQ, &[])).unwrap()
}

fn nlmsg_error(code: i32, kind: u16, sequence: u32) -> Vec<u8> {
    let mut data = code.to_ne_bytes().to_vec();
    data.extend_from_slice(&message(kind, NLM_F_REQUEST, sequence, &[]));
    message(NLMSG_ERROR, 0, sequence, &data)
}

#[test]
fn byte_layout_encodes_native_headers_and_nested_attributes() {
    let payload = drbd_request(DrbdCommand::Disconnect, "arca-vm", Some(7), false);
    let encoded = message(FAMILY, NLM_F_REQUEST, SEQ, &payload);
    assert_eq!(&encoded[..4], &(encoded.len() as u32).to_ne_bytes());
    assert_eq!(&encoded[4..6], &FAMILY.to_ne_bytes());
    assert_eq!(&encoded[6..8], &1u16.to_ne_bytes());
    assert_eq!(&encoded[8..12], &SEQ.to_ne_bytes());
    assert_eq!(&encoded[12..16], &[0; 4]);
    assert_eq!(&encoded[16..20], &[11, 2, 0, 0]);
    assert_eq!(&encoded[20..24], &u32::MAX.to_ne_bytes());
    assert_eq!(&encoded[24..28], &1i32.to_ne_bytes());
    assert_eq!(&encoded[30..32], &0x8002u16.to_ne_bytes());
    let attrs = Attributes::parse(&encoded[28..]).unwrap();
    let context = attrs.nested(2).unwrap();
    assert_eq!(context.string(2).unwrap(), "arca-vm");
    assert_eq!(context.u32(6).unwrap(), 7);
    assert!(attrs.nested(12).unwrap().bool(1).unwrap());

    let mut nested = Vec::new();
    attr(&mut nested, 2 | DRBD_GENLA_F_MANDATORY, b"arca-vm\0");
    let mut reply = drbd_body(DrbdCommand::GetResources as u8, u32::MAX, 101);
    attr(
        &mut reply,
        2 | NLA_F_NESTED | DRBD_GENLA_F_MANDATORY,
        &nested,
    );
    let decoded = DrbdReply::parse(&reply, DrbdCommand::GetResources).unwrap();
    assert_eq!(decoded.context().unwrap().resource, "arca-vm");
    for length in 0..12 {
        assert!(DrbdReply::parse(&reply[..length], DrbdCommand::GetResources).is_err());
    }
}

#[test]
fn malformed_frames_lengths_sequence_source_and_tlvs_fail_closed() {
    let clean = message(FAMILY, 0, SEQ, &[1, 2, 0, 0]);
    for length in 0..clean.len() {
        assert!(
            Exchange::new(request_header(0))
                .accept(&clean[..length])
                .is_err()
        );
    }
    let mut bad_len = clean.clone();
    bad_len[0..4].copy_from_slice(&15u32.to_ne_bytes());
    assert!(Exchange::new(request_header(0)).accept(&bad_len).is_err());
    let mut trailing = clean.clone();
    trailing.push(0xaa);
    assert!(Exchange::new(request_header(0)).accept(&trailing).is_err());
    assert!(
        Exchange::new(request_header(0))
            .accept(&message(FAMILY, 0, SEQ + 1, &[]))
            .is_err()
    );
    assert!(validate_source(0, 0).is_ok());
    assert!(validate_source(100, 0).is_err());
    assert!(validate_source(0, 1).is_err());
    for length in [0u16, 3, 16] {
        let mut bytes = length.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&2u16.to_ne_bytes());
        assert!(Attributes::parse(&bytes).is_err());
    }
    let mut nested = Vec::new();
    attr(&mut nested, 2, b"bad");
    assert!(Attributes::parse(&nested).unwrap().string(2).is_err());
    assert!(Attributes::parse(&nested[..nested.len() - 1]).is_err());
    nested.push(1);
    assert!(Attributes::parse(&nested).is_err());
}

#[test]
fn ack_errno_multipart_and_driver_return_codes_are_distinct() {
    let mut ack = Exchange::new(request_header(NLM_F_ACK));
    assert!(ack.accept(&nlmsg_error(0, FAMILY, SEQ)).unwrap().is_empty());
    assert!(ack.complete());
    assert!(matches!(
        Exchange::new(request_header(0)).accept(&nlmsg_error(-2, FAMILY, SEQ)),
        Err(StorageError::NetlinkKernel(-2))
    ));
    assert!(matches!(
        Exchange::new(request_header(0)).accept(&nlmsg_error(2, FAMILY, SEQ)),
        Err(StorageError::NetlinkProtocol(_))
    ));
    let mut dump = Exchange::new(request_header(NLM_F_DUMP));
    let mut datagram = message(FAMILY, NLM_F_MULTI, SEQ, &[1, 2, 3, 4]);
    datagram.extend(message(FAMILY, NLM_F_MULTI, SEQ, &[5, 6, 7, 8]));
    assert_eq!(
        dump.accept(&datagram).unwrap(),
        [&[1, 2, 3, 4][..], &[5, 6, 7, 8][..]]
    );
    assert!(!dump.complete());
    assert!(
        dump.accept(&message(NLMSG_DONE, NLM_F_MULTI, SEQ, &0i32.to_ne_bytes()))
            .unwrap()
            .is_empty()
    );
    assert!(dump.complete());
    assert!(dump.accept(&datagram).is_err());
    assert!(
        Exchange::new(request_header(NLM_F_DUMP))
            .accept(&message(NLMSG_DONE, NLM_F_DUMP_INTR, SEQ, &[]))
            .is_err()
    );
    assert!(matches!(
        Exchange::new(request_header(NLM_F_DUMP)).accept(&message(
            NLMSG_DONE,
            NLM_F_MULTI,
            SEQ,
            &(-4i32).to_ne_bytes()
        )),
        Err(StorageError::NetlinkKernel(-4))
    ));
    assert!(matches!(
        DrbdReply::parse(
            &drbd_body(25, u32::MAX, ERR_DATA_NOT_CURRENT),
            DrbdCommand::Outdate
        ),
        Err(StorageError::DiskNotUpToDate(_))
    ));
    for code in [
        ERR_RES_NOT_KNOWN,
        ERR_RES_IN_USE,
        ERR_NEED_ALLOW_TWO_PRI,
        ERR_DATA_NOT_CURRENT,
        0,
    ] {
        assert!(
            matches!(DrbdReply::parse(&drbd_body(14, u32::MAX, code), DrbdCommand::Primary), Err(StorageError::DrbdKernel(actual)) if actual == code)
        );
    }
}

#[test]
fn controller_rejects_missing_or_incorrect_family_and_incomplete_exchange() {
    struct Controller(fn(u32) -> Vec<Vec<u8>>);
    impl NetlinkTransport for Controller {
        fn exchange(&self, request: &[u8]) -> Result<Vec<Vec<u8>>> {
            Ok((self.0)(Header::parse(request)?.sequence))
        }
    }
    assert_eq!(
        DrbdClient::new(FakeNetlinkTransport::new(KernelState::default()))
            .family()
            .unwrap(),
        FAMILY
    );
    let missing = DrbdClient::new(Arc::new(Controller(|seq| {
        vec![nlmsg_error(-2, GENL_ID_CTRL, seq)]
    })));
    assert!(matches!(
        missing.family(),
        Err(StorageError::NetlinkKernel(-2))
    ));
    let wrong = DrbdClient::new(Arc::new(Controller(|seq| vec![family_reply(seq, "other")])));
    assert!(wrong.family().is_err());
    let unterminated = DrbdClient::new(Arc::new(Controller(|_| Vec::new())));
    assert!(matches!(
        unterminated.family(),
        Err(StorageError::NetlinkProtocol(
            "unterminated netlink exchange"
        ))
    ));
}

#[test]
fn linux_transport_reads_the_kernel_controller() {
    let client = DrbdClient::new(Arc::new(LinuxNetlinkTransport::default()));
    let mut body = vec![3, 2, 0, 0];
    attr(&mut body, 2, b"nlctrl\0");
    let replies = client.transact(GENL_ID_CTRL, 0, &body).unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(
        Attributes::parse(&replies[0][4..])
            .unwrap()
            .string(2)
            .unwrap(),
        "nlctrl"
    );
}

#[test]
fn role_changes_accept_state_success_codes_but_disconnect_and_outdate_do_not() {
    for code in [1, 2, 3, 4, 101] {
        for command in [DrbdCommand::Primary, DrbdCommand::Secondary] {
            assert!(DrbdReply::parse(&drbd_body(command as u8, u32::MAX, code), command).is_ok());
        }
        for command in [DrbdCommand::Disconnect, DrbdCommand::Outdate] {
            let body = drbd_body(command as u8, u32::MAX, code);
            if code == 101 {
                assert!(DrbdReply::parse(&body, command).is_ok());
            } else {
                assert!(
                    matches!(DrbdReply::parse(&body, command), Err(StorageError::DrbdKernel(value)) if value == code)
                );
            }
        }
    }
    for (code, expected) in [
        (-1, StorageError::DrbdTwoPrimaries),
        (-2, StorageError::DiskNotUpToDate(DiskState::Unknown)),
        (-7, StorageError::DrbdPeerNotOutdated),
        (-25, StorageError::QuorumLost),
        (-99, StorageError::DrbdKernel(-99)),
        (5, StorageError::DrbdKernel(5)),
    ] {
        for command in [DrbdCommand::Primary, DrbdCommand::Secondary] {
            let body = drbd_body(command as u8, u32::MAX, code);
            let result = DrbdReply::parse(&body, command)
                .err()
                .expect("role change failed");
            assert_eq!(result.to_string(), expected.to_string());
        }
    }
}

#[test]
fn interrupted_netlink_calls_retry_within_the_original_deadline() {
    let mut attempts = 0;
    let result = retry_interrupted(Instant::now(), Duration::from_secs(1), |_| {
        attempts += 1;
        if attempts == 1 {
            Err(Errno::INTR)
        } else {
            Ok(42)
        }
    });
    assert_eq!(result.unwrap(), 42);
    assert_eq!(attempts, 2);
    assert!(
        retry_interrupted(
            Instant::now(),
            Duration::ZERO,
            |_| -> rustix::io::Result<()> {
                panic!("expired exchange must not issue another syscall")
            }
        )
        .is_err()
    );
}
