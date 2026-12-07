//! Linux Generic Netlink framing and the DRBD 9 v2 UAPI.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind,
    netlink::{self, SocketAddrNetlink},
    recvfrom, sendto, socket_with,
    sockopt::{Timeout, set_socket_timeout},
};

use crate::{DiskState, StorageError, VolumeRole};

// LINBIT/drbd-headers, linux/drbd_genl_ynl.yaml and uapi/linux/drbd.h.
const DRBD_VERSION: u8 = 2;
const DRBD_GENL_F_SET_DEFAULTS: i32 = 1;
const RESOURCE_MINOR: u32 = u32::MAX;
const NO_ERROR: i32 = 101;
const ERR_DATA_NOT_CURRENT: i32 = 150;
const SS_SUCCESS: i32 = 1;
const SS_CW_NO_NEED: i32 = 4;
const SS_TWO_PRIMARIES: i32 = -1;
const SS_NO_UP_TO_DATE_DISK: i32 = -2;
const SS_PRIMARY_NOP: i32 = -7;
const SS_NO_QUORUM: i32 = -25;
// Other driver failures preserve the exact UAPI return code in DrbdKernel.
#[cfg(test)]
const ERR_RES_NOT_KNOWN: i32 = 158;
#[cfg(test)]
const ERR_RES_IN_USE: i32 = 159;
#[cfg(test)]
const ERR_NEED_ALLOW_TWO_PRI: i32 = 164;

const DRBD_NLA_CFG_CONTEXT: u16 = 2;
const CTX_VOLUME: u16 = 1;
const CTX_RESOURCE_NAME: u16 = 2;
const CTX_CONN_NAME: u16 = 5;
const CTX_PEER_NODE_ID: u16 = 6;
const DRBD_NLA_SET_ROLE_PARMS: u16 = 6;
const FORCE: u16 = 1;
const DRBD_NLA_DISCONNECT_PARMS: u16 = 12;
const FORCE_DISCONNECT: u16 = 1;

const DRBD_NLA_RESOURCE_INFO: u16 = 15;
const RES_ROLE: u16 = 1;
const RES_SUSP: u16 = 2;
const RES_SUSP_NOD: u16 = 3;
const RES_SUSP_FEN: u16 = 4;
const RES_SUSP_QUORUM: u16 = 5;
const RES_FAIL_IO: u16 = 6;
const DRBD_NLA_DEVICE_INFO: u16 = 16;
const DEV_DISK_STATE: u16 = 1;
const IS_INTENTIONAL_DISKLESS: u16 = 2;
const DEV_HAS_QUORUM: u16 = 3;
const BACKING_DEV_PATH: u16 = 4;
const DEV_IS_OPEN: u16 = 5;
const DRBD_NLA_CONNECTION_INFO: u16 = 17;
const CONN_CONNECTION_STATE: u16 = 1;
const CONN_ROLE: u16 = 2;
const DRBD_NLA_PEER_DEVICE_INFO: u16 = 18;
const PEER_REPL_STATE: u16 = 1;
const PEER_DISK_STATE: u16 = 2;
const PEER_IS_INTENTIONAL_DISKLESS: u16 = 6;
const DRBD_NLA_PEER_DEVICE_STATISTICS: u16 = 22;
const PEER_DEV_OUT_OF_SYNC: u16 = 5;

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum DrbdCommand {
    Disconnect = 11,
    Primary = 14,
    Secondary = 15,
    // OUTDATE applies to the local minor. Isolation of the remote disk belongs to the fence hook.
    #[allow(dead_code)]
    Outdate = 25,
    GetResources = 30,
    GetDevices = 31,
    GetConnections = 32,
    GetPeerDevices = 33,
}

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_MULTI: u16 = 0x0002;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP_INTR: u16 = 0x0010;
const NLM_F_DUMP: u16 = 0x0300;
const NLM_F_CAPPED: u16 = 0x0100;
const NLM_F_ACK_TLVS: u16 = 0x0200;
const NLA_F_NESTED: u16 = 0x8000;
const DRBD_GENLA_F_MANDATORY: u16 = 0x4000;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | DRBD_GENLA_F_MANDATORY);
const HEADER_SIZE: usize = 16;
const MAX_PACKET_BYTES: usize = 1024 * 1024;
const MAX_BYTES: usize = 16 * MAX_PACKET_BYTES;
const MAX_PACKETS: usize = 1024;

type Result<T> = std::result::Result<T, StorageError>;

pub trait NetlinkTransport: Send + Sync {
    /// Exchange one request for kernel reply datagrams in order.
    fn exchange(&self, request: &[u8]) -> Result<Vec<Vec<u8>>>;
}

pub struct LinuxNetlinkTransport {
    timeout: Duration,
}

impl Default for LinuxNetlinkTransport {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
        }
    }
}

impl LinuxNetlinkTransport {
    pub fn new(timeout: Duration) -> Result<Self> {
        if timeout.is_zero() {
            return Err(StorageError::InvalidInput("Generic Netlink timeout"));
        }
        Ok(Self { timeout })
    }
}

impl NetlinkTransport for LinuxNetlinkTransport {
    fn exchange(&self, request: &[u8]) -> Result<Vec<Vec<u8>>> {
        let header = Header::parse(request)?;
        let mut exchange = Exchange::new(header);
        let timeout = if header.kind != GENL_ID_CTRL
            && request.get(HEADER_SIZE) == Some(&(DrbdCommand::Primary as u8))
        {
            self.timeout.max(Duration::from_secs(10))
        } else {
            self.timeout
        };

        let start = Instant::now();
        let socket = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(netlink::GENERIC),
        )?;
        let kernel = SocketAddrNetlink::new(0, 0);
        bind(&socket, &kernel)?;
        let sent = retry_interrupted(start, timeout, |remaining| {
            set_socket_timeout(&socket, Timeout::Send, Some(remaining))?;
            sendto(&socket, request, SendFlags::empty(), &kernel)
        })?;
        if sent != request.len() {
            return Err(protocol("short netlink send"));
        }

        let mut packets = Vec::new();
        let mut receive = vec![0; MAX_PACKET_BYTES];
        while !exchange.complete() {
            let (_, length, from) = retry_interrupted(start, timeout, |remaining| {
                set_socket_timeout(&socket, Timeout::Recv, Some(remaining))?;
                recvfrom(&socket, receive.as_mut_slice(), RecvFlags::TRUNC)
            })?;
            let from = from
                .and_then(|addr| SocketAddrNetlink::try_from(addr).ok())
                .ok_or_else(|| protocol("missing netlink sender address"))?;
            validate_source(from.pid(), from.groups())?;
            let packet = receive
                .get(..length)
                .ok_or_else(|| protocol("truncated netlink datagram"))?;
            exchange.accept(packet)?;
            packets.push(packet.to_vec());
        }
        Ok(packets)
    }
}

fn retry_interrupted<T>(
    start: Instant,
    timeout: Duration,
    mut call: impl FnMut(Duration) -> rustix::io::Result<T>,
) -> Result<T> {
    loop {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(protocol("netlink deadline exceeded"));
        }
        match call(remaining) {
            Err(Errno::INTR) => continue,
            result => return result.map_err(StorageError::from),
        }
    }
}

fn validate_source(pid: u32, groups: u32) -> Result<()> {
    if pid != 0 || groups != 0 {
        return Err(protocol("netlink reply is not kernel unicast"));
    }
    Ok(())
}

pub(super) struct DrbdClient {
    transport: Arc<dyn NetlinkTransport>,
    sequence: AtomicU32,
}

impl DrbdClient {
    pub(super) fn new(transport: Arc<dyn NetlinkTransport>) -> Self {
        Self {
            transport,
            sequence: AtomicU32::new(1),
        }
    }

    fn transact(&self, family: u16, flags: u16, payload: &[u8]) -> Result<Vec<Vec<u8>>> {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let request = message(family, flags | NLM_F_REQUEST, sequence, payload);
        let mut exchange = Exchange::new(Header::parse(&request)?);
        let mut bodies = Vec::new();
        for packet in self.transport.exchange(&request)? {
            bodies.extend(exchange.accept(&packet)?.into_iter().map(<[u8]>::to_vec));
        }
        if !exchange.complete() {
            return Err(protocol("unterminated netlink exchange"));
        }
        Ok(bodies)
    }

    pub(super) fn family(&self) -> Result<u16> {
        let mut payload = vec![CTRL_CMD_GETFAMILY, 2, 0, 0];
        attr(&mut payload, CTRL_ATTR_FAMILY_NAME, b"drbd\0");
        let replies = self.transact(GENL_ID_CTRL, 0, &payload)?;
        let [reply] = replies.as_slice() else {
            return Err(protocol("expected one controller family reply"));
        };
        // Some Linux versions report controller version 1, others version 2.
        if !matches!(reply.get(..4), Some([CTRL_CMD_NEWFAMILY, 1 | 2, 0, 0])) {
            return Err(protocol("unexpected controller reply header"));
        }
        let attrs = Attributes::parse(&reply[4..])?;
        if attrs.string(CTRL_ATTR_FAMILY_NAME)? != "drbd"
            || attrs.u32(CTRL_ATTR_VERSION)? != u32::from(DRBD_VERSION)
        {
            return Err(protocol("unexpected DRBD family name or version"));
        }
        let id = read_u16(attrs.required(CTRL_ATTR_FAMILY_ID)?)?;
        if id <= GENL_ID_CTRL {
            return Err(protocol("invalid DRBD family ID"));
        }
        Ok(id)
    }

    pub(super) fn configure(
        &self,
        family: u16,
        command: DrbdCommand,
        resource: &str,
        peer: Option<u32>,
    ) -> Result<()> {
        let payload = drbd_request(command, resource, peer, false);
        let replies = self.transact(family, 0, &payload)?;
        let [reply] = replies.as_slice() else {
            return Err(protocol("expected one DRBD command reply"));
        };
        DrbdReply::parse(reply, command)?;
        Ok(())
    }

    pub(super) fn dump(
        &self,
        family: u16,
        command: DrbdCommand,
        resource: &str,
    ) -> Result<Vec<Vec<u8>>> {
        self.transact(
            family,
            NLM_F_DUMP,
            &drbd_request(command, resource, None, true),
        )
    }
}

fn drbd_request(command: DrbdCommand, resource: &str, peer: Option<u32>, dump: bool) -> Vec<u8> {
    let mut context = Vec::new();
    let name = format!("{resource}\0");
    attr(&mut context, CTX_RESOURCE_NAME, name.as_bytes());
    if let Some(peer) = peer {
        attr(&mut context, CTX_PEER_NODE_ID, &peer.to_ne_bytes());
    }

    let mut payload = vec![command as u8, DRBD_VERSION, 0, 0];
    payload.extend_from_slice(&RESOURCE_MINOR.to_ne_bytes());
    let flags = if dump { 0 } else { DRBD_GENL_F_SET_DEFAULTS };
    payload.extend_from_slice(&flags.to_ne_bytes());
    attr(&mut payload, DRBD_NLA_CFG_CONTEXT | NLA_F_NESTED, &context);
    let option = match command {
        DrbdCommand::Primary => Some((DRBD_NLA_SET_ROLE_PARMS, FORCE, 0)),
        DrbdCommand::Disconnect => Some((DRBD_NLA_DISCONNECT_PARMS, FORCE_DISCONNECT, 1)),
        _ => None,
    };
    if let Some((group, field, value)) = option {
        let mut options = Vec::new();
        attr(&mut options, field, &[value]);
        attr(&mut payload, group | NLA_F_NESTED, &options);
    }
    payload
}

pub(super) struct DrbdReply<'a> {
    pub(super) minor: u32,
    attrs: Attributes<'a>,
}

impl<'a> DrbdReply<'a> {
    pub(super) fn parse(body: &'a [u8], command: DrbdCommand) -> Result<Self> {
        if body.len() < 12 || body[..4] != [command as u8, DRBD_VERSION, 0, 0] {
            return Err(protocol("unexpected DRBD reply header"));
        }
        let code = read_i32(&body[8..12])?;
        let role_change = matches!(command, DrbdCommand::Primary | DrbdCommand::Secondary);
        match code {
            NO_ERROR => {}
            SS_SUCCESS..=SS_CW_NO_NEED if role_change => {}
            SS_TWO_PRIMARIES if role_change => return Err(StorageError::DrbdTwoPrimaries),
            SS_NO_UP_TO_DATE_DISK if role_change => {
                return Err(StorageError::DiskNotUpToDate(DiskState::Unknown));
            }
            SS_PRIMARY_NOP if role_change => return Err(StorageError::DrbdPeerNotOutdated),
            SS_NO_QUORUM if role_change => return Err(StorageError::QuorumLost),
            ERR_DATA_NOT_CURRENT if !role_change => {
                return Err(StorageError::DiskNotUpToDate(DiskState::Unknown));
            }
            _ => return Err(StorageError::DrbdKernel(code)),
        }
        Ok(Self {
            minor: read_u32(&body[4..8])?,
            attrs: Attributes::parse(&body[12..])?,
        })
    }

    pub(super) fn context(&self) -> Result<Context<'a>> {
        let attrs = self.attrs.nested(DRBD_NLA_CFG_CONTEXT)?;
        attrs.optional_string(CTX_CONN_NAME)?;
        Ok(Context {
            resource: attrs.string(CTX_RESOURCE_NAME)?,
            volume: attrs.optional_u32(CTX_VOLUME)?,
            peer: attrs.optional_u32(CTX_PEER_NODE_ID)?,
        })
    }

    pub(super) fn resource_info(&self) -> Result<ResourceInfo> {
        let attrs = self.attrs.nested(DRBD_NLA_RESOURCE_INFO)?;
        Ok(ResourceInfo {
            role: role(attrs.u32(RES_ROLE)?)?,
            suspended: attrs.optional_bool(RES_SUSP)?.unwrap_or(false)
                | attrs.optional_bool(RES_SUSP_NOD)?.unwrap_or(false)
                | attrs.bool(RES_SUSP_FEN)?
                | attrs.bool(RES_SUSP_QUORUM)?
                | attrs.optional_bool(RES_FAIL_IO)?.unwrap_or(false),
        })
    }

    pub(super) fn device_info(&self) -> Result<DeviceInfo> {
        let attrs = self.attrs.nested(DRBD_NLA_DEVICE_INFO)?;
        attrs.optional_string(BACKING_DEV_PATH)?;
        attrs.optional_bool(DEV_IS_OPEN)?;
        Ok(DeviceInfo {
            disk: disk(attrs.u32(DEV_DISK_STATE)?)?,
            diskless: attrs
                .optional_bool(IS_INTENTIONAL_DISKLESS)?
                .unwrap_or(false),
            quorum: attrs.bool(DEV_HAS_QUORUM)?,
        })
    }

    pub(super) fn connection_info(&self) -> Result<ConnectionInfo> {
        let attrs = self.attrs.nested(DRBD_NLA_CONNECTION_INFO)?;
        let connected = match attrs.u32(CONN_CONNECTION_STATE)? {
            0..=8 => false,
            9 => true,
            _ => return Err(protocol("unknown DRBD connection state")),
        };
        Ok(ConnectionInfo {
            connected,
            role: role(attrs.u32(CONN_ROLE)?)?,
        })
    }

    pub(super) fn peer_info(&self) -> Result<PeerInfo> {
        let attrs = self.attrs.nested(DRBD_NLA_PEER_DEVICE_INFO)?;
        let established = match attrs.u32(PEER_REPL_STATE)? {
            10 => true,
            9 | 11..=23 => false,
            _ => return Err(protocol("unknown DRBD replication state")),
        };
        let lag_bytes = self
            .attrs
            .get(DRBD_NLA_PEER_DEVICE_STATISTICS)
            .map(|statistics| {
                let attrs = Attributes::parse(statistics)?;
                attrs
                    .get(PEER_DEV_OUT_OF_SYNC)
                    .map(|value| {
                        read_u64(value)?
                            .checked_mul(512)
                            .ok_or_else(|| protocol("DRBD out-of-sync byte count overflows"))
                    })
                    .transpose()
            })
            .transpose()?
            .flatten();
        Ok(PeerInfo {
            established,
            disk: disk(attrs.u32(PEER_DISK_STATE)?)?,
            diskless: attrs
                .optional_bool(PEER_IS_INTENTIONAL_DISKLESS)?
                .unwrap_or(false),
            lag_bytes,
        })
    }
}

pub(super) struct Context<'a> {
    pub(super) resource: &'a str,
    pub(super) volume: Option<u32>,
    pub(super) peer: Option<u32>,
}

pub(super) struct ResourceInfo {
    pub(super) role: VolumeRole,
    pub(super) suspended: bool,
}

pub(super) struct DeviceInfo {
    pub(super) disk: DiskState,
    pub(super) diskless: bool,
    pub(super) quorum: bool,
}

pub(super) struct ConnectionInfo {
    pub(super) role: VolumeRole,
    pub(super) connected: bool,
}

pub(super) struct PeerInfo {
    pub(super) established: bool,
    pub(super) disk: DiskState,
    pub(super) diskless: bool,
    pub(super) lag_bytes: Option<u64>,
}

fn role(value: u32) -> Result<VolumeRole> {
    match value {
        0 => Ok(VolumeRole::Unknown),
        1 => Ok(VolumeRole::Primary),
        2 => Ok(VolumeRole::Secondary),
        _ => Err(protocol("unknown DRBD role")),
    }
}

fn disk(value: u32) -> Result<DiskState> {
    use DiskState::*;
    match value {
        0 => Ok(Diskless),
        1 => Ok(Attaching),
        2 => Ok(Detaching),
        3 => Ok(Failed),
        4 => Ok(Negotiating),
        5 => Ok(Inconsistent),
        6 => Ok(Outdated),
        7 => Ok(Unknown),
        8 => Ok(Consistent),
        9 => Ok(UpToDate),
        _ => Err(protocol("unknown DRBD disk state")),
    }
}

#[derive(Clone, Copy)]
struct Header {
    length: usize,
    kind: u16,
    flags: u16,
    sequence: u32,
}

impl Header {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_SIZE {
            return Err(protocol("truncated netlink header"));
        }
        let length = read_u32(&bytes[..4])? as usize;
        if !(HEADER_SIZE..=bytes.len()).contains(&length) {
            return Err(protocol("invalid nlmsg_len"));
        }
        // nlmsg_pid is a port ID in the message, not the authenticated source.
        Ok(Self {
            length,
            kind: read_u16(&bytes[4..6])?,
            flags: read_u16(&bytes[6..8])?,
            sequence: read_u32(&bytes[8..12])?,
        })
    }
}

struct Exchange {
    request: Header,
    packets: usize,
    bytes: usize,
    multipart: bool,
    data: bool,
    ack: bool,
    done: bool,
}

impl Exchange {
    fn new(request: Header) -> Self {
        Self {
            request,
            packets: 0,
            bytes: 0,
            multipart: request.flags & NLM_F_DUMP == NLM_F_DUMP,
            data: false,
            ack: false,
            done: false,
        }
    }

    fn complete(&self) -> bool {
        if self.multipart {
            self.done
        } else {
            self.ack || self.data && self.request.flags & NLM_F_ACK == 0
        }
    }

    fn accept<'a>(&mut self, mut packet: &'a [u8]) -> Result<Vec<&'a [u8]>> {
        self.packets += 1;
        self.bytes += packet.len();
        if packet.is_empty()
            || packet.len() > MAX_PACKET_BYTES
            || self.packets > MAX_PACKETS
            || self.bytes > MAX_BYTES
        {
            return Err(protocol("empty or oversized netlink exchange"));
        }
        let mut bodies = Vec::new();
        while !packet.is_empty() {
            if self.complete() {
                return Err(protocol("unexpected frame after netlink completion"));
            }
            let header = Header::parse(packet)?;
            if header.sequence != self.request.sequence {
                return Err(protocol("netlink sequence mismatch"));
            }
            if header.flags & NLM_F_DUMP_INTR != 0 {
                return Err(protocol("interrupted netlink dump"));
            }
            let body = &packet[HEADER_SIZE..header.length];
            match header.kind {
                NLMSG_ERROR => {
                    if body.len() < 4 + HEADER_SIZE
                        || body[8..10] != self.request.kind.to_ne_bytes()
                        || body[12..16] != self.request.sequence.to_ne_bytes()
                    {
                        return Err(protocol("invalid nlmsgerr request header"));
                    }
                    let code = read_i32(&body[..4])?;
                    let original_len = read_u32(&body[4..8])? as usize;
                    if original_len < HEADER_SIZE {
                        return Err(protocol("invalid echoed request length"));
                    }
                    let end = if code == 0 || header.flags & NLM_F_CAPPED != 0 {
                        4 + HEADER_SIZE
                    } else {
                        4 + align4(original_len)
                    };
                    let tail = body
                        .get(end..)
                        .ok_or_else(|| protocol("truncated echoed request"))?;
                    check_control_tail(tail, header.flags)?;
                    kernel_status(code)?;
                    if self.ack {
                        return Err(protocol("duplicate netlink ACK"));
                    }
                    self.ack = true;
                }
                NLMSG_DONE if self.multipart => {
                    if !body.is_empty() {
                        let (status, tail) = body
                            .split_at_checked(4)
                            .ok_or_else(|| protocol("truncated dump status"))?;
                        check_control_tail(tail, header.flags)?;
                        kernel_status(read_i32(status)?)?;
                    }
                    self.done = true;
                }
                kind if kind == self.request.kind => {
                    let multi = header.flags & NLM_F_MULTI != 0;
                    if !multi && (self.multipart || self.data) {
                        return Err(protocol("unexpected single netlink reply"));
                    }
                    self.multipart |= multi;
                    self.data = true;
                    bodies.push(body);
                }
                _ => return Err(protocol("unexpected netlink message type")),
            }
            // Netlink allows the final message to omit its outer padding.
            packet = if header.length == packet.len() {
                &[]
            } else {
                packet
                    .get(align4(header.length)..)
                    .ok_or_else(|| protocol("truncated netlink padding"))?
            };
        }
        Ok(bodies)
    }
}

fn check_control_tail(tail: &[u8], flags: u16) -> Result<()> {
    if flags & NLM_F_ACK_TLVS != 0 {
        Attributes::parse(tail)?;
    } else if !tail.is_empty() {
        return Err(protocol("unexpected trailing netlink control data"));
    }
    Ok(())
}

fn kernel_status(code: i32) -> Result<()> {
    match code {
        0 => Ok(()),
        ..=-1 => Err(StorageError::NetlinkKernel(code)),
        _ => Err(protocol("invalid positive netlink errno")),
    }
}

struct Attributes<'a>(BTreeMap<u16, &'a [u8]>);

impl<'a> Attributes<'a> {
    fn parse(mut bytes: &'a [u8]) -> Result<Self> {
        let mut attrs = BTreeMap::new();
        while !bytes.is_empty() {
            if bytes.len() < 4 {
                return Err(protocol("truncated attribute header"));
            }
            let length = usize::from(read_u16(&bytes[..2])?);
            if !(4..=bytes.len()).contains(&length) {
                return Err(protocol("invalid nla_len"));
            }
            let kind = read_u16(&bytes[2..4])? & NLA_TYPE_MASK;
            if kind != 0 && attrs.insert(kind, &bytes[4..length]).is_some() {
                return Err(protocol("duplicate attribute"));
            }
            bytes = bytes
                .get(align4(length)..)
                .ok_or_else(|| protocol("truncated attribute padding"))?;
        }
        Ok(Self(attrs))
    }

    fn get(&self, kind: u16) -> Option<&'a [u8]> {
        self.0.get(&kind).copied()
    }

    fn required(&self, kind: u16) -> Result<&'a [u8]> {
        self.get(kind)
            .ok_or_else(|| protocol("missing required attribute"))
    }

    fn nested(&self, kind: u16) -> Result<Self> {
        // Older DRBD kernels emit policy-defined nests without NLA_F_NESTED.
        Self::parse(self.required(kind)?)
    }

    fn u32(&self, kind: u16) -> Result<u32> {
        read_u32(self.required(kind)?)
    }

    fn optional_u32(&self, kind: u16) -> Result<Option<u32>> {
        self.get(kind).map(read_u32).transpose()
    }

    fn bool(&self, kind: u16) -> Result<bool> {
        read_bool(self.required(kind)?)
    }

    fn optional_bool(&self, kind: u16) -> Result<Option<bool>> {
        self.get(kind).map(read_bool).transpose()
    }

    fn string(&self, kind: u16) -> Result<&'a str> {
        read_string(self.required(kind)?)
    }

    fn optional_string(&self, kind: u16) -> Result<Option<&'a str>> {
        self.get(kind).map(read_string).transpose()
    }
}

fn read_bool(bytes: &[u8]) -> Result<bool> {
    match bytes {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(protocol("invalid boolean attribute")),
    }
}

fn read_string(bytes: &[u8]) -> Result<&str> {
    std::ffi::CStr::from_bytes_with_nul(bytes)
        .ok()
        .and_then(|s| s.to_str().ok())
        .ok_or_else(|| protocol("invalid NUL-terminated UTF-8 string"))
}

fn read_u16(bytes: &[u8]) -> Result<u16> {
    bytes
        .try_into()
        .map(u16::from_ne_bytes)
        .map_err(|_| protocol("invalid u16 field width"))
}

fn read_u32(bytes: &[u8]) -> Result<u32> {
    bytes
        .try_into()
        .map(u32::from_ne_bytes)
        .map_err(|_| protocol("invalid u32 field width"))
}

fn read_i32(bytes: &[u8]) -> Result<i32> {
    bytes
        .try_into()
        .map(i32::from_ne_bytes)
        .map_err(|_| protocol("invalid i32 field width"))
}

fn read_u64(bytes: &[u8]) -> Result<u64> {
    bytes
        .try_into()
        .map(u64::from_ne_bytes)
        .map_err(|_| protocol("invalid u64 field width"))
}

fn attr(to: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let length = 4 + data.len();
    to.extend_from_slice(
        &u16::try_from(length)
            .expect("bounded outgoing attribute")
            .to_ne_bytes(),
    );
    to.extend_from_slice(&kind.to_ne_bytes());
    to.extend_from_slice(data);
    to.resize(to.len() + align4(length) - length, 0);
}

fn message(kind: u16, flags: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
    let length = HEADER_SIZE + payload.len();
    let mut bytes = Vec::with_capacity(align4(length));
    bytes.extend_from_slice(
        &u32::try_from(length)
            .expect("bounded outgoing message")
            .to_ne_bytes(),
    );
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(&flags.to_ne_bytes());
    bytes.extend_from_slice(&sequence.to_ne_bytes());
    bytes.extend_from_slice(&0u32.to_ne_bytes());
    bytes.extend_from_slice(payload);
    bytes.resize(align4(length), 0);
    bytes
}

fn align4(length: usize) -> usize {
    (length + 3) & !3
}

fn protocol(reason: &'static str) -> StorageError {
    StorageError::NetlinkProtocol(reason)
}

#[cfg(test)]
pub(super) mod tests;
