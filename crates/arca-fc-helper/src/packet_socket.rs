//! A socket for whole frames on one network device.

use std::os::fd::OwnedFd;

use linux_raw_sys::if_packet::sockaddr_ll;
use rustix::io;
use rustix::net::addr::{SocketAddrArg, SocketAddrLen, SocketAddrOpaque};
use rustix::net::{AddressFamily, SocketFlags, SocketType, bind, socket_with};

struct Device(sockaddr_ll);

// SAFETY: `f` gets the whole of a `sockaddr_ll` that outlives the call.
unsafe impl SocketAddrArg for Device {
    unsafe fn with_sockaddr<R>(
        &self,
        f: impl FnOnce(*const SocketAddrOpaque, SocketAddrLen) -> R,
    ) -> R {
        f(
            (&raw const self.0).cast(),
            size_of::<sockaddr_ll>() as SocketAddrLen,
        )
    }
}

/// Hears the frames of one EtherType that come in on the device, and sends any frame out on it.
pub(crate) fn open(index: i32, ethertype: u16) -> io::Result<OwnedFd> {
    // Without a protocol it hears nothing until it is bound, so no other device's frames get in.
    let socket = socket_with(
        AddressFamily::PACKET,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let device = Device(sockaddr_ll {
        sll_family: AddressFamily::PACKET.as_raw(),
        sll_protocol: ethertype.to_be(),
        sll_ifindex: index,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    });
    bind(&socket, &device)?;
    Ok(socket)
}
