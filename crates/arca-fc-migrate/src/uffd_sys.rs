//! Linux UAPI boundary for Firecracker's already registered userfaultfd.

use crate::uffd::{GuestRegionUffdMapping, PageFaultEvent};
use rustix::fs::{fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};
use std::{
    io::{self, IoSliceMut},
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
};
use tokio::{io::Interest, net::UnixStream};

const UFFD: u32 = 0xaa;
const PAGEFAULT: u8 = 0x12;
const MAX_MAPPING_BYTES: usize = 64 * 1024;

#[repr(C)]
struct Api {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[repr(C)]
struct Range {
    start: u64,
    len: u64,
}

#[repr(C)]
struct CopyPage {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    copied: i64,
}

#[repr(C)]
struct ZeroPage {
    range: Range,
    mode: u64,
    zeroed: i64,
}

fn ioctl<T>(fd: BorrowedFd<'_>, request: libc::Ioctl, data: &mut T) -> io::Result<()> {
    // SAFETY: Each caller pairs its initialized repr(C) UAPI struct with the
    // corresponding typed request. The borrow keeps both the fd and buffer alive.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), request, data as *mut T) };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// For descriptors created by the caller. Firecracker has already negotiated its fd.
pub(crate) fn uffd_api(fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut api = Api {
        api: UFFD.into(),
        features: 0,
        ioctls: 0,
    };
    ioctl(fd, libc::_IOWR::<Api>(UFFD, 0x3f), &mut api)
}

pub(crate) fn uffd_read_event(fd: BorrowedFd<'_>) -> io::Result<Option<PageFaultEvent>> {
    let mut msg = [0u8; 32];
    loop {
        match rustix::io::read(fd, &mut msg) {
            Err(Errno::AGAIN) => return Ok(None),
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
            Ok(32) if msg[0] == PAGEFAULT => {
                let flags = u64::from_ne_bytes(msg[8..16].try_into().expect("flags"));
                if flags & !1 != 0 {
                    return Err(invalid("expected a missing-page UFFD fault"));
                }
                let addr = u64::from_ne_bytes(msg[16..24].try_into().expect("address"));
                return Ok(Some(PageFaultEvent { addr, flags }));
            }
            Ok(_) => return Err(invalid("invalid or unsupported UFFD event")),
        }
    }
}

fn range(start: u64, len: u64, page_size: u64) -> io::Result<Range> {
    if page_size < 4096
        || !page_size.is_power_of_two()
        || len == 0
        || !start.is_multiple_of(page_size)
        || !len.is_multiple_of(page_size)
        || start.checked_add(len).is_none()
    {
        return Err(invalid("invalid UFFD destination range"));
    }
    Ok(Range { start, len })
}

pub(crate) fn uffd_copy(
    fd: BorrowedFd<'_>,
    dest: u64,
    page: &[u8],
    page_size: u64,
) -> io::Result<()> {
    if page.len() as u64 != page_size {
        return Err(invalid("UFFD copy must contain exactly one page"));
    }
    range(dest, page_size, page_size)?;
    let mut copy = CopyPage {
        dst: dest,
        src: page.as_ptr() as u64,
        len: page_size,
        mode: 0,
        copied: 0,
    };
    ioctl(fd, libc::_IOWR::<CopyPage>(UFFD, 3), &mut copy)?;
    complete(copy.copied, page_size)
}

pub(crate) fn uffd_zeropage(fd: BorrowedFd<'_>, dest: u64, page_size: u64) -> io::Result<()> {
    let mut zero = ZeroPage {
        range: range(dest, page_size, page_size)?,
        mode: 0,
        zeroed: 0,
    };
    ioctl(fd, libc::_IOWR::<ZeroPage>(UFFD, 4), &mut zero)?;
    complete(zero.zeroed, page_size)
}

pub(crate) fn uffd_wake(fd: BorrowedFd<'_>, dest: u64, page_size: u64) -> io::Result<()> {
    ioctl(
        fd,
        libc::_IOR::<Range>(UFFD, 2),
        &mut range(dest, page_size, page_size)?,
    )
}

fn complete(count: i64, requested: u64) -> io::Result<()> {
    if u64::try_from(count) == Ok(requested) {
        Ok(())
    } else {
        Err(invalid("short UFFD page resolution"))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(serde::Deserialize)]
struct WireMapping {
    #[serde(flatten)]
    mapping: GuestRegionUffdMapping,
    page_size: Option<u64>,
}

impl WireMapping {
    fn normalize(mut self) -> io::Result<GuestRegionUffdMapping> {
        // Firecracker v1.18 sends bytes in both fields. Accept the four-field
        // KiB representation as well.
        if let Some(bytes) = self.page_size {
            if bytes != self.mapping.page_size_kib || !bytes.is_multiple_of(1024) {
                return Err(invalid("inconsistent UFFD page sizes"));
            }
            self.mapping.page_size_kib = bytes / 1024;
        }
        Ok(self.mapping)
    }
}

pub(crate) async fn receive(
    socket: UnixStream,
) -> io::Result<(Vec<GuestRegionUffdMapping>, OwnedFd)> {
    let mut data = vec![0; MAX_MAPPING_BYTES];
    let (mut len, fd) = socket
        .async_io(Interest::READABLE, || receive_fd(&socket, &mut data))
        .await?;
    loop {
        match serde_json::from_slice::<Vec<WireMapping>>(&data[..len]) {
            Ok(mappings) => {
                return Ok((
                    mappings
                        .into_iter()
                        .map(WireMapping::normalize)
                        .collect::<io::Result<_>>()?,
                    fd,
                ));
            }
            Err(error) if error.is_eof() && len < data.len() => {}
            Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
        }
        let (count, extra) = socket
            .async_io(Interest::READABLE, || {
                receive_part(&socket, &mut data[len..])
            })
            .await?;
        if count == 0 || extra.is_some() {
            return Err(invalid("invalid continuation of UFFD handshake"));
        }
        len += count;
    }
}

fn receive_fd(socket: &UnixStream, data: &mut [u8]) -> io::Result<(usize, OwnedFd)> {
    let (count, fd) = receive_part(socket, data)?;
    let fd = fd.ok_or_else(|| invalid("missing UFFD descriptor"))?;
    fcntl_setfl(&fd, fcntl_getfl(&fd)? | rustix::fs::OFlags::NONBLOCK)?;
    Ok((count, fd))
}

fn receive_part(socket: &UnixStream, data: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = recvmsg(
        socket,
        &mut [IoSliceMut::new(data)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut fd = None;
    if msg
        .flags
        .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
    {
        return Err(invalid("truncated UFFD handshake"));
    }
    for ancillary in control.drain() {
        let RecvAncillaryMessage::ScmRights(rights) = ancillary else {
            return Err(invalid("unexpected UFFD control message"));
        };
        for received in rights {
            if fd.replace(received).is_some() {
                return Err(invalid("multiple UFFD descriptors"));
            }
        }
    }
    Ok((msg.bytes, fd))
}

#[cfg(test)]
mod tests {
    #![forbid(unsafe_code)]

    use super::*;
    use rustix::{
        io::{FdFlags, fcntl_getfd},
        net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg},
    };
    use std::{io::IoSlice, os::fd::AsFd};
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn receives_firecracker_v118_mapping_and_cloexec_fd_across_writes() {
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        let (read, write) = rustix::pipe::pipe().unwrap();
        rustix::io::write(&write, b"x").unwrap();
        let head = br#"[{"base_host_virt_addr":4096,"size":4096,"offset":0,"#;
        let tail = br#""page_size":4096,"page_size_kib":4096}]"#;
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let descriptors = [read.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&descriptors)));
        assert_eq!(
            sendmsg(
                &sender,
                &[IoSlice::new(head)],
                &mut control,
                SendFlags::empty()
            )
            .unwrap(),
            head.len()
        );
        drop(read);
        let write_tail = async {
            tokio::task::yield_now().await;
            sender.write_all(tail).await.unwrap();
        };
        let (received, ()) = tokio::join!(receive(receiver), write_tail);
        let (mappings, fd) = received.unwrap();
        assert_eq!(mappings[0].page_size_kib, 4);
        assert!(fcntl_getfd(&fd).unwrap().contains(FdFlags::CLOEXEC));
        let mut byte = [0];
        assert_eq!(rustix::io::read(&fd, &mut byte).unwrap(), 1);
        assert_eq!(byte, *b"x");
    }
}
