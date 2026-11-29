//! The AF_VSOCK listening socket: the one unsafe code of the agent. Neither std nor rustix makes a vsock socket, so
//! four libc calls do, each checked, and the descriptor is owned by an `OwnedFd` from the moment it exists.
#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

/// A stream socket bound to `port` on any CID, listening.
pub fn listen(port: u32) -> io::Result<OwnedFd> {
    // SAFETY: socket(2) takes no pointers; a negative answer is an error and is returned as one.
    let raw = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a descriptor socket(2) just made and nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: sockaddr_vm is plain data, valid when zeroed.
    let mut address: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    address.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    address.svm_port = port;
    address.svm_cid = libc::VMADDR_CID_ANY;
    let length = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
    // SAFETY: the pointer and length describe `address`, which outlives the call.
    let bound = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            std::ptr::from_ref(&address).cast::<libc::sockaddr>(),
            length,
        )
    };
    if bound < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: listen(2) takes no pointers.
    if unsafe { libc::listen(socket.as_raw_fd(), 16) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

/// The next connection, as a file the agent reads and writes.
pub fn accept(listener: &OwnedFd) -> io::Result<File> {
    // SAFETY: null address and length pointers are allowed: the peer's address is not wanted.
    let raw = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a descriptor accept4(2) just made and nothing else owns.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
}
