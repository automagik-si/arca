//! Linux loop-device backing identity.

use std::ffi::OsStr;
use std::io;
use std::path::Path;

use linux_raw_sys::loop_device::{LOOP_GET_STATUS64, loop_info64};
use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;
use rustix::ioctl::{Getter, ioctl};

pub(crate) fn backing_identity(device: &OsStr) -> io::Result<Option<(u64, u64)>> {
    let fd = open(
        Path::new("/dev").join(device),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    // SAFETY: LOOP_GET_STATUS64 writes one Linux loop_info64 to the supplied pointer on success.
    let status = unsafe {
        ioctl(
            &fd,
            Getter::<{ LOOP_GET_STATUS64 as _ }, loop_info64>::new(),
        )
    };
    match status {
        Ok(info) => Ok(Some((info.lo_device, info.lo_inode))),
        Err(Errno::NXIO) => Ok(None),
        Err(error) => Err(error.into()),
    }
}
