//! The speed of the CPU's time-stamp counter, which only KVM reports.

use std::io;
use std::os::fd::{AsFd, FromRawFd as _, OwnedFd};

use arca_fc_migrate::host::Tsc;
use rustix::fs::{Mode, OFlags, open};
use rustix::ioctl::{Ioctl, IoctlOutput, Opcode, ioctl, opcode};

// From linux/kvm.h.
const CREATE_VM: Opcode = opcode::none(0xAE, 0x01);
const CHECK_EXTENSION: Opcode = opcode::none(0xAE, 0x03);
const CREATE_VCPU: Opcode = opcode::none(0xAE, 0x41);
const GET_TSC_KHZ: Opcode = opcode::none(0xAE, 0xA3);
const CAP_TSC_CONTROL: usize = 60;

/// A request that takes a number and answers with one.
struct Ask(Opcode, usize);

// SAFETY: every opcode above takes its argument by value, so no memory is read or written through the pointer.
unsafe impl Ioctl for Ask {
    type Output = i32;
    const IS_MUTATING: bool = false;

    fn opcode(&self) -> Opcode {
        self.0
    }

    fn as_ptr(&mut self) -> *mut std::ffi::c_void {
        std::ptr::without_provenance_mut(self.1)
    }

    unsafe fn output_from_ptr(
        answer: IoctlOutput,
        _: *mut std::ffi::c_void,
    ) -> rustix::io::Result<i32> {
        Ok(answer)
    }
}

fn ask(fd: impl AsFd, opcode: Opcode, argument: usize) -> io::Result<i32> {
    // SAFETY: see `Ask`. The kernel checks that the file is one of KVM's.
    Ok(unsafe { ioctl(fd, Ask(opcode, argument)) }?)
}

fn new(fd: impl AsFd, opcode: Opcode) -> io::Result<OwnedFd> {
    // SAFETY: both CREATE requests answer with a new descriptor that nobody else owns.
    ask(fd, opcode, 0).map(|raw| unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Ask a virtual CPU that never runs. The kernel has no other place that says it.
pub(crate) fn read() -> io::Result<Tsc> {
    let kvm = open("/dev/kvm", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
    let cpu = new(new(&kvm, CREATE_VM)?, CREATE_VCPU)?;
    Ok(Tsc {
        khz: ask(cpu, GET_TSC_KHZ, 0)?.unsigned_abs(),
        scaling: ask(kvm, CHECK_EXTENSION, CAP_TSC_CONTROL)? > 0,
    })
}
