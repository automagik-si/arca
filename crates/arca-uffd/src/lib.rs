//! Page fault handling and the Linux userfaultfd backend.

mod uffd;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod uffd_sys;

pub use uffd::*;
