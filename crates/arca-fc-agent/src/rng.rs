//! Seed the guest's kernel RNG without waiting for the VMGenID notification.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};

// Linux <linux/random.h>: _IOW('R', 0x03, int[2]) and _IO('R', 0x07).
const RNDADDENTROPY: libc::Ioctl = 0x4008_5203;
const RNDRESEEDCRNG: libc::Ioctl = 0x5207;
const MAX_SEED_LEN: usize = 4096;

// The kernel reads the two native-endian ints followed by exactly `buf_size` bytes.
#[repr(C)]
struct RandPoolInfo {
    entropy_count: libc::c_int,
    buf_size: libc::c_int,
    buf: [u8; MAX_SEED_LEN],
}

enum RandomIoctl<'a> {
    AddEntropy(&'a RandPoolInfo),
    ReseedCrng,
}

impl RandomIoctl<'_> {
    fn request(&self) -> libc::Ioctl {
        match self {
            Self::AddEntropy(_) => RNDADDENTROPY,
            Self::ReseedCrng => RNDRESEEDCRNG,
        }
    }
}

pub(super) fn seed(bytes: &[u8]) -> Result<(), String> {
    let random = OpenOptions::new()
        .write(true)
        .open("/dev/urandom")
        .map_err(|error| format!("/dev/urandom: {error}"))?;
    seed_with(bytes, |operation| ioctl(random.as_fd(), operation))
}

fn seed_with(
    bytes: &[u8],
    mut do_ioctl: impl FnMut(RandomIoctl<'_>) -> io::Result<()>,
) -> Result<(), String> {
    if bytes.is_empty() || bytes.len() > MAX_SEED_LEN {
        return Err(format!(
            "entropy seed must contain 1 to {MAX_SEED_LEN} bytes"
        ));
    }
    let mut pool = RandPoolInfo {
        entropy_count: (bytes.len() * 8) as libc::c_int,
        buf_size: bytes.len() as libc::c_int,
        buf: [0; MAX_SEED_LEN],
    };
    pool.buf[..bytes.len()].copy_from_slice(bytes);
    do_ioctl(RandomIoctl::AddEntropy(&pool))
        .map_err(|error| format!("/dev/urandom RNDADDENTROPY: {error}"))?;
    do_ioctl(RandomIoctl::ReseedCrng)
        .map_err(|error| format!("/dev/urandom RNDRESEEDCRNG: {error}"))
}

#[allow(unsafe_code)]
fn ioctl(fd: BorrowedFd<'_>, operation: RandomIoctl<'_>) -> io::Result<()> {
    let request = operation.request();
    let arg = match operation {
        RandomIoctl::AddEntropy(pool) => std::ptr::from_ref(pool).cast_mut().cast(),
        // Libc reads a variadic pointer even when the kernel ignores it.
        RandomIoctl::ReseedCrng => std::ptr::null_mut::<libc::c_void>(),
    };
    // SAFETY: The borrowed fd is live. RNDADDENTROPY only reads the aligned C-layout pool, which stays live
    // and has enough bytes for its declared size. RNDRESEEDCRNG ignores the null pointer.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), request, arg) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of};

    #[test]
    fn credits_exact_seed_then_reseeds() {
        assert_eq!(align_of::<RandPoolInfo>(), 4);
        assert_eq!(offset_of!(RandPoolInfo, entropy_count), 0);
        assert_eq!(offset_of!(RandPoolInfo, buf_size), 4);
        assert_eq!(offset_of!(RandPoolInfo, buf), 8);

        let full_seed = [0xa5; MAX_SEED_LEN];
        for bytes in [&[0x80, 0, 0xff][..], &full_seed[..]] {
            let mut requests = Vec::new();
            seed_with(bytes, |operation| {
                requests.push(operation.request());
                if let RandomIoctl::AddEntropy(pool) = operation {
                    assert_eq!(pool.entropy_count, (bytes.len() * 8) as libc::c_int);
                    assert_eq!(pool.buf_size, bytes.len() as libc::c_int);
                    assert_eq!(&pool.buf[..bytes.len()], bytes);
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(requests, [0x4008_5203, 0x5207]);
        }
    }

    #[test]
    fn rejects_invalid_lengths_before_ioctl() {
        for bytes in [&[][..], &[0; MAX_SEED_LEN + 1][..]] {
            assert_eq!(
                seed_with(bytes, |_| panic!("invalid seed reached ioctl")).unwrap_err(),
                "entropy seed must contain 1 to 4096 bytes"
            );
        }
    }

    #[test]
    fn add_entropy_error_stops_before_reseed() {
        let error = seed_with(&[1], |operation| match operation {
            RandomIoctl::AddEntropy(_) => Err(io::Error::from_raw_os_error(libc::EPERM)),
            RandomIoctl::ReseedCrng => panic!("reseed attempted after RNDADDENTROPY failed"),
        })
        .unwrap_err();
        let eperm = io::Error::from_raw_os_error(libc::EPERM);
        assert_eq!(error, format!("/dev/urandom RNDADDENTROPY: {eperm}"));
    }

    #[test]
    fn reseed_error_fails_seeding() {
        let error = seed_with(&[1], |operation| match operation {
            RandomIoctl::AddEntropy(_) => Ok(()),
            RandomIoctl::ReseedCrng => Err(io::Error::from_raw_os_error(libc::ENODATA)),
        })
        .unwrap_err();
        let enodata = io::Error::from_raw_os_error(libc::ENODATA);
        assert_eq!(error, format!("/dev/urandom RNDRESEEDCRNG: {enodata}"));
    }
}
