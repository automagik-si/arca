//! The real [`Volumes`]: `rbd` as the Ceph client [`CEPH_ID`], the kernel's mapping list, `/dev` and `/proc`, and the
//! kernel's device events.

use std::fmt::Display;
use std::fs;
use std::io::Write as _;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;

use super::names::parse_uevent;
use super::{
    CEPH_ID, Drained, ImageInfo, LOCK_WAIT, Pin, RBD_DEVICES, RBD_REMOVE, RBD_WAIT, Refusal,
    TOKEN_OPTION, UEVENT_BUFFER, Volumes, WS_POOL, Watch,
};

const OUTPUT_MAX: usize = 64 * 1024;

/// What a path is, following links: the device number of a block device, `None` for anything else. The holder scan
/// asks this of every open file it finds; [`block_of`] is the host's answer.
pub type BlockOf = fn(&Path) -> std::io::Result<Option<u64>>;

/// The host's answer for [`BlockOf`]: the file's own metadata.
pub fn block_of(path: &Path) -> std::io::Result<Option<u64>> {
    let meta = fs::metadata(path)?;
    Ok(meta.file_type().is_block_device().then(|| meta.rdev()))
}

/// The real [`Volumes`].
pub struct RbdTool {
    pub program: PathBuf,
    pub devices: PathBuf,
    pub blocks: PathBuf,
    pub dev: PathBuf,
    pub proc: PathBuf,
    pub remove: PathBuf,
    /// What an open file is, for the holder scan.
    pub block_of: BlockOf,
}

/// A memory file: a child's output goes there, so no pipe fills while it runs.
fn memory() -> Result<fs::File, String> {
    rustix::fs::memfd_create("rbd", rustix::fs::MemfdFlags::CLOEXEC)
        .map(fs::File::from)
        .map_err(|error| format!("a memory file: {error}"))
}

/// The first [`OUTPUT_MAX`] bytes of `file`.
fn read_back(file: &fs::File) -> String {
    let mut buffer = vec![0; OUTPUT_MAX];
    let read = file.read_at(&mut buffer, 0).unwrap_or(0);
    String::from_utf8_lossy(&buffer[..read]).into_owned()
}

/// The device number in sysfs folder `devices`/`id`.
fn device_of(devices: &Path, id: u32) -> Result<u64, String> {
    let number = |file: &str| -> Result<u32, String> {
        let path = devices.join(id.to_string()).join(file);
        fs::read_to_string(&path)
            .map_err(|error| format!("{}: {error}", path.display()))?
            .trim()
            .parse()
            .map_err(|_| format!("{}: not a number", path.display()))
    };
    Ok(rustix::fs::makedev(number("major")?, number("minor")?))
}

/// The disk sequence number the kernel gives for an open block device (`BLKGETDISKSEQ`). The crate's one unsafe call.
#[allow(unsafe_code)]
fn handle_diskseq(handle: &OwnedFd) -> Result<u64, String> {
    const BLKGETDISKSEQ: rustix::ioctl::Opcode = rustix::ioctl::opcode::read::<u64>(0x12, 128);
    // SAFETY: BLKGETDISKSEQ is `_IOR(0x12, 128, __u64)`: the kernel writes one u64, which is what this getter
    // reserves and returns; the handle is open for the whole call.
    unsafe { rustix::ioctl::ioctl(handle, rustix::ioctl::Getter::<BLKGETDISKSEQ, u64>::new()) }
        .map_err(|error| format!("its disk sequence number: {error}"))
}

/// The processes under `proc`, this one aside, that hold block device `device` open: each `<pid>/fd/<n>` that
/// `block_of` says is that device. A process or file that goes away while it is read is skipped; any other failure to
/// read is an error, never "no holder".
pub fn scan_processes(proc: &Path, device: u64, block_of: BlockOf) -> Result<Vec<u32>, String> {
    let me = std::process::id();
    let gone = |error: &std::io::Error| {
        error.kind() == std::io::ErrorKind::NotFound
            || error.raw_os_error() == Some(Errno::SRCH.raw_os_error())
    };
    let failed = |path: &Path, error: std::io::Error| format!("{}: {error}", path.display());
    let mut held = Vec::new();
    for process in fs::read_dir(proc).map_err(|error| failed(proc, error))? {
        let process = process.map_err(|error| failed(proc, error))?;
        let Some(pid) = process
            .file_name()
            .to_str()
            .and_then(|pid| pid.parse::<u32>().ok())
        else {
            continue;
        };
        let fds = process.path().join("fd");
        let files = match fs::read_dir(&fds) {
            Ok(files) => files,
            Err(error) if gone(&error) => continue,
            Err(error) => return Err(failed(&fds, error)),
        };
        for file in files {
            let path = match file {
                Ok(file) => file.path(),
                Err(error) if gone(&error) => break,
                Err(error) => return Err(failed(&fds, error)),
            };
            match block_of(&path) {
                Ok(Some(rdev)) if rdev == device => {
                    if pid != me {
                        held.push(pid);
                    }
                    break;
                }
                Ok(_) => {}
                Err(error) if gone(&error) => {}
                Err(error) => return Err(failed(&path, error)),
            }
        }
    }
    held.sort_unstable();
    Ok(held)
}

impl RbdTool {
    pub fn host() -> Self {
        Self {
            program: PathBuf::from("rbd"),
            devices: PathBuf::from(RBD_DEVICES),
            blocks: PathBuf::from(super::BLOCKS),
            dev: PathBuf::from("/dev"),
            proc: PathBuf::from("/proc"),
            remove: PathBuf::from(RBD_REMOVE),
            block_of,
        }
    }

    /// Runs `rbd --id incus <args>` with `stdin` and `stdout` for at most [`RBD_WAIT`]; its errors go to a memory file.
    /// A child past the wait is killed and reaped before this returns. Its errors name the subcommand alone, never its
    /// options (a map's carry its token).
    fn run(&self, args: &[&str], stdin: Stdio, stdout: Stdio) -> Result<(), String> {
        let words: Vec<&str> = args
            .iter()
            .take_while(|word| !word.starts_with('-'))
            .copied()
            .collect();
        let what = format!("rbd {}", words.join(" "));
        let errors = memory()?;
        let mut child = std::process::Command::new(&self.program)
            .args(["--id", CEPH_ID])
            .args(args)
            .stdin(stdin)
            .stdout(stdout)
            .stderr(
                errors
                    .try_clone()
                    .map_err(|error| format!("{what}: {error}"))?,
            )
            .spawn()
            .map_err(|error| format!("{}: {error}", self.program.display()))?;
        let until = Instant::now() + RBD_WAIT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{what}: no answer in {} s", RBD_WAIT.as_secs()));
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{what}: {error}"));
                }
            }
        };
        if status.success() {
            Ok(())
        } else {
            Err(format!("{what} ({status}): {}", read_back(&errors).trim()))
        }
    }

    /// The processes, the helper aside, that hold mapping `id`'s block device open.
    pub fn holders(&self, id: u32) -> Result<Vec<u32>, String> {
        scan_processes(&self.proc, device_of(&self.devices, id)?, self.block_of)
    }
}

/// The kernel's device events: a netlink socket on the kernel's uevent group.
struct Uevents(OwnedFd);

impl Uevents {
    fn open() -> Result<Self, String> {
        use rustix::net::netlink::{self, SocketAddrNetlink};
        use rustix::net::{AddressFamily, SocketFlags, SocketType};
        let failed = |error: Errno| format!("the kernel's event socket: {error}");
        let socket = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            Some(netlink::KOBJECT_UEVENT),
        )
        .map_err(failed)?;
        rustix::net::sockopt::set_socket_recv_buffer_size_force(&socket, UEVENT_BUFFER)
            .or_else(|_| rustix::net::sockopt::set_socket_recv_buffer_size(&socket, UEVENT_BUFFER))
            .map_err(failed)?;
        rustix::net::bind(&socket, &SocketAddrNetlink::new(0, 1)).map_err(failed)?;
        Ok(Self(socket))
    }
}

impl Watch for Uevents {
    fn drain(&mut self) -> Result<Drained, String> {
        use rustix::net::RecvFlags;
        use rustix::net::netlink::SocketAddrNetlink;
        let mut drained = Drained::default();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            match rustix::net::recvfrom(&self.0, &mut buffer[..], RecvFlags::DONTWAIT) {
                Ok((length, _, from)) => {
                    // Only the kernel's own (port 0); a process's message on the group is not the kernel's word.
                    let kernel = from
                        .and_then(|from| SocketAddrNetlink::try_from(from).ok())
                        .is_some_and(|from| from.pid() == 0);
                    let length = length.min(buffer.len());
                    if let Some(remove) = parse_uevent(&buffer[..length]).filter(|_| kernel) {
                        drained.removes.push(remove);
                    }
                }
                Err(Errno::AGAIN) => return Ok(drained),
                Err(Errno::NOBUFS) => drained.overflow = true,
                Err(Errno::INTR) => {}
                Err(error) => return Err(format!("the kernel's event socket: {error}")),
            }
        }
    }
}

impl Volumes for RbdTool {
    fn info(&self, image: &str) -> Result<ImageInfo, String> {
        let out = memory()?;
        let copy = out.try_clone().map_err(|error| error.to_string())?;
        let spec = format!("{WS_POOL}/{image}");
        self.run(
            &["info", "--format", "json", &spec],
            Stdio::null(),
            copy.into(),
        )?;
        serde_json::from_str(&read_back(&out)).map_err(|error| format!("rbd info {spec}: {error}"))
    }

    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String> {
        let spec = format!("{WS_POOL}/{image}");
        let args = ["feature", "enable", &spec, "exclusive-lock"];
        self.run(&args, Stdio::null(), memory()?.into())
    }

    /// The map's standard input is the host lock: it is held until this `rbd` ends, whatever happens to the helper.
    /// Its output goes to a memory file nobody reads: the device it names may be another mapper's.
    fn map(&self, image: &str, token: &str, lock: BorrowedFd<'_>) -> Result<(), String> {
        let lock = lock
            .try_clone_to_owned()
            .map_err(|error| format!("the host lock: {error}"))?;
        let spec = format!("{WS_POOL}/{image}");
        let options = format!("lock_timeout={LOCK_WAIT},{TOKEN_OPTION}{token}");
        let args = ["device", "map", "--exclusive", "-o", &options, &spec];
        self.run(&args, Stdio::from(lock), memory()?.into())
    }

    fn pin(&self, id: u32) -> Result<Pin, String> {
        let path = self.dev.join(format!("rbd{id}"));
        let failed = |why: &dyn Display| format!("{}: {why}", path.display());
        // Never waits: whatever is at the path, a pipe included, is opened at once and refused below unless it is
        // the mapping's block device.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let handle =
            rustix::fs::open(&path, flags, Mode::empty()).map_err(|error| failed(&error))?;
        let stat = rustix::fs::fstat(&handle).map_err(|error| failed(&error))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::BlockDevice
            || stat.st_rdev != device_of(&self.devices, id)?
        {
            return Err(failed(&"not the block device of that mapping"));
        }
        let diskseq = handle_diskseq(&handle).map_err(|why| failed(&why))?;
        Ok(Pin { handle, diskseq })
    }

    fn watch(&self) -> Result<Box<dyn Watch + '_>, String> {
        Ok(Box::new(Uevents::open()?))
    }

    /// Writes the number alone to the kernel's remove file: never `force`, never a path another process resolves.
    fn remove(&self, id: u32) -> Result<(), Refusal> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&self.remove)
            .map_err(|error| Refusal::Failed(format!("{}: {error}", self.remove.display())))?;
        file.write_all(id.to_string().as_bytes()).map_err(|error| {
            match error.raw_os_error().map(Errno::from_raw_os_error) {
                Some(Errno::BUSY) => Refusal::Busy,
                Some(Errno::NOENT) => Refusal::Gone,
                Some(Errno::INPROGRESS) => Refusal::InProgress,
                _ => Refusal::Failed(format!("{}: {error}", self.remove.display())),
            }
        })
    }

    fn busy_report(&self, id: u32) -> String {
        let mut report = Vec::new();
        match self.holders(id) {
            Ok(pids) if pids.is_empty() => report.push("no process seen holding it".to_string()),
            Ok(pids) => report.push(format!("held open by pids {pids:?}")),
            Err(why) => report.push(format!("the process scan failed ({why})")),
        }
        let holders = self.blocks.join(format!("rbd{id}")).join("holders");
        match fs::read_dir(&holders) {
            Ok(entries) => {
                let names: Vec<String> = entries
                    .flatten()
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect();
                if !names.is_empty() {
                    report.push(format!("held by devices {names:?}"));
                }
            }
            Err(why) => report.push(format!("{}: {why}", holders.display())),
        }
        if let Ok(device) = device_of(&self.devices, id) {
            let number = format!(
                "{}:{}",
                rustix::fs::major(device),
                rustix::fs::minor(device)
            );
            let mounts = fs::read_to_string(self.proc.join("self/mountinfo")).unwrap_or_default();
            let mounted: Vec<&str> = mounts
                .lines()
                .filter(|line| line.split_whitespace().nth(2) == Some(number.as_str()))
                .filter_map(|line| line.split_whitespace().nth(4))
                .collect();
            if !mounted.is_empty() {
                report.push(format!("mounted at {mounted:?}"));
            }
        }
        format!(
            "{} (may be incomplete: a mount in another namespace is not seen)",
            report.join("; ")
        )
    }
}
