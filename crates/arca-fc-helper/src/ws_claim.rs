//! A workspace's data volume on this host: the helper's claim on its krbd mapping. Six commands: `ws-map`,
//! `ws-unmap`, `ws-sweep`, `ws-release`, `ws-state` and `ws-forget`.
//!
//! A workspace volume is the RBD image `custom_arcak-t-<tenant>_ws-<svc>.block` in pool `incus` ([`image_ok`]). The
//! helper is the only mapper of these images on the host. It maps one with krbd `--exclusive` after enabling the
//! image's exclusive lock, so no other Ceph client writes it while it is mapped. Every command holds one host lock
//! throughout (`ws-state` once the state folder is there); the map's own `rbd` keeps that lock until it ends, even past
//! the helper.
//!
//! **One mapping lifetime** is named by three kernel values and one of the helper's. Each map attempt draws a fresh
//! 128-bit map token T and passes it to the kernel as the map option `crush_location=arcaws:<T>`; the kernel keeps the
//! option string of a mapping (`config_info`) from before the disk appears until the mapping is freed, and a map
//! without the option has none, so only the map that holds T made a mapping holding T. The mapping's number N says
//! where to act (the kernel reuses it at once); its disk sequence number D, never repeated in a boot, says which
//! lifetime is at N. The helper never takes N from `rbd`'s output: it finds the one mapping holding T.
//!
//! **The claim**, `<svc>.json` in the helper's own folder ([`Claim`]), is published (a new file, fsynced, renamed, the
//! folder fsynced) before the map with T and no mapping (pending), then with the proven lifetime (bound), then with a
//! `removing` mark right before a removal. A claim that cannot be read refuses every command of its workspace.
//!
//! **Fences.** What the helper cannot prove is recorded in the claim as one of three fences, each with a fresh 128-bit
//! fence token: `in_use` (the kernel refused the removal because the device is open: `ws-unmap` retries), `crash_orphan`
//! (a mapping holding T that no bound claim names, or a removal whose end was not seen: only `ws-release` with the
//! claim's boot, generation and fence token repairs it, once the caller knows no guest uses it) and `hard_anomaly` (a
//! mapping of the workspace image that is not the claim's, or anything else that contradicts the claim: every command
//! refuses, and only `ws-forget` with the fence token, once the image is unmapped, withdraws it).
//!
//! **One complete, fresh inventory** of the host's mappings governs every withdrawal, every removal's success, every
//! crash repair and every change of boot: a visible mapping of the workspace image that does not hold the claim's T is
//! a `hard_anomaly`, never withdrawn and never answered as absent; an inventory that cannot be read whole proves
//! nothing. The helper never chooses a mapping of another image to act on, at whatever number; the one the kernel can
//! still hand it is below.
//!
//! **Removal** is the kernel's plain removal by number, never `force`: the kernel refuses it while anything holds the
//! device open (a process, a mount in any namespace, a device-mapper holder, the helper's own handle) and from then on
//! refuses new opens. The helper checks the one mapping right before, with the device held open, closes it, writes N,
//! and then needs the mapping gone and the kernel's own `remove` event for that lifetime.
//!
//! **What the kernel leaves open.** The removal names a number, not a lifetime. If, in the microseconds between the
//! helper closing its handle and writing N, another root process removes the helper's idle mapping and completes a
//! whole new map that the kernel numbers N, the kernel removes that one instead, if it is idle (an open one refuses).
//! It may be another image's, another tenant's. The helper cannot undo it; it sees it only through the kernel's events
//! (another lifetime's `remove` at N is a `hard_anomaly`), and the kernel may drop events before they are sent, so it
//! may not see it at all. A removal whose end is not seen (a crash, lost events) is kept as a `crash_orphan` with the
//! alert that the idle mapping removed at N may not have been the workspace's own.

use std::ffi::OsStr;
use std::fmt::Display;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// The helper's workspace state, a folder of root's alone; its claims are in [`CLAIMS`] in it.
pub const WS_STATE: &str = "/var/lib/arca-ws";
/// In [`WS_STATE`]: the claims' folder.
pub const CLAIMS: &str = "run";
/// In [`WS_STATE`]: the lock every command holds throughout.
pub const WS_LOCK: &str = "ws.lock";
/// Where the kernel lists its krbd mappings, by number.
pub const RBD_DEVICES: &str = "/sys/bus/rbd/devices";
/// Where the kernel removes a krbd mapping by its number.
pub const RBD_REMOVE: &str = "/sys/bus/rbd/remove_single_major";
/// Where the kernel lists its disks by name, each with its disk sequence number (`diskseq`) and `ro`.
pub const BLOCKS: &str = "/sys/block";
/// This boot's id.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
/// The Ceph pool a workspace volume is in, and the Ceph client the helper maps as.
pub const WS_POOL: &str = "incus";
pub const CEPH_ID: &str = "incus";
/// The longest one `rbd` run may take.
pub const RBD_WAIT: Duration = Duration::from_secs(120);
/// The longest, in seconds, the kernel waits in a map for the image's exclusive lock (Ceph breaks a dead client's lock
/// first): below [`RBD_WAIT`], and the bound on a map that outlives its helper while it keeps the host lock.
pub const LOCK_WAIT: u32 = 100;
/// The map option that carries a map token: the kernel keeps it in the mapping's `config_info` and uses a CRUSH
/// location only for reads from a replica, which a krbd map never asks for unless told to.
pub const TOKEN_OPTION: &str = "crush_location=arcaws:";
/// The kernel event socket's receive buffer.
pub const UEVENT_BUFFER: usize = 8 << 20;
/// The largest claim or lock file the helper reads.
const STATE_MAX: usize = 4096;
const OUTPUT_MAX: usize = 64 * 1024;

fn lower_hex(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A workspace's id as the helper takes it: 32 lowercase hex digits.
pub fn svc_ok(svc: &str) -> Result<String, String> {
    if svc.len() == 32 && lower_hex(svc) {
        Ok(svc.to_string())
    } else {
        Err(format!("{svc:?} is not a workspace id"))
    }
}

/// A fence token as the helper takes it: 32 lowercase hex digits.
pub fn token_ok(token: &str) -> Result<String, String> {
    if token.len() == 32 && lower_hex(token) {
        Ok(token.to_string())
    } else {
        Err("that is not a fence token".to_string())
    }
}

/// The image of workspace `svc`'s volume, `custom_arcak-t-<tenant>_ws-<svc>.block` with a tenant id of 8 characters of
/// lowercase base32, and nothing else: no other image of the pool can be named.
pub fn image_ok(svc: &str, image: &str) -> Result<String, String> {
    let tenant = image
        .strip_prefix("custom_arcak-t-")
        .and_then(|rest| rest.strip_suffix(&format!("_ws-{svc}.block")));
    let tenant_ok = tenant.is_some_and(|id| {
        id.len() == 8
            && id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
    });
    if tenant_ok && svc_ok(svc).is_ok() {
        Ok(image.to_string())
    } else {
        Err(format!("{image:?} is not workspace {svc}'s volume image"))
    }
}

/// 128 random bits as 32 hex digits: a map token or a fence token.
fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    let filled = rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())
        .map_err(|error| format!("the random source: {error}"))?;
    if filled != bytes.len() {
        return Err("the random source gave too few bytes".to_string());
    }
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What `rbd info` says of an image.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ImageInfo {
    pub id: String,
    pub features: Vec<String>,
}

/// An open handle on a mapping's block device and the disk sequence number the kernel gives for that handle. The
/// kernel refuses a plain removal of an open rbd device and keeps its number taken until the last handle is closed, so
/// while a pin is held its number names that one lifetime and no later one.
pub struct Pin {
    pub handle: OwnedFd,
    pub diskseq: u64,
}

/// Why the kernel did not remove a mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `EBUSY`: something holds the device open.
    Busy,
    /// `ENOENT`: no mapping has that number any more.
    Gone,
    /// `EINPROGRESS`: a removal of it is already under way.
    InProgress,
    /// Anything else, with what it was.
    Failed(String),
}

/// The kernel's block disk `remove` events seen since a [`Watch`] began: each the mapping number and the disk sequence
/// number it carried (none when it carried none), and whether the socket lost events (`ENOBUFS`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drained {
    pub removes: Vec<(u32, Option<u64>)>,
    pub overflow: bool,
}

/// A listener on the kernel's device events, opened before a removal.
pub trait Watch {
    /// Every event queued so far: everything the kernel sent before this call is in the queue.
    fn drain(&mut self) -> Result<Drained, String>;
}

/// The host's RBD steps: [`RbdTool`] is the real one; the tests give a fake one.
pub trait Volumes: Sync {
    fn info(&self, image: &str) -> Result<ImageInfo, String>;
    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String>;
    /// Maps `incus/<image>` exclusively with map token `token`. The map keeps `lock`, the host lock, until it ends.
    /// What `rbd` prints is not used.
    fn map(&self, image: &str, token: &str, lock: BorrowedFd<'_>) -> Result<(), String>;
    /// Opens mapping `id`'s block device; refused unless the handle is that mapping's device.
    fn pin(&self, id: u32) -> Result<Pin, String>;
    /// Starts listening to the kernel's block disk events.
    fn watch(&self) -> Result<Box<dyn Watch + '_>, String>;
    /// Asks the kernel to remove mapping `id` (no `force`).
    fn remove(&self, id: u32) -> Result<(), Refusal>;
    /// Who seems to hold mapping `id`'s device: advice for a person, never a decision.
    fn busy_report(&self, id: u32) -> String;
    /// Syncs the claims' folder after a claim file is renamed into it.
    fn sync_claims(&self, claims: BorrowedFd<'_>) -> Result<(), String> {
        rustix::fs::fsync(claims).map_err(|error| error.to_string())
    }
}

/// The real [`Volumes`]: `rbd` as the Ceph client [`CEPH_ID`], the kernel's mapping list, `/dev` and `/proc`.
pub struct RbdTool {
    pub program: PathBuf,
    pub devices: PathBuf,
    pub blocks: PathBuf,
    pub dev: PathBuf,
    pub proc: PathBuf,
    pub remove: PathBuf,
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
fn device_of(devices: &Path, id: u32) -> Result<rustix::fs::Dev, String> {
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

/// The disk sequence number the kernel gives for an open block device (`BLKGETDISKSEQ`).
#[allow(unsafe_code)]
fn handle_diskseq(handle: &OwnedFd) -> Result<u64, String> {
    const BLKGETDISKSEQ: rustix::ioctl::Opcode = rustix::ioctl::opcode::read::<u64>(0x12, 128);
    // SAFETY: BLKGETDISKSEQ is `_IOR(0x12, 128, __u64)`: the kernel writes one u64, which is what this getter
    // reserves and returns; the handle is open for the whole call.
    unsafe { rustix::ioctl::ioctl(handle, rustix::ioctl::Getter::<BLKGETDISKSEQ, u64>::new()) }
        .map_err(|error| format!("its disk sequence number: {error}"))
}

/// Who holds a block device open: the processes, from `/proc/<pid>/fd`.
fn scan_processes(proc: &Path, device: rustix::fs::Dev) -> Result<Vec<u32>, String> {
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
            match fs::metadata(&path) {
                Ok(meta) if meta.file_type().is_block_device() && meta.rdev() == device => {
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
    Ok(held)
}

impl RbdTool {
    pub fn host() -> Self {
        Self {
            program: PathBuf::from("rbd"),
            devices: PathBuf::from(RBD_DEVICES),
            blocks: PathBuf::from(BLOCKS),
            dev: PathBuf::from("/dev"),
            proc: PathBuf::from("/proc"),
            remove: PathBuf::from(RBD_REMOVE),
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
        scan_processes(&self.proc, device_of(&self.devices, id)?)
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

/// One kernel event, if it is a block disk `rbd<N>`'s `remove`: its number and disk sequence number.
pub fn parse_uevent(message: &[u8]) -> Option<(u32, Option<u64>)> {
    let fields = message.split(|byte| *byte == 0).skip(1);
    let (mut action, mut subsystem, mut devtype, mut name, mut diskseq) =
        (None, None, None, None, None);
    for field in fields {
        let Ok(field) = std::str::from_utf8(field) else {
            continue;
        };
        match field.split_once('=') {
            Some(("ACTION", value)) => action = Some(value),
            Some(("SUBSYSTEM", value)) => subsystem = Some(value),
            Some(("DEVTYPE", value)) => devtype = Some(value),
            Some(("DEVNAME", value)) => name = Some(value),
            Some(("DISKSEQ", value)) => diskseq = Some(value),
            _ => {}
        }
    }
    let number = name?
        .strip_prefix("rbd")
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))?
        .parse()
        .ok()?;
    if action? != "remove" || subsystem? != "block" || devtype? != "disk" {
        return None;
    }
    Some((number, diskseq.and_then(|diskseq| diskseq.parse().ok())))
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

/// Where the state, the mappings and the boot id are, and who does the RBD steps.
pub struct WsHost<'a> {
    /// The folder the state folder's walk starts from, `/` on a host: it and every folder below it are checked.
    pub root: PathBuf,
    pub state: PathBuf,
    pub devices: PathBuf,
    pub blocks: PathBuf,
    pub boot: PathBuf,
    pub volumes: &'a dyn Volumes,
}

impl<'a> WsHost<'a> {
    pub fn new(volumes: &'a dyn Volumes) -> Self {
        Self {
            root: PathBuf::from("/"),
            state: PathBuf::from(WS_STATE),
            devices: PathBuf::from(RBD_DEVICES),
            blocks: PathBuf::from(BLOCKS),
            boot: PathBuf::from(BOOT_ID),
            volumes,
        }
    }
}

/// The claims' folder, opened, and the host lock, held until this is dropped (none for a reader when there is no lock
/// file yet); and who syncs the folder.
struct State<'a> {
    claims: OwnedFd,
    lock: Option<OwnedFd>,
    volumes: &'a dyn Volumes,
}

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const CREATE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Folder `name` in `parent`, opened without following a link at it or anywhere (`openat2` where the kernel has it).
fn open_folder(parent: &OwnedFd, name: &OsStr) -> Result<OwnedFd, Errno> {
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    match rustix::fs::openat2(parent, name, DIRECTORY, Mode::empty(), resolve) {
        Err(Errno::NOSYS) => rustix::fs::openat(parent, name, DIRECTORY, Mode::empty()),
        other => other,
    }
}

/// A folder above the state folder: root's (or the helper's own user's) and closed to writes by others, a root-owned
/// sticky folder such as `/tmp` aside.
fn above_ok(stat: &rustix::fs::Stat) -> bool {
    let sticky = stat.st_mode & 0o1000 != 0 && stat.st_uid == 0;
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && (stat.st_uid == 0 || stat.st_uid == me())
        && (stat.st_mode & 0o022 == 0 || sticky)
}

/// The state folder or the claims' folder: the helper's own and closed to everyone else.
fn own_ok(stat: &rustix::fs::Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && stat.st_uid == me()
        && stat.st_mode & 0o077 == 0
}

/// A claim, lock or stage file: a plain file of the helper's own, closed to others, with one name, and small.
fn file_ok(stat: &rustix::fs::Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && stat.st_uid == me()
        && stat.st_mode & 0o077 == 0
        && stat.st_nlink == 1
        && usize::try_from(stat.st_size).is_ok_and(|size| size <= STATE_MAX)
}

/// The helper's own folder `name` in `parent`: made 0700 when missing and `create` (its parent then synced), opened
/// without following a link, and refused unless it is the helper's own and closed to others. Never chmodded.
fn own_folder(
    parent: &OwnedFd,
    name: &OsStr,
    path: &Path,
    create: bool,
) -> Result<Option<OwnedFd>, String> {
    let failed = |why: &dyn Display| format!("{}: {why}", path.display());
    let folder = match open_folder(parent, name) {
        Ok(folder) => folder,
        Err(Errno::NOENT) if create => {
            match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(failed(&error)),
            }
            rustix::fs::fsync(parent).map_err(|error| failed(&error))?;
            open_folder(parent, name).map_err(|error| failed(&error))?
        }
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(failed(&error)),
    };
    let stat = rustix::fs::fstat(&folder).map_err(|error| failed(&error))?;
    if !own_ok(&stat) {
        return Err(failed(
            &"not a folder of the helper's own, closed to others: refused, nothing changed",
        ));
    }
    Ok(Some(folder))
}

/// The host lock file in `state`, made when missing and `create`, checked before it is locked, then locked.
fn host_lock(state: &OwnedFd, path: &Path, create: bool) -> Result<Option<OwnedFd>, String> {
    let failed = |why: &dyn Display| format!("{}: {why}", path.display());
    let lock = match rustix::fs::openat(state, WS_LOCK, READ, Mode::empty()) {
        Ok(lock) => lock,
        Err(Errno::NOENT) if create => {
            match rustix::fs::openat(state, WS_LOCK, CREATE, Mode::from_raw_mode(0o600)) {
                Ok(_) | Err(Errno::EXIST) => {}
                Err(error) => return Err(failed(&error)),
            }
            rustix::fs::fsync(state).map_err(|error| failed(&error))?;
            rustix::fs::openat(state, WS_LOCK, READ, Mode::empty())
                .map_err(|error| failed(&error))?
        }
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(failed(&error)),
    };
    let stat = rustix::fs::fstat(&lock).map_err(|error| failed(&error))?;
    if !file_ok(&stat) {
        return Err(failed(&"not a plain file of the helper's own: refused"));
    }
    rustix::fs::flock(&lock, FlockOperation::LockExclusive).map_err(|error| failed(&error))?;
    Ok(Some(lock))
}

impl WsHost<'_> {
    /// Walks to the claims' folder one folder at a time from [`WsHost::root`], each opened without following a link
    /// and checked before anything is made or changed in it; makes only a missing state or claims folder (when
    /// `create`), syncs the state folder's parent, the state folder and the claims' folder, and takes the host lock.
    /// A reader (`create` false) makes, syncs and locks nothing it does not find: no state folder is no claim.
    fn state(&self, create: bool) -> Result<Option<State<'_>>, String> {
        let below = self.state.strip_prefix(&self.root).map_err(|_| {
            format!(
                "{} is not below {}",
                self.state.display(),
                self.root.display()
            )
        })?;
        let mut names = Vec::new();
        for part in below.components() {
            match part {
                Component::Normal(name) => names.push(name),
                _ => return Err(format!("{}: not a plain path", self.state.display())),
            }
        }
        let Some((last, above)) = names.split_last() else {
            return Err(format!("{}: no state folder", self.state.display()));
        };
        let mut path = self.root.clone();
        let mut folder = rustix::fs::open(&self.root, DIRECTORY, Mode::empty())
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let check_above = |folder: &OwnedFd, path: &Path| -> Result<(), String> {
            let stat = rustix::fs::fstat(folder)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            if above_ok(&stat) {
                Ok(())
            } else {
                Err(format!(
                    "{}: others may write it, or it is nobody's the helper trusts: refused, nothing changed",
                    path.display()
                ))
            }
        };
        check_above(&folder, &path)?;
        for name in above {
            path.push(name);
            folder = open_folder(&folder, name)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            check_above(&folder, &path)?;
        }
        let parent = folder;
        let Some(state) = own_folder(&parent, last, &self.state, create)? else {
            return Ok(None);
        };
        let claims_path = self.state.join(CLAIMS);
        let Some(claims) = own_folder(&state, OsStr::new(CLAIMS), &claims_path, create)? else {
            return Ok(None);
        };
        if create {
            for (folder, path) in [
                (&parent, path.as_path()),
                (&state, self.state.as_path()),
                (&claims, claims_path.as_path()),
            ] {
                rustix::fs::fsync(folder)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
            }
        }
        let lock = host_lock(&state, &self.state.join(WS_LOCK), create)?;
        Ok(Some(State {
            claims,
            lock,
            volumes: self.volumes,
        }))
    }

    /// The state for a command that may change it: always there, locked.
    fn writable(&self) -> Result<State<'_>, String> {
        self.state(true)?
            .ok_or_else(|| format!("{}: not made", self.state.display()))
    }
}

/// This boot's id, as the kernel names it.
fn boot_ok(boot: &str) -> bool {
    !boot.is_empty()
        && boot.len() <= 64
        && boot
            .bytes()
            .all(|byte| byte == b'-' || byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn boot(host: &WsHost<'_>) -> Result<String, String> {
    let text = fs::read_to_string(&host.boot)
        .map_err(|error| format!("{}: {error}", host.boot.display()))?;
    let boot = text.trim();
    if boot_ok(boot) {
        Ok(boot.to_string())
    } else {
        Err(format!(
            "{}: {boot:?} is not a boot id",
            host.boot.display()
        ))
    }
}

/// One mapping lifetime: its number and its disk sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lifetime {
    pub device: u32,
    pub diskseq: u64,
}

/// The three fences ([module docs](self)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FenceKind {
    InUse,
    CrashOrphan,
    HardAnomaly,
}

impl FenceKind {
    fn name(self) -> &'static str {
        match self {
            Self::InUse => "in_use",
            Self::CrashOrphan => "crash_orphan",
            Self::HardAnomaly => "hard_anomaly",
        }
    }
}

/// What the helper could not prove, recorded in the claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fence {
    pub kind: FenceKind,
    /// A short word for why.
    pub reason: String,
    /// The lifetime the helper saw, if any: what it is about, never proof of whose it is.
    #[serde(deserialize_with = "Option::deserialize")]
    pub seen: Option<Lifetime>,
    /// The fence's own 128 random bits: the only handle that repairs it.
    pub token: String,
    /// When it was recorded, in seconds since 1970.
    pub at: u64,
}

/// A workspace's claim on its volume, `<svc>.json` in the claims' folder. Every key is in the file, `null` when
/// empty, and no other; it holds the map token, which never leaves the helper.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Claim {
    pub svc: String,
    pub generation: u64,
    pub image: String,
    pub image_id: String,
    /// The boot the claim was made in.
    pub boot: String,
    /// The map token of the claim's map.
    pub map_token: String,
    /// The proven, bound lifetime: number and disk sequence number, both or neither.
    #[serde(deserialize_with = "Option::deserialize")]
    pub device: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub diskseq: Option<u64>,
    /// Set right before a removal is written: the lifetime being removed.
    #[serde(deserialize_with = "Option::deserialize")]
    pub removing: Option<Lifetime>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub fence: Option<Fence>,
}

impl Claim {
    fn bound(&self) -> Option<Lifetime> {
        Some(Lifetime {
            device: self.device?,
            diskseq: self.diskseq?,
        })
    }

    fn kind(&self) -> Option<FenceKind> {
        self.fence.as_ref().map(|fence| fence.kind)
    }

    /// The claim's rules beyond its shape: an `in_use` fence keeps its bound lifetime, the others name none; a
    /// `crash_orphan` saw one; a removal mark is the bound lifetime's, or a crash orphan's seen one.
    fn coherent(&self) -> bool {
        let bound = self.bound();
        let fence_ok = self.fence.as_ref().is_none_or(|fence| {
            token_ok(&fence.token).is_ok()
                && !fence.reason.is_empty()
                && fence.reason.len() <= 64
                && fence
                    .reason
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                && match fence.kind {
                    FenceKind::InUse => bound.is_some(),
                    FenceKind::CrashOrphan => bound.is_none() && fence.seen.is_some(),
                    FenceKind::HardAnomaly => bound.is_none(),
                }
        });
        let removing_ok = self.removing.is_none_or(|removing| match &self.fence {
            None => bound == Some(removing),
            Some(fence) => fence.kind == FenceKind::CrashOrphan && fence.seen == Some(removing),
        });
        fence_ok
            && removing_ok
            && self.device.is_some() == self.diskseq.is_some()
            && lower_hex(&self.image_id)
            && boot_ok(&self.boot)
            && token_ok(&self.map_token).is_ok()
    }
}

/// A claim file that cannot be read: why, and a handle on what is there now (none when even that cannot be seen).
pub struct Unreadable {
    pub why: String,
    pub handle: Option<String>,
}

/// A handle on whatever is at `<svc>.json` now, a link or a pipe included, without following or reading more than
/// [`STATE_MAX`] bytes of a plain file: what an operator's `ws-forget` must name to remove it.
fn unreadable_handle(claims: &OwnedFd, name: &str) -> Option<String> {
    let stat = rustix::fs::statat(claims, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    let mut digest = Sha256::new();
    digest.update(b"arca-ws unreadable claim\0");
    digest.update(
        format!(
            "{} {} {} {} {} {}.{} {}.{}",
            stat.st_dev,
            stat.st_ino,
            stat.st_mode,
            stat.st_nlink,
            stat.st_size,
            stat.st_mtime,
            stat.st_mtime_nsec,
            stat.st_ctime,
            stat.st_ctime_nsec
        )
        .as_bytes(),
    );
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && let Ok(file) = rustix::fs::openat(claims, name, READ, Mode::empty())
    {
        let mut bytes = Vec::new();
        let _ = fs::File::from(file)
            .take(STATE_MAX as u64)
            .read_to_end(&mut bytes);
        digest.update(&bytes);
    }
    Some(
        digest.finalize()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

/// Workspace `svc`'s claim, if any. A file that is not a plain file of the helper's own closed to others with one name,
/// or not a complete claim of that workspace's own image, is unreadable: an error, never absent.
fn read_claim(claims: &OwnedFd, svc: &str) -> Result<Option<Claim>, Unreadable> {
    let name = format!("{svc}.json");
    let unreadable = |why: &dyn Display| Unreadable {
        why: format!(
            "the claim of workspace {svc} cannot be read ({why}): every command of it is refused until an operator \
             repairs it"
        ),
        handle: unreadable_handle(claims, &name),
    };
    let file = match rustix::fs::openat(claims, &name, READ, Mode::empty()) {
        Ok(file) => file,
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(unreadable(&error)),
    };
    let stat = rustix::fs::fstat(&file).map_err(|error| unreadable(&error))?;
    if !file_ok(&stat) {
        return Err(unreadable(
            &"not a plain file of the helper's own with one name, closed to others",
        ));
    }
    let mut text = String::new();
    fs::File::from(file)
        .take(STATE_MAX as u64)
        .read_to_string(&mut text)
        .map_err(|error| unreadable(&error))?;
    let claim: Claim = serde_json::from_str(&text).map_err(|error| unreadable(&error))?;
    if claim.svc != svc || image_ok(svc, &claim.image).is_err() || !claim.coherent() {
        return Err(unreadable(&"not a claim of this workspace's own volume"));
    }
    Ok(Some(claim))
}

/// Writes `claim` durably: a stage file made new (a stage a crash left is removed first, if it is a plain file of the
/// helper's own with one name; anything else there is refused), written, fsynced, renamed over the claim, the folder
/// fsynced.
fn publish(state: &State<'_>, claim: &Claim) -> Result<(), String> {
    publish_at(state, claim).map_err(|(_, why)| why)
}

/// [`publish`], and on failure whether the claim was renamed into place already (only the folder sync failed).
fn publish_at(state: &State<'_>, claim: &Claim) -> Result<(), (bool, String)> {
    let claims = &state.claims;
    let failed = |why: &dyn Display| {
        (
            false,
            format!("the claim of workspace {}: {why}", claim.svc),
        )
    };
    let part = format!(".{}.part", claim.svc);
    match rustix::fs::openat(claims, &part, READ, Mode::empty()) {
        Ok(stale) => {
            let stat = rustix::fs::fstat(&stale).map_err(|error| failed(&error))?;
            if !file_ok(&stat) {
                return Err(failed(
                    &"its stage file is not a plain file of the helper's own with one name: refused",
                ));
            }
            rustix::fs::unlinkat(claims, &part, AtFlags::empty())
                .map_err(|error| failed(&error))?;
        }
        Err(Errno::NOENT) => {}
        Err(error) => return Err(failed(&format!("its stage file: {error}"))),
    }
    let text = serde_json::to_vec(claim).map_err(|error| failed(&error))?;
    let file = rustix::fs::openat(claims, &part, CREATE, Mode::from_raw_mode(0o600))
        .map_err(|error| failed(&error))?;
    let mut file = fs::File::from(file);
    file.write_all(&text)
        .and_then(|()| file.sync_all())
        .map_err(|error| failed(&error))?;
    rustix::fs::renameat(claims, &part, claims, format!("{}.json", claim.svc))
        .map_err(|error| failed(&error))?;
    state
        .volumes
        .sync_claims(claims.as_fd())
        .map_err(|error| (true, failed(&error).1))
}

/// Removes workspace `svc`'s claim durably.
fn withdraw(claims: &OwnedFd, svc: &str) -> Result<(), String> {
    match rustix::fs::unlinkat(claims, format!("{svc}.json"), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(error) => return Err(format!("the claim of workspace {svc}: {error}")),
    }
    rustix::fs::fsync(claims).map_err(|error| format!("the claim of workspace {svc}: {error}"))
}

/// One krbd mapping as the kernel lists it. Its option string is kept only as the map tokens it carries; it may hold
/// a key and is never printed.
struct Mapping {
    id: u32,
    pool: String,
    namespace: String,
    image: String,
    image_id: String,
    snap: String,
    diskseq: u64,
    ro: bool,
    tokens: Vec<String>,
}

/// The map tokens in a mapping's option string (`config_info`: monitors, options, pool, image, snapshot): each exact
/// comma field `crush_location=arcaws:<token>` of the options.
pub fn map_tokens(config: &str) -> Vec<String> {
    config
        .split_whitespace()
        .nth(1)
        .map(|options| {
            options
                .split(',')
                .filter_map(|field| field.strip_prefix(TOKEN_OPTION))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

impl Mapping {
    fn holds(&self, token: &str) -> bool {
        self.tokens.iter().any(|held| held == token)
    }

    /// A mapping of workspace `svc`'s image: in the workspace pool's default namespace, named as an image of that
    /// workspace (any tenant, any snapshot, any mode) or with its image id.
    fn of_workspace(&self, svc: &str, image_id: Option<&str>) -> bool {
        self.pool == WS_POOL
            && self.namespace.is_empty()
            && (image_ok(svc, &self.image).is_ok()
                || image_id.is_some_and(|id| id == self.image_id))
    }

    /// The claim's image as a workspace maps it: that image with that id, no snapshot, writable.
    fn as_claimed(&self, claim: &Claim) -> bool {
        self.pool == WS_POOL
            && self.namespace.is_empty()
            && self.image == claim.image
            && self.image_id == claim.image_id
            && self.snap == "-"
            && !self.ro
    }

    fn lifetime(&self) -> Lifetime {
        Lifetime {
            device: self.id,
            diskseq: self.diskseq,
        }
    }
}

/// Mapping `id`, or `None` when the kernel lists it no longer. Any other failure to read it is an error.
fn read_mapping(host: &WsHost<'_>, id: u32) -> Result<Option<Mapping>, String> {
    let folder = host.devices.join(id.to_string());
    let block = host.blocks.join(format!("rbd{id}"));
    let read = |path: PathBuf| {
        fs::read_to_string(&path)
            .map(|text| text.trim_end_matches('\n').to_string())
            .map_err(|error| (error, path))
    };
    let fields = (|| {
        let namespace = match read(folder.join("pool_ns")) {
            Err((error, _)) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            other => other?,
        };
        Ok::<_, (std::io::Error, PathBuf)>((
            read(folder.join("pool"))?,
            namespace,
            read(folder.join("name"))?,
            read(folder.join("image_id"))?,
            read(folder.join("current_snap"))?,
            read(folder.join("config_info"))?,
            read(block.join("diskseq"))?,
            read(block.join("ro"))?,
        ))
    })();
    let (pool, namespace, image, image_id, snap, config, diskseq, ro) = match fields {
        Ok(fields) => fields,
        Err((error, path)) => {
            // A mapping removed while it was read is not on the host; anything else is no answer.
            return match fs::symlink_metadata(&folder) {
                Err(gone) if gone.kind() == std::io::ErrorKind::NotFound => Ok(None),
                _ => Err(format!("{}: {error}", path.display())),
            };
        }
    };
    Ok(Some(Mapping {
        id,
        pool,
        namespace,
        image,
        image_id,
        snap,
        diskseq: diskseq
            .trim()
            .parse()
            .map_err(|_| format!("rbd{id}: its disk sequence number is not a number"))?,
        ro: match ro.trim() {
            "0" => false,
            "1" => true,
            _ => return Err(format!("rbd{id}: its read-only flag is not 0 or 1")),
        },
        tokens: map_tokens(&config),
    }))
}

/// Whether the missing device list means krbd is not loaded, shown positively: krbd's bus folder (which krbd makes
/// when it loads and keeps while it is loaded) is not among the buses, the bus folder lists buses, and the block view,
/// read whole, has no `rbd<N>` disk. Anything else (krbd's bus folder there without its list, no bus folder or no
/// buses listed, a block view that cannot be read or that shows an `rbd` disk) is a view that cannot be trusted: an
/// error.
fn krbd_unloaded(host: &WsHost<'_>) -> Result<(), String> {
    let devices = &host.devices;
    let untrusted = |why: String| {
        format!(
            "{} is missing and {why}: the mappings cannot be listed",
            devices.display()
        )
    };
    let krbd = devices.parent().unwrap_or(devices);
    let buses = krbd.parent().unwrap_or(krbd);
    match fs::symlink_metadata(krbd) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => return Err(untrusted(format!("{} is there", krbd.display()))),
        Err(error) => return Err(untrusted(format!("{}: {error}", krbd.display()))),
    }
    let listed = fs::read_dir(buses)
        .and_then(|entries| entries.collect::<Result<Vec<_>, _>>())
        .map_err(|error| untrusted(format!("{}: {error}", buses.display())))?;
    if listed.is_empty() {
        return Err(untrusted(format!("{} lists no bus", buses.display())));
    }
    let blocks = &host.blocks;
    let disks = fs::read_dir(blocks)
        .and_then(|entries| entries.collect::<Result<Vec<_>, _>>())
        .map_err(|error| untrusted(format!("{}: {error}", blocks.display())))?;
    for disk in disks {
        let name = disk.file_name();
        let rbd = name
            .to_str()
            .and_then(|name| name.strip_prefix("rbd"))
            .is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
            });
        if rbd {
            return Err(untrusted(format!("{} lists {name:?}", blocks.display())));
        }
    }
    Ok(())
}

/// Every krbd mapping of the host, read whole, or an error: an inventory that cannot be read whole proves nothing.
/// No device list is no mapping only when krbd is shown not loaded ([`krbd_unloaded`]).
fn inventory(host: &WsHost<'_>) -> Result<Vec<Mapping>, String> {
    let devices = &host.devices;
    let entries = match fs::read_dir(devices) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return krbd_unloaded(host).map(|()| Vec::new());
        }
        Err(error) => return Err(format!("{}: {error}", devices.display())),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", devices.display()))?;
        let name = entry.file_name();
        let id = name
            .to_str()
            .filter(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| format!("{}: {name:?} is not a mapping's number", devices.display()))?;
        found.extend(read_mapping(host, id)?);
    }
    found.sort_by_key(|mapping| mapping.id);
    Ok(found)
}

/// The mappings that hold the claim's map token, and the other mappings of its workspace image.
fn split<'m>(found: &'m [Mapping], claim: &Claim) -> (Vec<&'m Mapping>, Vec<&'m Mapping>) {
    let tagged = found
        .iter()
        .filter(|mapping| mapping.holds(&claim.map_token))
        .collect();
    let others = found
        .iter()
        .filter(|mapping| {
            !mapping.holds(&claim.map_token)
                && mapping.of_workspace(&claim.svc, Some(&claim.image_id))
        })
        .collect();
    (tagged, others)
}

/// Whether `life` is the claim's mapping and the image's only one: the map token at exactly that lifetime, the claim's
/// image as a workspace maps it, nothing else of the workspace image. Otherwise the reason.
fn sole(found: &[Mapping], claim: &Claim, life: Lifetime) -> Result<(), &'static str> {
    let (tagged, others) = split(found, claim);
    match tagged.as_slice() {
        [] => Err("token_missing"),
        [_, _, ..] => Err("token_twice"),
        [mine] if mine.lifetime() != life => Err("wrong_lifetime"),
        [mine] if !mine.as_claimed(claim) => Err("bad_attributes"),
        [_] if !others.is_empty() => Err("extra_mapping"),
        [_] => Ok(()),
    }
}

fn device(life: Lifetime) -> String {
    format!("/dev/rbd{} (disk {})", life.device, life.diskseq)
}

/// Records a fence on `claim` (a fresh fence token; only an `in_use` fence keeps the bound lifetime) and answers the
/// refusal: `why`, the fence, and whether it could be recorded.
fn fence(
    state: &State<'_>,
    claim: &mut Claim,
    kind: FenceKind,
    reason: &str,
    seen: Option<Lifetime>,
    why: &str,
) -> String {
    let token = match random_token() {
        Ok(token) => token,
        Err(error) => {
            return format!(
                "workspace {}: {why}: a {} fence could not be recorded ({error}); nothing was unmapped",
                claim.svc,
                kind.name()
            );
        }
    };
    claim.fence = Some(Fence {
        kind,
        reason: reason.to_string(),
        seen,
        token,
        at: now_secs(),
    });
    if kind != FenceKind::InUse {
        claim.device = None;
        claim.diskseq = None;
    }
    claim.removing = None;
    let recorded = match publish(state, claim) {
        Ok(()) => String::new(),
        Err(error) => format!("; the fence could not be recorded ({error})"),
    };
    format!(
        "workspace {}: {why}: fenced {} ({reason}){recorded}",
        claim.svc,
        kind.name()
    )
}

fn hard_refusal(claim: &Claim) -> Option<String> {
    claim
        .fence
        .as_ref()
        .filter(|fence| fence.kind == FenceKind::HardAnomaly)
        .map(|fence| {
            format!(
                "workspace {} is fenced hard_anomaly ({}): every command is refused until an operator forgets it",
                claim.svc, fence.reason
            )
        })
}

/// A claim from another boot, whatever its state but `hard_anomaly`: no mapping of that boot is left, so it is
/// withdrawn when the workspace image is unmapped now; a mapping of it now is not the claim's and fences it
/// `hard_anomaly`. A claim whose removal was cut short is withdrawn with the alert its removal never gave, which the
/// answer carries ([`cut_short_before_reboot`] keeps every other command from withdrawing it).
fn other_boot(
    host: &WsHost<'_>,
    state: &State<'_>,
    claim: &mut Claim,
) -> Result<Option<String>, String> {
    let found = inventory(host)?;
    let (tagged, others) = split(&found, claim);
    if let Some(seen) = tagged.first().or(others.first()) {
        return Err(fence(
            state,
            claim,
            FenceKind::HardAnomaly,
            "other_boot_mapping",
            Some(seen.lifetime()),
            &format!(
                "its claim is from another boot and {} maps its image now",
                device(seen.lifetime())
            ),
        ));
    }
    withdraw(&state.claims, &claim.svc)?;
    Ok(claim.removing.map(|life| {
        format!(
            "workspace {}: a removal was cut short before a reboot: the idle mapping removed at /dev/rbd{} may not \
             have been its own",
            claim.svc, life.device
        )
    }))
}

/// A claim of another boot whose removal was cut short is withdrawn only by `ws-sweep`, whose answer carries its alert.
fn cut_short_before_reboot(claim: &Claim) -> Result<(), String> {
    match claim.removing {
        Some(_) => Err(format!(
            "workspace {}: a removal of it was cut short before a reboot: ws-sweep withdraws it, with its alert",
            claim.svc
        )),
        None => Ok(()),
    }
}

/// A pending claim of this boot (its map never bound, a crash or a failure on the way): withdrawn when neither its map
/// token nor its image is mapped; its map's own mapping, the image's only one and as claimed, fences it
/// `crash_orphan`; anything else of the image fences it `hard_anomaly`. Never unmaps.
fn recover_pending(host: &WsHost<'_>, state: &State<'_>, claim: &mut Claim) -> Result<(), String> {
    let found = inventory(host)?;
    let (tagged, others) = split(&found, claim);
    match (tagged.as_slice(), others.first()) {
        ([], None) => withdraw(&state.claims, &claim.svc),
        ([mine], None) if mine.as_claimed(claim) => Err(fence(
            state,
            claim,
            FenceKind::CrashOrphan,
            "map_interrupted",
            Some(mine.lifetime()),
            &format!(
                "its map made {} and never bound it",
                device(mine.lifetime())
            ),
        )),
        ([], Some(other)) => Err(fence(
            state,
            claim,
            FenceKind::HardAnomaly,
            "foreign_mapping",
            Some(other.lifetime()),
            &format!(
                "{} maps its image without its map token",
                device(other.lifetime())
            ),
        )),
        _ => {
            let reason = sole(&found, claim, tagged[0].lifetime())
                .err()
                .unwrap_or("extra_mapping");
            Err(fence(
                state,
                claim,
                FenceKind::HardAnomaly,
                reason,
                Some(tagged[0].lifetime()),
                "its map's mapping is not the image's one mapping as claimed",
            ))
        }
    }
}

/// Who asked for a removal: `ws-unmap` (a refusal for a held device is `in_use`, which it retries) or `ws-release`
/// (the claim stays a `crash_orphan`, which a later release retries).
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Unmap,
    Release,
}

/// Removes lifetime `life`, proven the claim's, and withdraws the claim. In order: one complete inventory must show it
/// as the image's only mapping, holding the map token (else `hard_anomaly`, nothing written); the kernel's events are
/// listened to; the claim is marked `removing`; the device is held open and the mapping checked again under it, then
/// closed; the number is written to the kernel's remove file. After: no mapping holds the token, the lifetime and every
/// mapping of the image are gone, and the kernel's `remove` event for that lifetime came, with no `remove` of that
/// number for another. A lost or missing event is `crash_orphan`; anything else unexpected is `hard_anomaly`.
fn remove(
    host: &WsHost<'_>,
    state: &State<'_>,
    claim: &mut Claim,
    life: Lifetime,
    by: By,
) -> Result<u32, String> {
    let hard = |claim: &mut Claim, reason: &str, why: String| {
        fence(
            state,
            claim,
            FenceKind::HardAnomaly,
            reason,
            Some(life),
            &why,
        )
    };
    let found = inventory(host)?;
    if let Err(reason) = sole(&found, claim, life) {
        return Err(hard(
            claim,
            reason,
            format!(
                "{} is not its image's one mapping as claimed: nothing removed",
                device(life)
            ),
        ));
    }
    let mut watch = host.volumes.watch()?;
    // A retry after `in_use`: the mark takes the fence's place, so whatever step a crash stops at leaves a claim the
    // reader takes (bound and marked; in use again; or settled).
    if claim.kind() == Some(FenceKind::InUse) {
        claim.fence = None;
    }
    claim.removing = Some(life);
    publish(state, claim)?;
    let pin = match host.volumes.pin(life.device) {
        Ok(pin) => pin,
        Err(why) => {
            return Err(hard(
                claim,
                "pin_failed",
                format!(
                    "{} cannot be held open ({why}): nothing removed",
                    device(life)
                ),
            ));
        }
    };
    let again = inventory(host)?;
    if pin.diskseq != life.diskseq || sole(&again, claim, life).is_err() {
        drop(pin);
        return Err(hard(
            claim,
            "changed_under_pin",
            format!(
                "{} changed while it was held open: nothing removed",
                device(life)
            ),
        ));
    }
    drop(pin);
    match host.volumes.remove(life.device) {
        Ok(()) => {}
        Err(Refusal::Busy) => {
            let report = host.volumes.busy_report(life.device);
            claim.removing = None;
            return Err(match by {
                By::Unmap => fence(
                    state,
                    claim,
                    FenceKind::InUse,
                    "busy",
                    Some(life),
                    &format!(
                        "the kernel refused to remove {}: it is in use; {report}; ws-unmap retries",
                        device(life)
                    ),
                ),
                By::Release => {
                    let kept = match publish(state, claim) {
                        Ok(()) => String::new(),
                        Err(error) => format!("; its claim could not be rewritten ({error})"),
                    };
                    format!(
                        "workspace {}: the kernel refused to remove {}: it is in use; {report}; it stays a \
                         crash_orphan for a later ws-release{kept}",
                        claim.svc,
                        device(life)
                    )
                }
            });
        }
        Err(Refusal::Gone) => {
            return Err(hard(
                claim,
                "removed_by_other",
                format!("{} was gone when its removal was written", device(life)),
            ));
        }
        Err(Refusal::InProgress) => {
            return Err(hard(
                claim,
                "remove_in_progress",
                format!("another removal of {} is under way", device(life)),
            ));
        }
        Err(Refusal::Failed(why)) => {
            return Err(hard(
                claim,
                "remove_failed",
                format!("the removal of {} failed: {why}", device(life)),
            ));
        }
    }
    let after = inventory(host).map_err(|why| {
        format!(
            "workspace {}: {} was removed but the mappings cannot be read ({why}): its claim keeps its removing mark",
            claim.svc,
            device(life)
        )
    })?;
    let drained = watch.drain().unwrap_or(Drained {
        removes: Vec::new(),
        overflow: true,
    });
    let (tagged, others) = split(&after, claim);
    if let Some(left) = tagged
        .first()
        .or(others.first())
        .copied()
        .or(after.iter().find(|mapping| mapping.lifetime() == life))
    {
        let seen = left.lifetime();
        return Err(hard(
            claim,
            if left.holds(&claim.map_token) || seen == life {
                "still_mapped"
            } else {
                "foreign_mapping"
            },
            format!(
                "after the removal of {}, {} still maps its image",
                device(life),
                device(seen)
            ),
        ));
    }
    let at_number: Vec<Option<u64>> = drained
        .removes
        .iter()
        .filter(|(number, _)| *number == life.device)
        .map(|(_, diskseq)| *diskseq)
        .collect();
    if at_number
        .iter()
        .any(|diskseq| *diskseq != Some(life.diskseq))
    {
        return Err(hard(
            claim,
            "remove_of_other_lifetime",
            format!(
                "the kernel removed another lifetime at /dev/rbd{} around the removal of {}",
                life.device,
                device(life)
            ),
        ));
    }
    if drained.overflow || at_number.is_empty() {
        return Err(fence(
            state,
            claim,
            FenceKind::CrashOrphan,
            "removal_unconfirmed",
            Some(life),
            &format!(
                "{} is gone but the kernel's event for its removal was not seen",
                device(life)
            ),
        ));
    }
    withdraw(&state.claims, &claim.svc)?;
    Ok(life.device)
}

/// A claim of this boot marked `removing` (a removal cut short, an unmap's or a crash orphan's release): finished by
/// `resume` when its map token is still mapped (`None` leaves it as it is, for the `ws-release` a crash orphan needs);
/// a mapping of its image without the token fences it `hard_anomaly`; with neither, the removal's end cannot be known:
/// a `crash_orphan` (`removal_unconfirmed`, with a new fence token, so an earlier release token is spent) with the
/// alert, never withdrawn here.
fn recover_removing(
    host: &WsHost<'_>,
    state: &State<'_>,
    claim: &mut Claim,
    life: Lifetime,
    resume: Option<By>,
) -> Result<Option<u32>, String> {
    let found = inventory(host)?;
    let (tagged, others) = split(&found, claim);
    match (tagged.is_empty(), others.is_empty(), resume) {
        (false, _, Some(by)) => return remove(host, state, claim, life, by).map(Some),
        (false, true, None) => return Ok(None),
        _ => {}
    }
    if let Some(other) = others.first() {
        return Err(fence(
            state,
            claim,
            FenceKind::HardAnomaly,
            "foreign_mapping",
            Some(other.lifetime()),
            &format!(
                "a removal was cut short and {} maps its image without its map token",
                device(other.lifetime())
            ),
        ));
    }
    Err(fence(
        state,
        claim,
        FenceKind::CrashOrphan,
        "removal_unconfirmed",
        Some(life),
        &format!(
            "a removal was cut short: the idle mapping removed at /dev/rbd{} may not have been its own",
            life.device
        ),
    ))
}

/// A mapping of workspace `svc`'s image with no claim: recorded as a `hard_anomaly` claim when its name and image id
/// can be (so the fence lasts), and refused either way.
fn claimless(state: &State<'_>, svc: &str, now: &str, found: &Mapping) -> String {
    let why = format!(
        "{} maps its image with no claim of the helper",
        device(found.lifetime())
    );
    let token = random_token();
    match (
        image_ok(svc, &found.image),
        lower_hex(&found.image_id),
        token,
    ) {
        (Ok(image), true, Ok(token)) => {
            let mut claim = Claim {
                svc: svc.to_string(),
                generation: 0,
                image,
                image_id: found.image_id.clone(),
                boot: now.to_string(),
                map_token: token,
                device: None,
                diskseq: None,
                removing: None,
                fence: None,
            };
            fence(
                state,
                &mut claim,
                FenceKind::HardAnomaly,
                "claimless_mapping",
                Some(found.lifetime()),
                &why,
            )
        }
        _ => format!("workspace {svc}: {why}: refused (it could not be recorded)"),
    }
}

/// The image's id, its exclusive lock enabled first when it lacks it (and read back).
fn exclusive(host: &WsHost<'_>, image: &str) -> Result<String, String> {
    let locked = |info: &ImageInfo| {
        info.features
            .iter()
            .any(|feature| feature == "exclusive-lock")
    };
    let mut info = host.volumes.info(image)?;
    if !locked(&info) {
        host.volumes.enable_exclusive_lock(image)?;
        let again = host.volumes.info(image)?;
        if again.id != info.id || !locked(&again) {
            return Err(format!(
                "{image}: its exclusive lock is not enabled after enabling it"
            ));
        }
        info = again;
    }
    if lower_hex(&info.id) {
        Ok(info.id)
    } else {
        Err(format!("{image}: rbd names the image id {:?}", info.id))
    }
}

/// What stands before a new map: an existing claim of the workspace. Withdrawn (and the map goes on) only when it is
/// from another boot or a pending claim of this boot, and the inventory proves nothing of it is mapped; every other
/// claim refuses the map. A hard fence is looked at first.
fn admit(host: &WsHost<'_>, state: &State<'_>, claim: &mut Claim, now: &str) -> Result<(), String> {
    if let Some(refused) = hard_refusal(claim) {
        return Err(refused);
    }
    if claim.boot != now {
        cut_short_before_reboot(claim)?;
        return other_boot(host, state, claim).map(drop);
    }
    if let Some(kind) = claim.kind() {
        return Err(format!(
            "workspace {} is fenced {}: a map is refused",
            claim.svc,
            kind.name()
        ));
    }
    if claim.removing.is_some() {
        return Err(format!(
            "workspace {}: an unmap of it was cut short: ws-unmap finishes it first",
            claim.svc
        ));
    }
    if let Some(life) = claim.bound() {
        return Err(format!(
            "workspace {} has a live claim: {} maps {} for generation {}",
            claim.svc,
            device(life),
            claim.image,
            claim.generation
        ));
    }
    recover_pending(host, state, claim)
}

/// After the map: the mapping holding the map token, pinned, checked and recorded; or the claim settled as the
/// inventory shows it. A failed map with nothing of the image mapped is withdrawn; a failed map whose own mapping is
/// there is a `crash_orphan`; anything of the image without the token, two mappings with it, or a mapping not as
/// claimed is a `hard_anomaly`. An inventory that cannot be read leaves the claim pending, for a sweep.
fn bind(
    host: &WsHost<'_>,
    state: &State<'_>,
    claim: &mut Claim,
    mapped: Result<(), String>,
) -> Result<String, String> {
    let found = inventory(host).map_err(|why| {
        let map = mapped.clone().err().unwrap_or_else(|| "it mapped".to_string());
        format!(
            "workspace {}: {map}; the mappings cannot be read ({why}): the claim stays pending for a sweep",
            claim.svc
        )
    })?;
    let (tagged, others) = split(&found, claim);
    let mine = match (mapped, tagged.as_slice(), others.first()) {
        (Err(why), [], None) => {
            withdraw(&state.claims, &claim.svc)?;
            return Err(why);
        }
        (Err(why), [mine], None) if mine.as_claimed(claim) => {
            return Err(fence(
                state,
                claim,
                FenceKind::CrashOrphan,
                "map_failed_after_add",
                Some(mine.lifetime()),
                &format!(
                    "rbd failed ({why}) after the kernel made {}",
                    device(mine.lifetime())
                ),
            ));
        }
        (Err(why), [], Some(other)) => {
            return Err(fence(
                state,
                claim,
                FenceKind::HardAnomaly,
                "foreign_mapping",
                Some(other.lifetime()),
                &format!(
                    "rbd failed ({why}) and {} maps its image without its map token",
                    device(other.lifetime())
                ),
            ));
        }
        (Err(why), [mine, ..], _) => {
            let reason = sole(&found, claim, mine.lifetime())
                .err()
                .unwrap_or("extra_mapping");
            return Err(fence(
                state,
                claim,
                FenceKind::HardAnomaly,
                reason,
                Some(mine.lifetime()),
                &format!("rbd failed ({why}) and its mapping is not the image's one as claimed"),
            ));
        }
        (Ok(()), [], seen) => {
            return Err(fence(
                state,
                claim,
                FenceKind::HardAnomaly,
                "token_missing",
                seen.map(|other| other.lifetime()),
                "rbd mapped it but no mapping holds its map token",
            ));
        }
        (Ok(()), [mine, ..], _) => mine.lifetime(),
    };
    if let Err(reason) = sole(&found, claim, mine) {
        return Err(fence(
            state,
            claim,
            FenceKind::HardAnomaly,
            reason,
            Some(mine),
            &format!("{} is not its image's one mapping as claimed", device(mine)),
        ));
    }
    let pin = match host.volumes.pin(mine.device) {
        Ok(pin) => pin,
        Err(why) => {
            return Err(fence(
                state,
                claim,
                FenceKind::HardAnomaly,
                "pin_failed",
                Some(mine),
                &format!("{} cannot be held open: {why}", device(mine)),
            ));
        }
    };
    let again = inventory(host).map_err(|why| {
        format!(
            "workspace {}: the mappings cannot be read under the pin ({why}): the claim stays pending for a sweep",
            claim.svc
        )
    })?;
    if pin.diskseq != mine.diskseq || sole(&again, claim, mine).is_err() {
        return Err(fence(
            state,
            claim,
            FenceKind::HardAnomaly,
            "changed_under_pin",
            Some(mine),
            &format!("{} changed while it was held open", device(mine)),
        ));
    }
    let mut bound = claim.clone();
    bound.device = Some(mine.device);
    bound.diskseq = Some(mine.diskseq);
    // Failed before the rename: the claim on disk is the pending one. Failed at the folder sync after it: the bound
    // claim is in place and stands (a crash of the host that lost it would end the mapping too).
    if let Err((renamed, why)) = publish_at(state, &bound) {
        return Err(if renamed {
            format!(
                "{why}: its claim is bound to {} all the same (renamed into place, the folder not synced): the \
                 mapping stands and ws-unmap removes it",
                device(mine)
            )
        } else {
            format!("{why}: the claim stays pending; a sweep settles it")
        });
    }
    drop(pin);
    Ok(json!({
        "device": format!("/dev/rbd{}", mine.device),
        "diskseq": mine.diskseq,
        "imageId": bound.image_id,
        "generation": bound.generation,
    })
    .to_string())
}

/// Maps workspace `svc`'s volume `image` for its `generation` and publishes its claim; answers the device, its disk
/// sequence number, the image id and the generation. Never unmaps anything.
pub fn ws_map(
    host: &WsHost<'_>,
    svc: &str,
    generation: u64,
    image: &str,
) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let image = image_ok(&svc, image)?;
    let state = host.writable()?;
    let now = boot(host)?;
    match read_claim(&state.claims, &svc) {
        Err(unreadable) => return Err(unreadable.why),
        Ok(Some(mut claim)) => admit(host, &state, &mut claim, &now)?,
        Ok(None) => {}
    }
    let found = inventory(host)?;
    if let Some(mapped) = found
        .iter()
        .find(|mapping| mapping.of_workspace(&svc, None))
    {
        return Err(claimless(&state, &svc, &now, mapped));
    }
    let image_id = exclusive(host, &image)?;
    let token = random_token()?;
    let mut claim = Claim {
        svc,
        generation,
        image,
        image_id,
        boot: now,
        map_token: token.clone(),
        device: None,
        diskseq: None,
        removing: None,
        fence: None,
    };
    publish(&state, &claim)?;
    let lock = state
        .lock
        .as_ref()
        .ok_or_else(|| "the host lock is not held".to_string())?;
    let mapped = host
        .volumes
        .map(&claim.image, &token, lock.as_fd())
        .map_err(|why| why.replace(&token, "<map token>"));
    bind(host, &state, &mut claim, mapped)
}

/// Unmaps workspace `svc`'s mapping once nothing holds it, and withdraws its claim ([`remove`]); answers the device
/// unmapped, if any. No claim and nothing of the workspace mapped: nothing is touched or written.
pub fn ws_unmap(host: &WsHost<'_>, svc: &str) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let state = host.writable()?;
    let now = boot(host)?;
    let answer = |unmapped: Option<u32>| {
        Ok(json!({ "unmapped": unmapped.map(|id| format!("/dev/rbd{id}")) }).to_string())
    };
    let mut claim = match read_claim(&state.claims, &svc) {
        Err(unreadable) => return Err(unreadable.why),
        Ok(Some(claim)) => claim,
        Ok(None) => {
            let found = inventory(host)?;
            return match found
                .iter()
                .find(|mapping| mapping.of_workspace(&svc, None))
            {
                Some(mapped) => Err(claimless(&state, &svc, &now, mapped)),
                None => answer(None),
            };
        }
    };
    if let Some(refused) = hard_refusal(&claim) {
        return Err(refused);
    }
    if claim.boot != now {
        cut_short_before_reboot(&claim)?;
        other_boot(host, &state, &mut claim)?;
        return answer(None);
    }
    if claim.kind() == Some(FenceKind::CrashOrphan) {
        return Err(format!(
            "workspace {} is fenced crash_orphan: only ws-release repairs it",
            svc
        ));
    }
    if let Some(life) = claim.removing {
        return recover_removing(host, &state, &mut claim, life, Some(By::Unmap)).and_then(answer);
    }
    match claim.bound() {
        None => {
            recover_pending(host, &state, &mut claim)?;
            answer(None)
        }
        Some(life) => answer(Some(remove(host, &state, &mut claim, life, By::Unmap)?)),
    }
}

/// Repairs a `crash_orphan` claim, for the caller that knows no guest uses its workspace: refused unless the claim is
/// that fence, of this boot, of `generation`, and `token` is the fence's. Its map token still mapped at the lifetime
/// the fence saw, as the image's one mapping, is removed ([`remove`]); with neither the token nor the image mapped,
/// the claim is withdrawn; anything else of the image fences it `hard_anomaly`.
pub fn ws_release(
    host: &WsHost<'_>,
    svc: &str,
    generation: u64,
    token: &str,
) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let token = token_ok(token)?;
    let state = host.writable()?;
    let now = boot(host)?;
    let mut claim = match read_claim(&state.claims, &svc) {
        Err(unreadable) => return Err(unreadable.why),
        Ok(None) => return Err(format!("workspace {svc} has no claim to release")),
        Ok(Some(claim)) => claim,
    };
    let refused = |why: &str| Err(format!("workspace {svc}: release refused: {why}"));
    let Some(fence_seen) = claim
        .fence
        .as_ref()
        .filter(|fence| fence.kind == FenceKind::CrashOrphan && fence.token == token)
        .and_then(|fence| fence.seen)
    else {
        return refused("it is not that crash_orphan fence");
    };
    if claim.boot != now {
        return refused("its claim is from another boot: a sweep settles it");
    }
    if claim.generation != generation {
        return refused("another generation");
    }
    let answer = |unmapped: Option<u32>| {
        Ok(json!({
            "released": svc,
            "unmapped": unmapped.map(|id| format!("/dev/rbd{id}")),
        })
        .to_string())
    };
    // A release cut short: finished while its map token is mapped, else fenced anew with the alert, never withdrawn.
    if let Some(life) = claim.removing {
        return recover_removing(host, &state, &mut claim, life, Some(By::Release))
            .and_then(answer);
    }
    let found = inventory(host)?;
    let (tagged, others) = split(&found, &claim);
    let unmapped = match (tagged.as_slice(), others.first()) {
        ([], None) => {
            withdraw(&state.claims, &svc)?;
            None
        }
        ([], Some(other)) => {
            let seen = other.lifetime();
            return Err(fence(
                &state,
                &mut claim,
                FenceKind::HardAnomaly,
                "foreign_mapping",
                Some(seen),
                &format!("{} maps its image without its map token", device(seen)),
            ));
        }
        ([mine], _) if mine.lifetime() == fence_seen => {
            Some(remove(host, &state, &mut claim, fence_seen, By::Release)?)
        }
        ([mine, rest @ ..], _) => {
            let seen = mine.lifetime();
            return Err(fence(
                &state,
                &mut claim,
                FenceKind::HardAnomaly,
                if rest.is_empty() {
                    "wrong_lifetime"
                } else {
                    "token_twice"
                },
                Some(seen),
                &format!(
                    "its map token is at {}, not only where the fence saw it",
                    device(seen)
                ),
            ));
        }
    };
    answer(unmapped)
}

/// An operator's repair of a `hard_anomaly` claim, or of a claim file that cannot be read: `token` is the fence's
/// token, or the unreadable file's handle that `ws-state` answers. Withdrawn only when no mapping of the workspace
/// image (by name, the claim's image id or its map token) is on the host now. Never unmaps.
pub fn ws_forget(host: &WsHost<'_>, svc: &str, token: &str) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let token = token_ok(token)?;
    let state = host.writable()?;
    let refused = |why: &str| Err(format!("workspace {svc}: forget refused: {why}"));
    let claim = match read_claim(&state.claims, &svc) {
        Ok(None) => return refused("no claim"),
        Ok(Some(claim)) => Some(claim),
        Err(unreadable) if unreadable.handle.as_deref() == Some(token.as_str()) => None,
        Err(unreadable) => return Err(unreadable.why),
    };
    if let Some(claim) = &claim
        && !claim
            .fence
            .as_ref()
            .is_some_and(|fence| fence.kind == FenceKind::HardAnomaly && fence.token == token)
    {
        return refused("it is not that hard_anomaly fence");
    }
    let found = inventory(host)?;
    let mapped = found.iter().find(|mapping| match &claim {
        Some(claim) => {
            mapping.holds(&claim.map_token) || mapping.of_workspace(&svc, Some(&claim.image_id))
        }
        None => mapping.of_workspace(&svc, None),
    });
    if let Some(mapped) = mapped {
        return refused(&format!(
            "{} still maps its image",
            device(mapped.lifetime())
        ));
    }
    withdraw(&state.claims, &svc)?;
    Ok(json!({ "forgotten": svc }).to_string())
}

fn fence_answer(claim: &Claim) -> Value {
    match &claim.fence {
        Some(fence) => json!({
            "kind": fence.kind,
            "reason": fence.reason,
            "seen": fence.seen,
            "token": fence.token,
            "at": fence.at,
        }),
        None => Value::Null,
    }
}

/// Settles every claim a crash or a reboot left: a pending claim of this boot is withdrawn or fenced
/// ([`recover_pending`]), a cut-short removal finished or fenced ([`recover_removing`]; a crash orphan's is finished
/// only by its release, and fenced anew with its alert once its map token is gone), a claim of another boot
/// withdrawn when nothing of it is mapped ([`other_boot`], with its alert when its removal was cut short). A bound claim and every fence of this boot are kept as they
/// are; a mapping no claim names is never touched. The answer lists what was settled and every fence, with its token.
pub fn ws_sweep(host: &WsHost<'_>) -> Result<String, String> {
    let state = host.writable()?;
    let now = boot(host)?;
    let mut names = Vec::new();
    let mut dir = rustix::fs::Dir::read_from(&state.claims)
        .map_err(|error| format!("the claims: {error}"))?;
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|error| format!("the claims: {error}"))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    let (mut swept, mut fenced) = (Vec::new(), Vec::new());
    // A `.part` file a crash left is no claim: the claim it would have replaced stands.
    for svc in names.iter().filter_map(|name| name.strip_suffix(".json")) {
        if svc_ok(svc).is_err() {
            fenced.push(json!({ "svc": svc, "why": "not a workspace's claim" }));
            continue;
        }
        let mut claim = match read_claim(&state.claims, svc) {
            Ok(Some(claim)) => claim,
            Ok(None) => continue,
            Err(unreadable) => {
                fenced.push(json!({
                    "svc": svc, "kind": "unreadable", "handle": unreadable.handle, "why": unreadable.why,
                }));
                continue;
            }
        };
        let settled = if claim.kind() == Some(FenceKind::HardAnomaly) {
            None
        } else if claim.boot != now {
            Some(other_boot(host, &state, &mut claim).map(|alert| (Value::Null, alert)))
        } else if let Some(life) = claim.removing {
            // An unmap's removal is resumed here; a crash orphan's only by its release.
            let resume = claim.fence.is_none().then_some(By::Unmap);
            match recover_removing(host, &state, &mut claim, life, resume) {
                Ok(None) => None,
                settled => {
                    Some(settled.map(|id| (json!(id.map(|id| format!("/dev/rbd{id}"))), None)))
                }
            }
        } else if claim.fence.is_some() {
            None
        } else if claim.bound().is_none() {
            Some(recover_pending(host, &state, &mut claim).map(|()| (Value::Null, None)))
        } else {
            continue;
        };
        match settled {
            Some(Ok((unmapped, None))) => swept.push(json!({ "svc": svc, "unmapped": unmapped })),
            Some(Ok((unmapped, Some(alert)))) => {
                swept.push(json!({ "svc": svc, "unmapped": unmapped, "alert": alert }));
            }
            Some(Err(why)) => fenced.push(json!({
                "svc": svc, "fence": fence_answer(&claim), "why": why,
            })),
            None => fenced.push(json!({ "svc": svc, "fence": fence_answer(&claim) })),
        }
    }
    Ok(json!({ "swept": swept, "fenced": fenced }).to_string())
}

/// Workspace `svc`'s state. It changes one thing only: a mapping of the workspace image without the claim's map token
/// is recorded, under the host lock, as a `hard_anomaly` fence on the claim (a claim made for it when there is none),
/// so the anomaly outlasts the mapping until an operator's `ws-forget`; if it cannot be recorded, the answer is an
/// error. `absent` only when no claim is there and one complete inventory shows no mapping of the workspace image (any
/// tenant's name for it, in pool `incus`); a `hard_anomaly` fence is an `anomaly`; any other fence is `fenced`, any
/// other claim `claimed`; a claim that cannot be read is `unreadable`, with the handle an operator's `ws-forget` names.
/// An inventory or state folder that cannot be read is an error, never `absent`. The answer names the images it
/// covers and every mapping of them, the claim's proven bound lifetime and the lifetime a removal under way is
/// removing; never the map token.
pub fn ws_state(host: &WsHost<'_>, svc: &str) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let mut state = host.state(false)?;
    let (found, claim) = loop {
        let found = inventory(host)?;
        let mut claim = match &state {
            Some(state) => read_claim(&state.claims, &svc),
            None => Ok(None),
        };
        // A mapping of the workspace image that is not the claim's, unless the claim is a hard anomaly already.
        let untagged = match &claim {
            Ok(None) => found
                .iter()
                .find(|mapping| mapping.of_workspace(&svc, None)),
            Ok(Some(claim)) if claim.kind() != Some(FenceKind::HardAnomaly) => {
                found.iter().find(|mapping| {
                    !mapping.holds(&claim.map_token)
                        && mapping.of_workspace(&svc, Some(&claim.image_id))
                })
            }
            _ => None,
        };
        let Some(seen) = untagged else {
            break (found, claim);
        };
        // Recorded under the host lock, looked at again once it is held.
        let Some(locked) = state.as_ref().filter(|state| state.lock.is_some()) else {
            state = Some(host.writable()?);
            continue;
        };
        let why = match &mut claim {
            Ok(Some(claim)) => fence(
                locked,
                claim,
                FenceKind::HardAnomaly,
                "foreign_mapping",
                Some(seen.lifetime()),
                &format!(
                    "{} maps its image without its map token",
                    device(seen.lifetime())
                ),
            ),
            _ => claimless(locked, &svc, &boot(host)?, seen),
        };
        let claim = read_claim(&locked.claims, &svc);
        if !matches!(&claim, Ok(Some(claim)) if claim.kind() == Some(FenceKind::HardAnomaly)) {
            return Err(why);
        }
        break (found, claim);
    };
    let covers = format!("{WS_POOL}/custom_arcak-t-<tenant>_ws-{svc}.block");
    let mapped = |claim: Option<&Claim>| -> Vec<Value> {
        found
            .iter()
            .filter(|mapping| match claim {
                Some(claim) => {
                    mapping.holds(&claim.map_token)
                        || mapping.of_workspace(&svc, Some(&claim.image_id))
                }
                None => mapping.of_workspace(&svc, None),
            })
            .map(|mapping| {
                json!({
                    "device": format!("/dev/rbd{}", mapping.id),
                    "diskseq": mapping.diskseq,
                    "image": mapping.image,
                    "imageId": mapping.image_id,
                    "ro": mapping.ro,
                    "claimed": claim.is_some_and(|claim| mapping.holds(&claim.map_token)),
                })
            })
            .collect()
    };
    let answer = match claim {
        Err(unreadable) => json!({
            "svc": svc, "state": "unreadable", "covers": covers, "image": null, "imageId": null,
            "generation": null, "boot": null, "bound": null, "removing": null, "fence": null,
            "handle": unreadable.handle, "mapped": mapped(None),
        }),
        Ok(None) => {
            let mapped = mapped(None);
            json!({
                "svc": svc, "state": if mapped.is_empty() { "absent" } else { "anomaly" }, "covers": covers,
                "image": null, "imageId": null, "generation": null, "boot": null, "bound": null, "removing": null,
                "fence": null, "handle": null, "mapped": mapped,
            })
        }
        Ok(Some(claim)) => {
            let mapped = mapped(Some(&claim));
            let untagged = mapped.iter().any(|mapping| mapping["claimed"] == false);
            let state = match claim.kind() {
                Some(FenceKind::HardAnomaly) => "anomaly",
                _ if untagged => "anomaly",
                Some(_) => "fenced",
                None => "claimed",
            };
            json!({
                "svc": svc, "state": state, "covers": covers, "image": claim.image, "imageId": claim.image_id,
                "generation": claim.generation, "boot": claim.boot, "bound": claim.bound(),
                "removing": claim.removing, "fence": fence_answer(&claim), "handle": null, "mapped": mapped,
            })
        }
    };
    Ok(answer.to_string())
}
