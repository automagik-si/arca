//! A workspace's data volume on this host: the helper's claim on its krbd mapping (`ws-map`, `ws-unmap`, `ws-sweep`).
//!
//! A workspace volume is the RBD image `custom_arcak-t-<tenant>_ws-<svc>.block` in pool `incus` ([`image_ok`]).
//! `ws-map` enables the image's `exclusive-lock` when it lacks it, then maps it with krbd `--exclusive`, so no other
//! Ceph client writes it while it is mapped. Every step holds one host lock, so two maps of one workspace have one
//! winner; the map's own `rbd` keeps that lock until it ends, even past the helper, so no step runs beside a map.
//!
//! A claim, `<svc>.json` in a folder of the helper's own, binds one mapping LIFETIME: its number and its disk sequence
//! number in one boot ([`Claim`]). The kernel never gives a disk sequence number twice in a boot, so no later mapping
//! at that number, of any image, is ever taken for the claim's. The claim is published (written, fsynced, renamed,
//! its folder fsynced) twice: before the map, naming no mapping yet but the largest disk sequence number of the host's
//! mappings then (`after`); and once the map is checked, naming the mapping the helper read right after it. A claim
//! that cannot be read refuses every map and unmap of its workspace.
//!
//! The host carries mappings that are not the helper's. A mapping is unmapped only when a claim proves it its own:
//! the claim's lifetime, or, for a claim a crash left before it named one, the device `rbd` reported for its map when
//! the image is mapped once, there, with the disk sequence number `after + 1` (the first disk the kernel made after
//! the claim, which no later mapping can be). Anything else is fenced: refused and reported, the mapping left alone,
//! the claim kept. The unmap itself acts on a held block-device handle, never on a name ([`Volumes::pin`]).

use std::ffi::OsStr;
use std::fmt::Display;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// The helper's workspace state, a folder of root's alone; its claims are in `run` in it.
pub const WS_STATE: &str = "/var/lib/arca-ws";
const CLAIMS: &str = "run";
/// In [`WS_STATE`]: the lock every map, unmap and sweep holds throughout.
pub const WS_LOCK: &str = "ws.lock";
/// Where the kernel lists its krbd mappings, by number.
pub const RBD_DEVICES: &str = "/sys/bus/rbd/devices";
/// Where the kernel removes a krbd mapping by its number.
pub const RBD_REMOVE: &str = "/sys/bus/rbd/remove_single_major";
/// Where the kernel lists its disks by name, each with its disk sequence number (`diskseq`).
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
const CLAIM_MAX: usize = 4096;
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

/// What `rbd info` says of an image.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ImageInfo {
    pub id: String,
    pub features: Vec<String>,
}

/// An open handle on a mapping's block device. The kernel refuses a normal unmap of an rbd device that is open and
/// keeps its number taken until the last handle is closed, so while a pin is held its number names that one mapping
/// lifetime and no later one.
pub struct Pin(pub OwnedFd);

/// The host's RBD steps: [`RbdTool`] is the real one; the tests give a fake one.
pub trait Volumes: Sync {
    fn info(&self, image: &str) -> Result<ImageInfo, String>;
    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String>;
    /// Maps `incus/<image>` exclusively; the device `rbd` reports goes to `out`. The map keeps `lock`, the host lock,
    /// until it ends.
    fn map(&self, image: &str, lock: BorrowedFd<'_>, out: OwnedFd) -> Result<(), String>;
    /// Opens mapping `id`'s block device; refused unless the handle is that mapping's device.
    fn pin(&self, id: u32) -> Result<Pin, String>;
    /// The processes, the helper itself aside, that have mapping `id`'s block device open.
    fn holders(&self, id: u32) -> Result<Vec<u32>, String>;
    /// Removes mapping `id` while `pin` holds it open, so with the kernel's `force`.
    fn remove(&self, id: u32, pin: &Pin) -> Result<(), String>;
}

/// The real [`Volumes`]: `rbd` as the Ceph client [`CEPH_ID`], the kernel's mapping list, `/dev` and `/proc`.
pub struct RbdTool {
    pub program: PathBuf,
    pub devices: PathBuf,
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

impl RbdTool {
    pub fn host() -> Self {
        Self {
            program: PathBuf::from("rbd"),
            devices: PathBuf::from(RBD_DEVICES),
            dev: PathBuf::from("/dev"),
            proc: PathBuf::from("/proc"),
            remove: PathBuf::from(RBD_REMOVE),
        }
    }

    /// Runs `rbd --id incus <args>` with `stdin` and `stdout` for at most [`RBD_WAIT`]; its errors go to a memory file.
    fn run(&self, args: &[&str], stdin: Stdio, stdout: Stdio) -> Result<(), String> {
        let what = format!("rbd {}", args.join(" "));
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
                Err(error) => return Err(format!("{what}: {error}")),
            }
        };
        if status.success() {
            Ok(())
        } else {
            Err(format!("{what} ({status}): {}", read_back(&errors).trim()))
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
    fn map(&self, image: &str, lock: BorrowedFd<'_>, out: OwnedFd) -> Result<(), String> {
        let lock = lock
            .try_clone_to_owned()
            .map_err(|error| format!("the host lock: {error}"))?;
        let (spec, wait) = (
            format!("{WS_POOL}/{image}"),
            format!("lock_timeout={LOCK_WAIT}"),
        );
        let args = ["device", "map", "--exclusive", "-o", &wait, &spec];
        self.run(&args, Stdio::from(lock), Stdio::from(out))
    }

    fn pin(&self, id: u32) -> Result<Pin, String> {
        let path = self.dev.join(format!("rbd{id}"));
        let failed = |why: &dyn Display| format!("{}: {why}", path.display());
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let handle =
            rustix::fs::open(&path, flags, Mode::empty()).map_err(|error| failed(&error))?;
        let stat = rustix::fs::fstat(&handle).map_err(|error| failed(&error))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::BlockDevice
            || stat.st_rdev != device_of(&self.devices, id)?
        {
            return Err(failed(&"not the block device of that mapping"));
        }
        Ok(Pin(handle))
    }

    /// Every process, the helper aside, with an open file that is the mapping's block device, by its device number,
    /// whatever path it was opened by. A process or descriptor gone meanwhile holds nothing; any other failure to
    /// look is no answer.
    fn holders(&self, id: u32) -> Result<Vec<u32>, String> {
        let device = device_of(&self.devices, id)?;
        let me = rustix::process::getpid()
            .as_raw_nonzero()
            .get()
            .unsigned_abs();
        let gone = |error: &std::io::Error| {
            error.kind() == std::io::ErrorKind::NotFound
                || error.raw_os_error() == Some(Errno::SRCH.raw_os_error())
        };
        let failed = |path: &Path, error: std::io::Error| format!("{}: {error}", path.display());
        let mut held = Vec::new();
        for process in fs::read_dir(&self.proc).map_err(|error| failed(&self.proc, error))? {
            let process = process.map_err(|error| failed(&self.proc, error))?;
            let Some(pid) = process
                .file_name()
                .to_str()
                .and_then(|pid| pid.parse().ok())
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

    /// Writes `<id> force` to the kernel's remove file: the number, never a path another process resolves. `pin`
    /// keeps that number this mapping's until the write ([`Pin`]); `force` is what lets the helper remove a device it
    /// holds open itself. The narrower part: a process that does not take the helper's host lock and opens the device
    /// between the holder check and this write is not refused by the kernel; it loses its I/O. The helper's own
    /// workspace steps all hold that lock.
    fn remove(&self, id: u32, _pin: &Pin) -> Result<(), String> {
        fs::OpenOptions::new()
            .write(true)
            .open(&self.remove)
            .and_then(|mut file| file.write_all(format!("{id} force").as_bytes()))
            .map_err(|error| format!("{}: {error}", self.remove.display()))
    }
}

/// Where the state, the mappings and the boot id are, and who does the RBD steps.
pub struct WsHost<'a> {
    pub state: PathBuf,
    pub devices: PathBuf,
    pub blocks: PathBuf,
    pub boot: PathBuf,
    pub volumes: &'a dyn Volumes,
}

impl<'a> WsHost<'a> {
    pub fn new(volumes: &'a dyn Volumes) -> Self {
        Self {
            state: PathBuf::from(WS_STATE),
            devices: PathBuf::from(RBD_DEVICES),
            blocks: PathBuf::from(BLOCKS),
            boot: PathBuf::from(BOOT_ID),
            volumes,
        }
    }

    /// The claims' folder, opened, and the host lock, held until it is dropped. The state folder's parent is opened and
    /// checked first; each folder is then made only when missing, opened without following a link, and refused unless
    /// it is the helper's own and closed to everyone else. Nothing is chmodded and nothing is made through a link.
    fn ready(&self) -> Result<(OwnedFd, OwnedFd), String> {
        let (Some(parent), Some(name)) = (self.state.parent(), self.state.file_name()) else {
            return Err(format!("{}: no parent folder", self.state.display()));
        };
        let failed = |path: &Path, why: &dyn Display| format!("{}: {why}", path.display());
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let above = rustix::fs::open(parent, flags, Mode::empty())
            .map_err(|error| failed(parent, &error))?;
        let stat = rustix::fs::fstat(&above).map_err(|error| failed(parent, &error))?;
        let sticky = stat.st_mode & 0o1000 != 0 && stat.st_uid == 0;
        if (stat.st_uid != 0 && stat.st_uid != rustix::process::geteuid().as_raw())
            || (stat.st_mode & 0o022 != 0 && !sticky)
        {
            return Err(failed(parent, &"others may write it"));
        }
        let state = own_folder(&above, name, &self.state)?;
        let claims = own_folder(&state, OsStr::new(CLAIMS), &self.state.join(CLAIMS))?;
        let path = self.state.join(WS_LOCK);
        let lock = rustix::fs::openat(
            &state,
            WS_LOCK,
            OFlags::RDONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .and_then(|lock| rustix::fs::flock(&lock, FlockOperation::LockExclusive).map(|()| lock))
        .map_err(|error| failed(&path, &error))?;
        Ok((claims, lock))
    }
}

/// Folder `name` in `parent` (`path` in errors): made 0700 when missing, its entry in `parent` synced on every call (so
/// a first creation cut short before its sync is synced by the next), opened without following a link, and refused
/// unless it is a folder of the helper's own user closed to everyone else.
fn own_folder(parent: &OwnedFd, name: &OsStr, path: &Path) -> Result<OwnedFd, String> {
    let failed = |why: &dyn Display| format!("{}: {why}", path.display());
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    if let Err(Errno::NOENT) = rustix::fs::openat(parent, name, flags, Mode::empty()) {
        match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(failed(&error)),
        }
    }
    rustix::fs::fsync(parent).map_err(|error| failed(&error))?;
    let folder =
        rustix::fs::openat(parent, name, flags, Mode::empty()).map_err(|error| failed(&error))?;
    let stat = rustix::fs::fstat(&folder).map_err(|error| failed(&error))?;
    if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o077 != 0 {
        return Err(failed(
            &"not a folder of the helper's own, closed to others",
        ));
    }
    Ok(folder)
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

/// A workspace's claim on its volume, `<svc>.json` in the claims' folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Claim {
    pub svc: String,
    pub generation: u64,
    pub image: String,
    pub image_id: String,
    /// The boot the map ran in.
    pub boot: String,
    /// The largest disk sequence number of the host's mappings when the claim was first published.
    pub after: u64,
    /// The mapping's number and disk sequence number, read once right after the map (both, or neither while none is
    /// proven: only recovery acts on such a claim). Present in the file either way.
    #[serde(deserialize_with = "Option::deserialize")]
    pub device: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub diskseq: Option<u64>,
}

impl Claim {
    fn lifetime(&self) -> Option<(u32, u64)> {
        self.device.zip(self.diskseq)
    }
}

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const WRITE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::TRUNC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Workspace `svc`'s claim, if any. A file that is not a plain file of the helper's own closed to others, or that is
/// not a complete claim of that workspace's own image, is unreadable: an error, never absent.
fn read_claim(claims: &OwnedFd, svc: &str) -> Result<Option<Claim>, String> {
    let unreadable = |why: &dyn Display| {
        format!(
            "the claim of workspace {svc} cannot be read ({why}): every map and unmap of it is refused until it is repaired"
        )
    };
    let file = match rustix::fs::openat(claims, format!("{svc}.json"), READ, Mode::empty()) {
        Ok(file) => file,
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(unreadable(&error)),
    };
    let stat = rustix::fs::fstat(&file).map_err(|error| unreadable(&error))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & 0o077 != 0
        || stat.st_size > CLAIM_MAX as i64
    {
        return Err(unreadable(
            &"not a plain file of the helper's own, closed to others",
        ));
    }
    let mut text = String::new();
    fs::File::from(file)
        .take(CLAIM_MAX as u64)
        .read_to_string(&mut text)
        .map_err(|error| unreadable(&error))?;
    let claim: Claim = serde_json::from_str(&text).map_err(|error| unreadable(&error))?;
    if claim.svc != svc
        || image_ok(svc, &claim.image).is_err()
        || !lower_hex(&claim.image_id)
        || !boot_ok(&claim.boot)
        || claim.device.is_some() != claim.diskseq.is_some()
        || claim.diskseq.is_some_and(|diskseq| diskseq <= claim.after)
    {
        return Err(unreadable(&"not a claim of this workspace's own volume"));
    }
    Ok(Some(claim))
}

/// Writes `claim` durably: a new file, fsynced, renamed over the old one, the folder fsynced.
fn publish(claims: &OwnedFd, claim: &Claim) -> Result<(), String> {
    let failed = |why: &dyn Display| format!("the claim of workspace {}: {why}", claim.svc);
    let part = format!(".{}.part", claim.svc);
    let text = serde_json::to_vec(claim).map_err(|error| failed(&error))?;
    let file = rustix::fs::openat(claims, &part, WRITE, Mode::from_raw_mode(0o600))
        .map_err(|error| failed(&error))?;
    let mut file = fs::File::from(file);
    file.write_all(&text)
        .and_then(|()| file.sync_all())
        .map_err(|error| failed(&error))?;
    rustix::fs::renameat(claims, &part, claims, format!("{}.json", claim.svc))
        .and_then(|()| rustix::fs::fsync(claims))
        .map_err(|error| failed(&error))
}

/// Removes workspace `svc`'s claim and its map's output durably.
fn withdraw(claims: &OwnedFd, svc: &str) -> Result<(), String> {
    for file in [format!("{svc}.json"), format!(".{svc}.map")] {
        match rustix::fs::unlinkat(claims, &file, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(error) => return Err(format!("the claim of workspace {svc}: {error}")),
        }
    }
    rustix::fs::fsync(claims).map_err(|error| format!("the claim of workspace {svc}: {error}"))
}

/// The mapping number `rbd` reported for workspace `svc`'s last map, `/dev/rbd<N>` in `.<svc>.map`.
fn reported(claims: &OwnedFd, svc: &str) -> Result<Option<u32>, String> {
    let file = match rustix::fs::openat(claims, format!(".{svc}.map"), READ, Mode::empty()) {
        Ok(file) => fs::File::from(file),
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(format!("the map output of workspace {svc}: {error}")),
    };
    let mut text = String::new();
    file.take(64)
        .read_to_string(&mut text)
        .map_err(|error| format!("the map output of workspace {svc}: {error}"))?;
    Ok(text
        .trim()
        .strip_prefix("/dev/rbd")
        .filter(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|number| number.parse().ok()))
}

/// One krbd mapping as the kernel lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mapping {
    id: u32,
    pool: String,
    namespace: String,
    image: String,
    image_id: String,
    snap: String,
    diskseq: u64,
}

impl Mapping {
    /// A mapping of `image` itself, any snapshot, in the workspace pool's default namespace.
    fn of(&self, image: &str) -> bool {
        self.pool == WS_POOL && self.namespace.is_empty() && self.image == image
    }

    /// The claim's image as a workspace maps it: that image with that id, no snapshot.
    fn is(&self, claim: &Claim) -> bool {
        self.of(&claim.image) && self.image_id == claim.image_id && self.snap == "-"
    }
}

/// Mapping `id`, or `None` when the kernel lists no mapping by that number.
fn mapping(host: &WsHost<'_>, id: u32) -> Result<Option<Mapping>, String> {
    let folder = host.devices.join(id.to_string());
    match fs::symlink_metadata(&folder) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", folder.display())),
        Ok(_) => {}
    }
    let read = |path: PathBuf| {
        fs::read_to_string(&path)
            .map(|text| text.trim_end_matches('\n').to_string())
            .map_err(|error| (error, path))
    };
    let named = |(error, path): (std::io::Error, PathBuf)| format!("{}: {error}", path.display());
    let field = |file: &str| read(folder.join(file)).map_err(named);
    let namespace = match read(folder.join("pool_ns")) {
        Err((error, _)) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        other => other.map_err(named)?,
    };
    let diskseq = read(host.blocks.join(format!("rbd{id}")).join("diskseq")).map_err(named)?;
    Ok(Some(Mapping {
        id,
        pool: field("pool")?,
        namespace,
        image: field("name")?,
        image_id: field("image_id")?,
        snap: field("current_snap")?,
        diskseq: diskseq
            .trim()
            .parse()
            .map_err(|_| format!("rbd{id}: diskseq {diskseq:?} is not a number"))?,
    }))
}

/// Every krbd mapping of the host; no list at all when krbd is not loaded.
fn mappings(host: &WsHost<'_>) -> Result<Vec<Mapping>, String> {
    let devices = &host.devices;
    let entries = match fs::read_dir(devices) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", devices.display())),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", devices.display()))?;
        let name = entry.file_name();
        let id = name
            .to_str()
            .filter(|id| id.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| format!("{}: {name:?} is not a mapping's number", devices.display()))?;
        found.extend(mapping(host, id)?);
    }
    Ok(found)
}

fn image_mappings(host: &WsHost<'_>, image: &str) -> Result<Vec<Mapping>, String> {
    Ok(mappings(host)?
        .into_iter()
        .filter(|mapped| mapped.of(image))
        .collect())
}

/// Whether the claim's own mapping lifetime is on the host now.
fn live(host: &WsHost<'_>, claim: &Claim) -> Result<bool, String> {
    let Some((id, diskseq)) = claim.lifetime() else {
        return Ok(false);
    };
    Ok(boot(host)? == claim.boot
        && mapping(host, id)?.is_some_and(|mapped| mapped.diskseq == diskseq))
}

/// The lifetime that proves a claim a crash left before it named one: `rbd` reported device N for its map, the image
/// is mapped once, at N, as the claim's image, with the disk sequence number `after + 1`. That is the first disk the
/// kernel made after the claim was published; a later mapping at N, of this image or any other, has a larger one.
fn proof(host: &WsHost<'_>, claims: &OwnedFd, claim: &Claim) -> Result<Option<(u32, u64)>, String> {
    let (Some(id), Some(first)) = (reported(claims, &claim.svc)?, claim.after.checked_add(1))
    else {
        return Ok(None);
    };
    Ok(match image_mappings(host, &claim.image)?.as_slice() {
        [only] if only.id == id && only.is(claim) && only.diskseq == first => Some((id, first)),
        _ => None,
    })
}

/// Unmaps mapping `id`, lifetime `diskseq`, proven `claim`'s. It pins the device first; while the pin is held, the
/// kernel lists that number as that mapping or as none. Then: that mapping is the claim's, no other process has it
/// open, the kernel still lists it unchanged right before the removal, and that lifetime is gone after it.
fn end(host: &WsHost<'_>, claim: &Claim, id: u32, diskseq: u64) -> Result<(), String> {
    let device = format!("/dev/rbd{id}");
    let pin = host.volumes.pin(id)?;
    let pinned = mapping(host, id)?;
    if !pinned
        .as_ref()
        .is_some_and(|mapped| mapped.is(claim) && mapped.diskseq == diskseq)
    {
        return Err(format!("{device} is not that mapping any more: {pinned:?}"));
    }
    let held = host.volumes.holders(id)?;
    if !held.is_empty() {
        return Err(format!("{device} is held open by pids {held:?}"));
    }
    if mapping(host, id)? != pinned {
        return Err(format!("{device} changed between the check and the unmap"));
    }
    host.volumes.remove(id, &pin)?;
    if mapping(host, id)?.is_some_and(|mapped| mapped.diskseq == diskseq) {
        return Err(format!("{device} is still mapped after its removal"));
    }
    drop(pin);
    Ok(())
}

/// Ends what `claim` holds and withdraws it; the mapping number unmapped, if any. Its proven lifetime ([`Claim`],
/// [`proof`]) on the host now is unmapped ([`end`]). A claim with no proven lifetime whose image is mapped in its boot
/// is fenced. Anything else is stale: withdrawn, nothing unmapped. A refusal leaves the mapping and the claim as
/// they are.
fn settle(host: &WsHost<'_>, claims: &OwnedFd, claim: &Claim) -> Result<Option<u32>, String> {
    let fenced = |why: String| {
        format!(
            "workspace {}: {why}: left mapped, its claim kept",
            claim.svc
        )
    };
    if boot(host)? == claim.boot {
        let lifetime = match claim.lifetime() {
            Some(lifetime) => Some(lifetime),
            None => proof(host, claims, claim)?,
        };
        if let Some((id, diskseq)) = lifetime
            && mapping(host, id)?.is_some_and(|mapped| mapped.diskseq == diskseq)
        {
            end(host, claim, id, diskseq).map_err(fenced)?;
            withdraw(claims, &claim.svc)?;
            return Ok(Some(id));
        }
        let mapped: Vec<u32> = image_mappings(host, &claim.image)?
            .iter()
            .map(|mapped| mapped.id)
            .collect();
        if claim.lifetime().is_none() && !mapped.is_empty() {
            return Err(fenced(format!(
                "{} is mapped at {mapped:?}, which nothing proves its map's",
                claim.image
            )));
        }
    }
    withdraw(claims, &claim.svc)?;
    Ok(None)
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

/// The mapping `rbd` reported for the claim's map, pinned: the image's one mapping, as the claim's image, made after
/// the claim. Its lifetime is read here, once, and recorded before anything uses the device.
fn check(host: &WsHost<'_>, claims: &OwnedFd, claim: &Claim) -> Result<(u32, u64, Pin), String> {
    let id = reported(claims, &claim.svc)?
        .ok_or_else(|| format!("rbd mapped {} and reported no device", claim.image))?;
    let pin = host.volumes.pin(id)?;
    match image_mappings(host, &claim.image)?.as_slice() {
        [only] if only.id == id && only.is(claim) && only.diskseq > claim.after => {
            Ok((id, only.diskseq, pin))
        }
        listed => Err(format!(
            "rbd mapped {} at /dev/rbd{id}, which the kernel does not list as its one new mapping: {listed:?}",
            claim.image
        )),
    }
}

/// Maps workspace `svc`'s volume `image` for its `generation` and publishes its claim; answers the device.
///
/// A live claim of the workspace is refused; any other claim of it is settled first, and an image mapped with no
/// claim of its own is refused. A map that fails, or whose mapping cannot be checked or recorded, is settled at once.
pub fn ws_map(
    host: &WsHost<'_>,
    svc: &str,
    generation: u64,
    image: &str,
) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let image = image_ok(&svc, image)?;
    let (claims, lock) = host.ready()?;
    if let Some(claim) = read_claim(&claims, &svc)? {
        if live(host, &claim)? {
            return Err(format!(
                "workspace {svc} has a live claim: /dev/rbd{} maps {} for generation {}",
                claim.device.unwrap_or_default(),
                claim.image,
                claim.generation
            ));
        }
        settle(host, &claims, &claim)?;
    }
    if let Some(mapped) = image_mappings(host, &image)?.first() {
        return Err(format!(
            "{image} is mapped already at /dev/rbd{} with no claim of workspace {svc}: left alone",
            mapped.id
        ));
    }
    let mut claim = Claim {
        image_id: exclusive(host, &image)?,
        boot: boot(host)?,
        after: mappings(host)?
            .iter()
            .map(|mapped| mapped.diskseq)
            .max()
            .unwrap_or(0),
        svc,
        generation,
        image,
        device: None,
        diskseq: None,
    };
    let out = rustix::fs::openat(
        &claims,
        format!(".{}.map", claim.svc),
        WRITE,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|error| format!("the map output of workspace {}: {error}", claim.svc))?;
    publish(&claims, &claim)?;
    let mapped = host
        .volumes
        .map(&claim.image, lock.as_fd(), out)
        .and_then(|()| check(host, &claims, &claim))
        .and_then(|(id, diskseq, pin)| {
            claim.device = Some(id);
            claim.diskseq = Some(diskseq);
            let published = publish(&claims, &claim);
            drop(pin);
            published.map(|()| id)
        });
    match mapped {
        Ok(id) => Ok(
            json!({ "device": format!("/dev/rbd{id}"), "imageId": claim.image_id, "generation": generation })
                .to_string(),
        ),
        Err(why) => Err(match settle(host, &claims, &claim) {
            Ok(_) => why,
            Err(also) => format!("{why}; {also}"),
        }),
    }
}

/// Unmaps workspace `svc`'s proven mapping once nothing holds it, and withdraws its claim ([`settle`]). No claim: the
/// helper maps nothing of it, and nothing is touched.
pub fn ws_unmap(host: &WsHost<'_>, svc: &str) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let (claims, _lock) = host.ready()?;
    let unmapped = match read_claim(&claims, &svc)? {
        Some(claim) => settle(host, &claims, &claim)?,
        None => None,
    };
    Ok(json!({ "unmapped": unmapped.map(|id| format!("/dev/rbd{id}")) }).to_string())
}

/// Settles every claim that is not live: a crash's proven map unmapped, a stale claim withdrawn. Only claims are
/// looked at: a mapping no claim names is never touched. The answer names the workspaces swept and those fenced
/// (an unreadable claim among them), with why.
pub fn ws_sweep(host: &WsHost<'_>) -> Result<String, String> {
    let (claims, _lock) = host.ready()?;
    let mut names = Vec::new();
    let mut dir =
        rustix::fs::Dir::read_from(&claims).map_err(|error| format!("the claims: {error}"))?;
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|error| format!("the claims: {error}"))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    let (mut swept, mut fenced) = (Vec::new(), Vec::new());
    // A `.part` file a crash left is no claim: the claim it would have replaced stands.
    for svc in names.iter().filter_map(|name| name.strip_suffix(".json")) {
        let settled = svc_ok(svc).and_then(|svc| {
            let Some(claim) = read_claim(&claims, &svc)? else {
                return Ok(None);
            };
            if live(host, &claim)? {
                return Ok(None);
            }
            settle(host, &claims, &claim).map(Some)
        });
        match settled {
            Ok(Some(unmapped)) => swept.push(
                json!({ "svc": svc, "unmapped": unmapped.map(|id| format!("/dev/rbd{id}")) }),
            ),
            Ok(None) => {}
            Err(why) => fenced.push(json!({ "svc": svc, "why": why })),
        }
    }
    Ok(json!({ "swept": swept, "fenced": fenced }).to_string())
}
