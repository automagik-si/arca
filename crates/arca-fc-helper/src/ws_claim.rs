//! A workspace's data volume on this host: the helper's claim on its mapped RBD image (`ws-map`, `ws-unmap`,
//! `ws-sweep`).
//!
//! A workspace volume is the Incus custom block volume `ws-<svc>` of its tenant's project, the RBD image
//! `custom_arcak-t-<tenant>_ws-<svc>.block` in pool `incus` ([`image_ok`]). `ws-map` maps it with krbd `--exclusive`,
//! after enabling the image's `exclusive-lock` when it lacks it, so no other Ceph client writes it while it is mapped;
//! it checks in the kernel's mapping list that the device is that image, then publishes the workspace's claim
//! `<svc>.json` ([`Claim`]): written, fsynced, renamed into place, its folder fsynced. The claim is what every later
//! step of that workspace reads its device from. A claim that cannot be read refuses every map and unmap of its
//! workspace, touching nothing. Every step holds one host lock ([`WS_LOCK`]), so two maps of one workspace have one
//! winner.
//!
//! The host carries mappings that are not the helper's. So the claim is published once before the map, naming the
//! image, its id, the host's boot and the largest disk sequence number of the host's mappings then, but no device
//! yet; the map process holds the host lock until it ends, even past the helper. Recovery acts only on a
//! mapping a claim proves: that image with that id, the image itself, mapped once, in the claim's boot, and either
//! the claim's own device and disk sequence number, or, for a map that never named its device, a mapping made after
//! the claim. A map that failed proves none. A mapping no claim names is never unmapped, whatever its image; a device
//! number is never trusted alone, since the kernel reuses numbers; the unmap names the device checked once more right
//! before it; every doubt is refused and reported (`settle`).

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;

/// The helper's workspace state, root's alone (0700).
pub const WS_STATE: &str = "/var/lib/arca-ws";
/// In [`WS_STATE`]: the claims, one `<svc>.json` per mapped (or being mapped) workspace volume, root's alone (0700).
pub const CLAIMS: &str = "run";
/// In [`WS_STATE`]: the lock every map, unmap and sweep holds throughout.
pub const WS_LOCK: &str = "ws.lock";
/// Where the host's kernel lists its krbd mappings.
pub const RBD_DEVICES: &str = "/sys/bus/rbd/devices";
/// Where the kernel lists its block devices by number, each with its disk sequence number (`diskseq`).
pub const BLOCKS: &str = "/sys/dev/block";
/// This boot's id.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
/// The tool that maps and unmaps.
pub const RBD: &str = "rbd";
/// The Ceph pool a workspace volume is in, and the Ceph client the helper maps as.
pub const WS_POOL: &str = "incus";
pub const CEPH_ID: &str = "incus";
/// The longest one `rbd` call may take: a map waits while Ceph breaks a dead client's lock.
pub const RBD_WAIT: Duration = Duration::from_secs(120);
/// The largest claim file read.
const CLAIM_MAX: u64 = 4096;

fn hex(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A workspace's id as the helper takes it: 32 lowercase hex digits.
pub fn svc_ok(svc: &str) -> Result<String, String> {
    if svc.len() == 32 && hex(svc) {
        Ok(svc.to_string())
    } else {
        Err(format!("{svc:?} is not a workspace id"))
    }
}

/// The image of workspace `svc`'s volume: `custom_arcak-t-<tenant>_ws-<svc>.block`, the tenant id 8 characters of
/// lowercase base32; nothing else, so no other image of the pool can be named.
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

/// The host's RBD steps: [`RbdTool`] runs `rbd`; the tests give a fake one.
pub trait Volumes: Sync {
    fn info(&self, image: &str) -> Result<ImageInfo, String>;
    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String>;
    /// Maps `incus/<image>` exclusively; the device path `rbd` printed. The map process keeps `lock`, the host lock,
    /// until it ends: should the helper die first, no other step runs while that map may still map.
    fn map(&self, image: &str, lock: BorrowedFd<'_>) -> Result<String, String>;
    /// Unmaps `target`, a device path.
    fn unmap(&self, target: &str) -> Result<(), String>;
    /// The processes that hold the mapping `id` (its number in [`RBD_DEVICES`]) open.
    fn holders(&self, id: &str) -> Result<Vec<u32>, String>;
}

/// The real [`Volumes`]: `rbd` as the Ceph client [`CEPH_ID`], the kernel's mapping list and `/proc`.
pub struct RbdTool {
    pub program: PathBuf,
    pub devices: PathBuf,
    pub proc: PathBuf,
}

impl RbdTool {
    pub fn host() -> Self {
        Self {
            program: PathBuf::from(RBD),
            devices: PathBuf::from(RBD_DEVICES),
            proc: PathBuf::from("/proc"),
        }
    }

    /// Runs `rbd --id incus <args>` for at most [`RBD_WAIT`], with `stdin`; what it printed.
    fn run(&self, args: &[&str], stdin: Stdio) -> Result<String, String> {
        let mut child = std::process::Command::new(&self.program)
            .args(["--id", CEPH_ID])
            .args(args)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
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
                    return Err(format!(
                        "rbd {}: no answer in {} s",
                        args.join(" "),
                        RBD_WAIT.as_secs()
                    ));
                }
                Err(error) => return Err(format!("rbd {}: {error}", args.join(" "))),
            }
        };
        let (mut out, mut err) = (String::new(), String::new());
        if let Some(mut pipe) = child.stdout.take() {
            let _ = pipe.read_to_string(&mut out);
        }
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut err);
        }
        if status.success() {
            Ok(out)
        } else {
            Err(format!("rbd {} ({status}): {}", args.join(" "), err.trim()))
        }
    }
}

impl Volumes for RbdTool {
    fn info(&self, image: &str) -> Result<ImageInfo, String> {
        let text = self.run(
            &["info", "--format", "json", &format!("{WS_POOL}/{image}")],
            Stdio::null(),
        )?;
        serde_json::from_str(&text).map_err(|error| format!("rbd info {image}: {error}"))
    }

    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String> {
        self.run(
            &[
                "feature",
                "enable",
                &format!("{WS_POOL}/{image}"),
                "exclusive-lock",
            ],
            Stdio::null(),
        )
        .map(|_| ())
    }

    /// The map's standard input is the host lock.
    fn map(&self, image: &str, lock: BorrowedFd<'_>) -> Result<String, String> {
        let lock = lock
            .try_clone_to_owned()
            .map_err(|error| format!("the host lock: {error}"))?;
        self.run(
            &[
                "device",
                "map",
                "--exclusive",
                &format!("{WS_POOL}/{image}"),
            ],
            Stdio::from(lock),
        )
        .map(|out| out.trim().to_string())
    }

    fn unmap(&self, target: &str) -> Result<(), String> {
        self.run(&["device", "unmap", target], Stdio::null())
            .map(|_| ())
    }

    /// Every process with an open file that is the mapping's block device, by its number, whatever its path. A process
    /// or descriptor gone meanwhile holds nothing; any other failure to look is no answer.
    fn holders(&self, id: &str) -> Result<Vec<u32>, String> {
        let number = |file: &str| -> Result<u32, String> {
            let path = self.devices.join(id).join(file);
            fs::read_to_string(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?
                .trim()
                .parse()
                .map_err(|_| format!("{}: not a number", path.display()))
        };
        let device = rustix::fs::makedev(number("major")?, number("minor")?);
        let mut held = Vec::new();
        let processes = fs::read_dir(&self.proc)
            .map_err(|error| format!("{}: {error}", self.proc.display()))?;
        let gone = |error: &std::io::Error| {
            error.kind() == std::io::ErrorKind::NotFound
                || error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error())
        };
        for process in processes {
            let process = process.map_err(|error| format!("{}: {error}", self.proc.display()))?;
            let Some(pid) = process
                .file_name()
                .to_str()
                .and_then(|pid| pid.parse::<u32>().ok())
            else {
                continue;
            };
            let files = match fs::read_dir(process.path().join("fd")) {
                Ok(files) => files,
                Err(error) if gone(&error) => continue,
                Err(error) => return Err(format!("{}: {error}", process.path().display())),
            };
            for file in files {
                let path = match file {
                    Ok(file) => file.path(),
                    Err(error) if gone(&error) => break,
                    Err(error) => return Err(format!("{}: {error}", process.path().display())),
                };
                match fs::metadata(&path) {
                    Ok(meta) if meta.file_type().is_block_device() && meta.rdev() == device => {
                        held.push(pid);
                        break;
                    }
                    Ok(_) => {}
                    Err(error) if gone(&error) => {}
                    Err(error) => return Err(format!("{}: {error}", path.display())),
                }
            }
        }
        Ok(held)
    }
}

/// Where the claims and mappings are, and who does the RBD steps.
pub struct WsHost<'a> {
    pub state: PathBuf,
    pub devices: PathBuf,
    /// [`BLOCKS`].
    pub blocks: PathBuf,
    /// [`BOOT_ID`].
    pub boot: PathBuf,
    pub volumes: &'a dyn Volumes,
}

/// Makes folder `path` and its missing parents (0700), each new one's entry fsynced in its parent, so a claim
/// published in it survives a power cut.
fn made(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;
    if fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("{}: no parent folder", path.display()))?;
    made(parent)?;
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(format!("{}: {error}", path.display()));
        }
        _ => {}
    }
    fs::File::open(parent)
        .and_then(|folder| folder.sync_all())
        .map_err(|error| format!("{}: {error}", parent.display()))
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

impl WsHost<'_> {
    /// The claims' folder, made root's alone when missing, and the host lock, held until the answer is dropped.
    fn ready(&self) -> Result<(PathBuf, rustix::fd::OwnedFd), String> {
        use rustix::fs::{FlockOperation, Mode, OFlags};
        let claims = self.state.join(CLAIMS);
        made(&claims)?;
        crate::folder(&self.state, 0o700)?;
        crate::folder(&claims, 0o700)?;
        let me = rustix::process::geteuid().as_raw();
        for folder in [&self.state, &claims] {
            let meta = fs::symlink_metadata(folder)
                .map_err(|error| format!("{}: {error}", folder.display()))?;
            if !meta.is_dir() || meta.uid() != me {
                return Err(format!(
                    "{} must be a folder of the helper's own",
                    folder.display()
                ));
            }
        }
        let path = self.state.join(WS_LOCK);
        let lock = rustix::fs::open(
            &path,
            OFlags::RDONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .and_then(|lock| rustix::fs::flock(&lock, FlockOperation::LockExclusive).map(|()| lock))
        .map_err(|error| format!("{}: {error}", path.display()))?;
        Ok((claims, lock))
    }
}

/// A workspace's claim on its volume's mapping, `<svc>.json` in [`CLAIMS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Claim {
    pub svc: String,
    pub generation: u64,
    pub pool: String,
    pub image: String,
    pub image_id: String,
    /// The host's boot the map ran in: a mapping of another boot is never this claim's.
    pub boot: String,
    /// The largest disk sequence number of the host's mappings when the map began: the map's own mapping has a larger
    /// one.
    pub after: u64,
    /// The mapping's device, `/dev/rbd<N>`. None while its map is under way, after a crash left it, or after it
    /// failed: only recovery (`settle`) acts on such a claim; no other step may take a device from it.
    #[serde(deserialize_with = "Option::deserialize")]
    pub device: Option<String>,
    /// The mapping's disk sequence number, with its device: that mapping's lifetime, not any later one at that number.
    #[serde(deserialize_with = "Option::deserialize")]
    pub diskseq: Option<u64>,
    /// The map ended without a mapping proven its own: no mapping is this claim's. Recovery unmaps nothing for it
    /// and withdraws it once its image is mapped no more.
    pub fenced: bool,
}

/// A claim as read from its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimRead {
    Absent,
    Claim(Claim),
    /// There, but not a claim this helper wrote for that workspace: why.
    Unreadable(String),
}

/// The number of a device path `/dev/rbd<N>`.
fn device_number(device: &str) -> Option<&str> {
    device
        .strip_prefix("/dev/rbd")
        .filter(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Workspace `svc`'s claim in the folder `claims`. A file that is not a plain file of the helper's, closed to everyone
/// else, or does not hold a claim of that workspace's own image, is unreadable, never absent.
pub fn read_claim(claims: &Path, svc: &str) -> ClaimRead {
    use rustix::fs::{Mode, OFlags};
    let path = claims.join(format!("{svc}.json"));
    let unreadable = |why: &dyn std::fmt::Display| {
        ClaimRead::Unreadable(format!(
            "the claim {} cannot be read ({why}): every map and unmap of workspace {svc} is refused until it is repaired",
            path.display()
        ))
    };
    let file = match rustix::fs::open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(file) => fs::File::from(file),
        Err(rustix::io::Errno::NOENT) => return ClaimRead::Absent,
        Err(error) => return unreadable(&error),
    };
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(error) => return unreadable(&error),
    };
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
        || meta.len() > CLAIM_MAX
    {
        return unreadable(&"not a plain file of the helper's own, closed to others");
    }
    let mut text = String::new();
    if let Err(error) = (&file).take(CLAIM_MAX).read_to_string(&mut text) {
        return unreadable(&error);
    }
    let claim: Claim = match serde_json::from_str(&text) {
        Ok(claim) => claim,
        Err(error) => return unreadable(&error),
    };
    if claim.svc != svc
        || claim.pool != WS_POOL
        || image_ok(svc, &claim.image).is_err()
        || !hex(&claim.image_id)
        || !boot_ok(&claim.boot)
        || claim.device.is_some() != claim.diskseq.is_some()
        || (claim.fenced && claim.device.is_some())
        || claim
            .device
            .as_deref()
            .is_some_and(|device| device_number(device).is_none())
    {
        return unreadable(&"it is not a claim of this workspace's own volume");
    }
    ClaimRead::Claim(claim)
}

/// Writes `claim` durably: a new file, fsynced, renamed over the old one, the folder fsynced.
fn publish(claims: &Path, claim: &Claim) -> Result<(), String> {
    let path = claims.join(format!("{}.json", claim.svc));
    let part = claims.join(format!(".{}.part", claim.svc));
    let failed = |error: &dyn std::fmt::Display| format!("the claim {}: {error}", path.display());
    let _ = fs::remove_file(&part);
    let text = serde_json::to_string(claim).map_err(|error| failed(&error))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&part)
        .map_err(|error| failed(&error))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&part, &path))
        .and_then(|()| fs::File::open(claims)?.sync_all())
        .map_err(|error| {
            let _ = fs::remove_file(&part);
            failed(&error)
        })
}

/// Removes workspace `svc`'s claim durably.
fn withdraw(claims: &Path, svc: &str) -> Result<(), String> {
    let path = claims.join(format!("{svc}.json"));
    match fs::remove_file(&path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("the claim {}: {error}", path.display()));
        }
        _ => {}
    }
    fs::File::open(claims)
        .and_then(|folder| folder.sync_all())
        .map_err(|error| format!("{}: {error}", claims.display()))
}

/// One krbd mapping as the kernel lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// Its number: the device is `/dev/rbd<id>`.
    pub id: String,
    pub pool: String,
    pub namespace: String,
    pub image: String,
    pub image_id: String,
    pub snap: String,
    /// Its disk sequence number: the kernel gives each new disk a larger one, so it names this mapping's lifetime
    /// in this boot, and a later mapping at the same number has a larger one.
    pub diskseq: u64,
}

/// The mapping `id` in the host's list; `None` when it is not there (any more).
fn mapping(host: &WsHost<'_>, id: &str) -> Result<Option<Mapping>, String> {
    let folder = host.devices.join(id);
    let read = |file: &str, required: bool| -> Result<Option<String>, String> {
        match fs::read_to_string(folder.join(file)) {
            Ok(text) => Ok(Some(text.trim_end_matches('\n').to_string())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => Ok(None),
            Err(error) => Err(format!("{}: {error}", folder.join(file).display())),
        }
    };
    if fs::symlink_metadata(&folder)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    let field = |file: &str| read(file, true).map(Option::unwrap_or_default);
    let block = format!("{}:{}", field("major")?, field("minor")?);
    let path = host.blocks.join(block).join("diskseq");
    let diskseq = fs::read_to_string(&path)
        .map_err(|error| format!("{}: {error}", path.display()))?
        .trim()
        .parse()
        .map_err(|_| format!("{}: not a number", path.display()))?;
    Ok(Some(Mapping {
        id: id.to_string(),
        pool: field("pool")?,
        // A kernel without namespaces has the default one only.
        namespace: read("pool_ns", false)?.unwrap_or_default(),
        image: field("name")?,
        image_id: field("image_id")?,
        snap: field("current_snap")?,
        diskseq,
    }))
}

/// Every krbd mapping of the host. The list missing from a sysfs that is there means krbd is not loaded: none.
pub fn mappings(host: &WsHost<'_>) -> Result<Vec<Mapping>, String> {
    let devices = &host.devices;
    let entries = match fs::read_dir(devices) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let bus = devices.parent().and_then(Path::parent);
            return match bus.map(fs::symlink_metadata) {
                Some(Ok(meta)) if meta.is_dir() => Ok(Vec::new()),
                _ => Err(format!(
                    "{}: {error}, and no sysfs bus above it",
                    devices.display()
                )),
            };
        }
        Err(error) => return Err(format!("{}: {error}", devices.display())),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", devices.display()))?;
        let id = entry.file_name().to_string_lossy().into_owned();
        if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!(
                "{}: {id:?} is not a mapping's number",
                devices.display()
            ));
        }
        found.extend(mapping(host, &id)?);
    }
    Ok(found)
}

impl Mapping {
    /// Whether this is the claim's image as mapped by a workspace: its pool, the default namespace, its name and id,
    /// the image itself (no snapshot).
    fn is(&self, claim: &Claim) -> bool {
        self.pool == WS_POOL
            && self.namespace.is_empty()
            && self.image == claim.image
            && self.image_id == claim.image_id
            && self.snap == "-"
    }
}

/// How a claim's image is mapped on this host.
enum Found {
    /// Not at all: the claim is stale.
    Nothing,
    /// Once, exactly as the claim names it, in its boot, and either at its device and disk sequence number, or made
    /// after it when it names no device and is not fenced.
    Proven(Mapping),
    /// Some other way: why. Nothing of it is touched.
    Ambiguous(String),
}

fn find(host: &WsHost<'_>, claim: &Claim) -> Result<Found, String> {
    let boot = boot(host)?;
    let ours = |mapped: &Mapping| {
        mapped.is(claim)
            && boot == claim.boot
            && !claim.fenced
            && match (&claim.device, claim.diskseq) {
                (Some(device), Some(diskseq)) => {
                    device_number(device) == Some(mapped.id.as_str()) && mapped.diskseq == diskseq
                }
                (None, None) => mapped.diskseq > claim.after,
                _ => false,
            }
    };
    let named: Vec<Mapping> = mappings(host)?
        .into_iter()
        .filter(|mapped| {
            mapped.pool == WS_POOL && mapped.namespace.is_empty() && mapped.image == claim.image
        })
        .collect();
    Ok(match named.as_slice() {
        [] => Found::Nothing,
        [only] if ours(only) => Found::Proven(only.clone()),
        _ => Found::Ambiguous(format!(
            "{} is mapped as {named:?} in boot {boot}, which its claim {claim:?} does not prove its own",
            claim.image
        )),
    })
}

/// Ends what `claim` holds and withdraws it; the device unmapped, if any. Its image's mapping is unmapped only when it
/// is proven the claim's own ([`find`]), no process holds it, and right before the unmap the kernel still lists that
/// number as that very mapping (its image, id and disk sequence number); the unmap names that device. A claim whose
/// image is not mapped is stale and withdrawn, whatever its device number maps now; one whose image is still mapped
/// after the unmap (a mapping that replaced it) is refused. Anything else is refused and reported, the mapping and the
/// claim left as they are.
fn settle(host: &WsHost<'_>, claims: &Path, claim: &Claim) -> Result<Option<String>, String> {
    let fenced = |why: String| {
        format!(
            "workspace {}: {why}: left mapped, its claim kept",
            claim.svc
        )
    };
    let mapped = match find(host, claim)? {
        Found::Nothing => {
            withdraw(claims, &claim.svc)?;
            return Ok(None);
        }
        Found::Ambiguous(why) => return Err(fenced(why)),
        Found::Proven(mapped) => mapped,
    };
    let device = format!("/dev/rbd{}", mapped.id);
    let held = host.volumes.holders(&mapped.id)?;
    if !held.is_empty() {
        return Err(fenced(format!("{device} is held by pids {held:?}")));
    }
    if mapping(host, &mapped.id)?.as_ref() != Some(&mapped) {
        return Err(fenced(format!(
            "{device} changed between the check and the unmap"
        )));
    }
    host.volumes
        .unmap(&device)
        .map_err(|why| fenced(format!("the unmap of {device} failed: {why}")))?;
    if !matches!(find(host, claim)?, Found::Nothing) {
        return Err(fenced(format!(
            "{} is still mapped after its unmap",
            claim.image
        )));
    }
    withdraw(claims, &claim.svc)?;
    Ok(Some(device))
}

/// Maps workspace `svc`'s volume `image` for its `generation`, and publishes its claim; answers the device.
///
/// Before the map, the claim is published without a device: a crash from then on leaves a map that claim proves
/// (this image, this image id, this boot, made after it), which the next map of the workspace or [`ws_sweep`] ends.
/// A map that fails, or whose device the kernel does not list as that image made after the claim, proves no mapping
/// its own: its claim is fenced, and withdrawn once nothing of its image is mapped.
pub fn ws_map(
    host: &WsHost<'_>,
    svc: &str,
    generation: u64,
    image: &str,
) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let image = image_ok(&svc, image)?;
    let (claims, lock) = host.ready()?;
    match read_claim(&claims, &svc) {
        ClaimRead::Unreadable(why) => return Err(why),
        ClaimRead::Absent => {}
        ClaimRead::Claim(claim) => {
            if claim.device.is_some() && matches!(find(host, &claim)?, Found::Proven(_)) {
                return Err(format!(
                    "workspace {svc} has a live claim: {} maps {} for generation {}",
                    claim.device.unwrap_or_default(),
                    claim.image,
                    claim.generation
                ));
            }
            settle(host, &claims, &claim)?;
        }
    }
    if let Some(mapped) = mappings(host)?
        .iter()
        .find(|mapped| mapped.pool == WS_POOL && mapped.image == image)
    {
        return Err(format!(
            "{image} is mapped already at /dev/rbd{} with no claim of workspace {svc}: left alone",
            mapped.id
        ));
    }
    let mut info = host.volumes.info(&image)?;
    if !info
        .features
        .iter()
        .any(|feature| feature == "exclusive-lock")
    {
        host.volumes.enable_exclusive_lock(&image)?;
        let again = host.volumes.info(&image)?;
        if again.id != info.id
            || !again
                .features
                .iter()
                .any(|feature| feature == "exclusive-lock")
        {
            return Err(format!(
                "{image}: its exclusive lock is not enabled after enabling it"
            ));
        }
        info = again;
    }
    if !hex(&info.id) {
        return Err(format!("{image}: rbd names the image id {:?}", info.id));
    }
    let mut claim = Claim {
        svc: svc.clone(),
        generation,
        pool: WS_POOL.to_string(),
        image: image.clone(),
        image_id: info.id,
        boot: boot(host)?,
        after: mappings(host)?
            .iter()
            .map(|mapped| mapped.diskseq)
            .max()
            .unwrap_or_default(),
        device: None,
        diskseq: None,
        fenced: false,
    };
    publish(&claims, &claim)?;
    let checked = host.volumes.map(&image, lock.as_fd()).and_then(|device| {
        let refused =
            || format!("rbd mapped {image} at {device:?}, which the kernel does not list as it");
        let number = device_number(&device).ok_or_else(refused)?;
        match mapping(host, number)? {
            Some(mapped) if mapped.is(&claim) && mapped.diskseq > claim.after => Ok(mapped),
            _ => Err(refused()),
        }
    });
    let mapped = match checked {
        Ok(mapped) => mapped,
        Err(why) => {
            // The map ended without a mapping proven its own: nothing mapped of its image is this claim's.
            claim.fenced = true;
            return Err(
                match publish(&claims, &claim).and_then(|()| settle(host, &claims, &claim)) {
                    Ok(_) => why,
                    Err(also) => format!("{why}; {also}"),
                },
            );
        }
    };
    let device = format!("/dev/rbd{}", mapped.id);
    claim.device = Some(device.clone());
    claim.diskseq = Some(mapped.diskseq);
    publish(&claims, &claim)?;
    Ok(
        json!({ "device": device, "imageId": claim.image_id, "generation": generation })
            .to_string(),
    )
}

/// Unmaps workspace `svc`'s volume and removes its claim, as `settle` does: only its own proven mapping, once
/// nothing holds it. No claim: nothing of it is mapped by the helper, and nothing is touched.
pub fn ws_unmap(host: &WsHost<'_>, svc: &str) -> Result<String, String> {
    let svc = svc_ok(svc)?;
    let (claims, _lock) = host.ready()?;
    match read_claim(&claims, &svc) {
        ClaimRead::Unreadable(why) => Err(why),
        ClaimRead::Absent => Ok(json!({ "unmapped": null }).to_string()),
        ClaimRead::Claim(claim) => {
            let unmapped = settle(host, &claims, &claim)?;
            Ok(json!({ "unmapped": unmapped }).to_string())
        }
    }
}

/// Ends the maps a crash left before their claim named a device: `settle` for each claim without one. A claim with
/// a device is never this verb's, and a mapping no claim names is never touched, whatever its image or number. The
/// answer names the workspaces swept and those refused (an unreadable claim among them), with why.
pub fn ws_sweep(host: &WsHost<'_>) -> Result<String, String> {
    let (claims, _lock) = host.ready()?;
    let mut files = Vec::new();
    for entry in fs::read_dir(&claims).map_err(|error| format!("{}: {error}", claims.display()))? {
        let entry = entry.map_err(|error| format!("{}: {error}", claims.display()))?;
        files.push(entry.file_name().to_string_lossy().into_owned());
    }
    files.sort();
    let (mut swept, mut fenced) = (Vec::new(), Vec::new());
    // A `.part` file a crash left is no claim: the claim it would have replaced stands.
    for svc in files.iter().filter_map(|file| file.strip_suffix(".json")) {
        let claim = match svc_ok(svc).map(|svc| read_claim(&claims, &svc)) {
            Err(why) | Ok(ClaimRead::Unreadable(why)) => {
                fenced.push(json!({ "svc": svc, "why": why }));
                continue;
            }
            Ok(ClaimRead::Absent) => continue,
            Ok(ClaimRead::Claim(claim)) => claim,
        };
        if claim.device.is_some() {
            continue;
        }
        match settle(host, &claims, &claim) {
            Ok(_) => swept.push(claim.svc),
            Err(why) => fenced.push(json!({ "svc": claim.svc, "why": why })),
        }
    }
    Ok(json!({ "swept": swept, "fenced": fenced }).to_string())
}
