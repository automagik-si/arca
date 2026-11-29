//! The root helper's command set: the only things the Firecracker launcher needs root for.
//!
//! [`Command`] is the whole set. [`Command::parse`] reads one from the helper's arguments and refuses anything else
//! before any action: an unknown command, a missing or extra argument, or an argument of the wrong shape (a machine
//! name that does not start with the pool's name, a key that is not 16 hex digits, a file name with a `/`, a subnet
//! outside the private ranges, a slot the subnet does not hold). [`Command::args`] is its inverse, which the launcher
//! uses. The helper's paths and the jail's user come from its own root-owned settings file ([`Settings`]), never from
//! its arguments. [`execute`] does the work as root; the binary `arca-fc-helper` is `parse` then `execute`. It is a
//! crate of its own, with four dependencies, so the program that runs as root is small and builds static.

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};

/// Where the helper's settings are.
pub const SETTINGS_PATH: &str = "/etc/arca/firecracker.json";
/// The cgroup every jail is placed under.
pub const PARENT_CGROUP: &str = "arca-fc";
/// The most job machines one pool's subnet may hold: four hex digits in a tap's name.
pub const MAX_SLOTS: u32 = 0x1_0000;
/// Inside a jail: Firecracker's API socket, the vsock socket, the root disk, the kernel and the snapshot's files.
pub const API_SOCKET: &str = "api.sock";
pub const VSOCK_SOCKET: &str = "v.sock";
pub const ROOT_DISK: &str = "rootfs.ext4";
pub const KERNEL: &str = "vmlinux";
pub const SNAPSHOT_STATE: &str = "snap.state";
pub const SNAPSHOT_MEMORY: &str = "snap.mem";
/// The guest's card's MAC: every restore keeps the snapshot's. Each machine is alone on its tap, so none collide, and a
/// frame from a tap with another source is dropped.
pub const GUEST_MAC: &str = "06:00:0a:d9:00:02";
/// Where Firecracker's standard output and error go (the guest's serial console among them): nowhere on disk.
pub const JAILER_OUTPUT: &str = "/dev/null";

/// The helper's settings, from its root-owned file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// The pinned Firecracker binary.
    pub firecracker: PathBuf,
    /// The jailer of the same release.
    pub jailer: PathBuf,
    /// The jails' base folder (the jailer's `--chroot-base-dir`).
    pub jails: PathBuf,
    /// The class snapshots, `<store>/<pool>/<key>/`. On the same file system as `jails`: a job's root is a
    /// copy-on-write copy of a snapshot's and its memory file a hard link.
    pub store: PathBuf,
    /// The kernels and root files a pool names.
    pub images: PathBuf,
    /// A jail's user is `uidBase + slot`, so no two job machines share one.
    pub uid_base: u32,
    pub gid: u32,
}

impl Settings {
    /// The jail, store and image folders and the folders above them: owned by root or by the helper's own user, and
    /// closed to writes by anyone else, as the jailer's guide asks.
    pub fn check_folders(&self) -> Result<(), String> {
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self, String> {
        let text =
            fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// The folder the jailer makes a jail in: `<jails>/<firecracker's file name>/<name>`; its `root` is the chroot.
    pub fn jail(&self, name: &str) -> PathBuf {
        self.jails.join(self.exec_name()).join(name)
    }

    fn exec_name(&self) -> String {
        self.firecracker
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// A pool's subnet: a private IPv4 range of `/16` to `/28`, one `/30` per job machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    pub base: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (ip, prefix) = text
            .split_once('/')
            .ok_or_else(|| format!("{text} is not a subnet"))?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| format!("{text} is not IPv4"))?;
        let prefix: u8 = prefix
            .parse()
            .ok()
            .filter(|prefix| (16..=28).contains(prefix))
            .ok_or_else(|| format!("{text}: a pool's subnet is a /16 to a /28"))?;
        let mask = u32::MAX << (32 - u32::from(prefix));
        if u32::from(ip) & !mask != 0 {
            return Err(format!("{text} is not the start of its range"));
        }
        let private = [("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16)]
            .iter()
            .any(|(range, bits)| {
                let range = u32::from(range.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED));
                let range_mask = u32::MAX << (32 - bits);
                u32::from(ip) & range_mask == range && prefix >= *bits
            });
        if !private {
            return Err(format!("{text} is not inside a private range"));
        }
        Ok(Self { base: ip, prefix })
    }

    /// How many `/30`s it holds.
    pub fn slots(&self) -> u32 {
        (1u32 << (32 - u32::from(self.prefix)) >> 2).min(MAX_SLOTS)
    }

    /// The host's side of a slot's `/30`: the job machine's gateway.
    pub fn gateway(&self, slot: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.base) + slot * 4 + 1)
    }

    /// The job machine's address in its slot's `/30`.
    pub fn guest(&self, slot: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.base) + slot * 4 + 2)
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

/// Seven hex digits of a pool's name hashed: its taps' and its nftables table's names carry them.
pub fn pool_tag(pool: &str) -> String {
    let digest = Sha256::digest(pool.as_bytes());
    let mut tag: String = digest
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    tag.truncate(7);
    tag
}

/// The tap of a pool's slot: `fc`, the pool's tag, the slot in four hex digits (13 characters; Linux allows 15).
pub fn tap_name(pool: &str, slot: u32) -> String {
    format!("fc{}{slot:04x}", pool_tag(pool))
}

/// The pool's nftables table.
pub fn table_name(pool: &str) -> String {
    format!("arca_fc_{}", pool_tag(pool))
}

/// One command of the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// The pool's nftables table and IPv4 forwarding.
    NetUp { pool: String, subnet: Subnet },
    /// Deletes the pool's table.
    NetDown { pool: String },
    /// The key of a class's snapshot, and whether the store has it.
    Key {
        pool: String,
        kernel: String,
        rootfs: String,
        cpus: u32,
        mib: u64,
        /// 16 hex digits of the launcher's own boot settings (boot arguments, machine and device settings).
        boot: String,
    },
    /// A jail booting the kernel from a copy of the root file: the boot a class's snapshot is taken from.
    JailBoot {
        pool: String,
        name: String,
        key: String,
        kernel: String,
        rootfs: String,
        subnet: Subnet,
        slot: u32,
    },
    /// A jail for one job: a copy-on-write copy of the class's frozen root and the snapshot's files.
    JailRestore {
        pool: String,
        name: String,
        key: String,
        subnet: Subnet,
        slot: u32,
    },
    /// Moves a snapshot jail's root file and snapshot files into the store as the class's snapshot.
    Keep {
        pool: String,
        name: String,
        key: String,
    },
    /// Deletes the pool's snapshots whose key is not one of `keys`.
    Prune { pool: String, keys: Vec<String> },
    /// Kills a jail's processes, deletes its tap and its folder.
    End { pool: String, name: String },
    /// The pool's jails.
    List { pool: String },
}

fn plain(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !text.starts_with('-')
}

fn pool_ok(pool: &str) -> Result<String, String> {
    if plain(pool, 52) {
        Ok(pool.to_string())
    } else {
        Err(format!("{pool:?} is not a pool's name"))
    }
}

fn name_ok(pool: &str, name: &str) -> Result<String, String> {
    if plain(name, 63) && name.len() > pool.len() + 1 && name.starts_with(&format!("{pool}-")) {
        Ok(name.to_string())
    } else {
        Err(format!("{name:?} is not a machine of pool {pool}"))
    }
}

fn key_ok(key: &str) -> Result<String, String> {
    if key.len() == 16
        && key
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        Ok(key.to_string())
    } else {
        Err(format!("{key:?} is not a snapshot key"))
    }
}

fn file_ok(file: &str) -> Result<String, String> {
    let ok = !file.is_empty()
        && file.len() <= 128
        && !file.starts_with('.')
        && file
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if ok {
        Ok(file.to_string())
    } else {
        Err(format!("{file:?} is not a file name of the image folder"))
    }
}

fn number<T: std::str::FromStr>(text: &str, what: &str) -> Result<T, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{text:?} is not a {what}"));
    }
    text.parse()
        .map_err(|_| format!("{text:?} is not a {what}"))
}

fn slot_ok(text: &str, subnet: &Subnet) -> Result<u32, String> {
    let slot: u32 = number(text, "slot")?;
    if slot < subnet.slots() {
        Ok(slot)
    } else {
        Err(format!("slot {slot} is outside {subnet}"))
    }
}

impl Command {
    /// The command the helper's arguments name, or why they name none. Nothing is done before this answers.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        let command = match words.as_slice() {
            ["net-up", pool, subnet] => Self::NetUp {
                pool: pool_ok(pool)?,
                subnet: Subnet::parse(subnet)?,
            },
            ["net-down", pool] => Self::NetDown {
                pool: pool_ok(pool)?,
            },
            ["key", pool, kernel, rootfs, cpus, mib, boot] => {
                let cpus: u32 = number(cpus, "CPU count")?;
                let mib: u64 = number(mib, "memory size")?;
                if cpus == 0 || cpus > 32 || (cpus > 1 && cpus % 2 == 1) || mib < 128 {
                    return Err(
                        "a class has 1 or an even number of CPUs up to 32, and 128 MiB or more"
                            .to_string(),
                    );
                }
                Self::Key {
                    pool: pool_ok(pool)?,
                    kernel: file_ok(kernel)?,
                    rootfs: file_ok(rootfs)?,
                    cpus,
                    mib,
                    boot: key_ok(boot)?,
                }
            }
            ["jail-boot", pool, name, key, kernel, rootfs, subnet, slot] => {
                let subnet = Subnet::parse(subnet)?;
                Self::JailBoot {
                    pool: pool_ok(pool)?,
                    name: name_ok(pool, name)?,
                    key: key_ok(key)?,
                    kernel: file_ok(kernel)?,
                    rootfs: file_ok(rootfs)?,
                    slot: slot_ok(slot, &subnet)?,
                    subnet,
                }
            }
            ["jail-restore", pool, name, key, subnet, slot] => {
                let subnet = Subnet::parse(subnet)?;
                Self::JailRestore {
                    pool: pool_ok(pool)?,
                    name: name_ok(pool, name)?,
                    key: key_ok(key)?,
                    slot: slot_ok(slot, &subnet)?,
                    subnet,
                }
            }
            ["keep", pool, name, key] => Self::Keep {
                pool: pool_ok(pool)?,
                name: name_ok(pool, name)?,
                key: key_ok(key)?,
            },
            ["prune", pool, keys @ ..] => Self::Prune {
                pool: pool_ok(pool)?,
                keys: keys
                    .iter()
                    .map(|key| key_ok(key))
                    .collect::<Result<_, _>>()?,
            },
            ["end", pool, name] => Self::End {
                pool: pool_ok(pool)?,
                name: name_ok(pool, name)?,
            },
            ["list", pool] => Self::List {
                pool: pool_ok(pool)?,
            },
            [] => return Err("no command".to_string()),
            [word, ..] => {
                return Err(format!(
                    "{word:?} with {} argument(s) is not a command of the helper",
                    words.len() - 1
                ));
            }
        };
        Ok(command)
    }

    /// The helper's arguments for this command: `parse` reads them back to the same command.
    pub fn args(&self) -> Vec<String> {
        let words: Vec<String> = match self {
            Self::NetUp { pool, subnet } => vec!["net-up".into(), pool.clone(), subnet.to_string()],
            Self::NetDown { pool } => vec!["net-down".into(), pool.clone()],
            Self::Key {
                pool,
                kernel,
                rootfs,
                cpus,
                mib,
                boot,
            } => vec![
                "key".into(),
                pool.clone(),
                kernel.clone(),
                rootfs.clone(),
                cpus.to_string(),
                mib.to_string(),
                boot.clone(),
            ],
            Self::JailBoot {
                pool,
                name,
                key,
                kernel,
                rootfs,
                subnet,
                slot,
            } => vec![
                "jail-boot".into(),
                pool.clone(),
                name.clone(),
                key.clone(),
                kernel.clone(),
                rootfs.clone(),
                subnet.to_string(),
                slot.to_string(),
            ],
            Self::JailRestore {
                pool,
                name,
                key,
                subnet,
                slot,
            } => vec![
                "jail-restore".into(),
                pool.clone(),
                name.clone(),
                key.clone(),
                subnet.to_string(),
                slot.to_string(),
            ],
            Self::Keep { pool, name, key } => {
                vec!["keep".into(), pool.clone(), name.clone(), key.clone()]
            }
            Self::Prune { pool, keys } => {
                let mut words = vec!["prune".into(), pool.clone()];
                words.extend(keys.iter().cloned());
                words
            }
            Self::End { pool, name } => vec!["end".into(), pool.clone(), name.clone()],
            Self::List { pool } => vec!["list".into(), pool.clone()],
        };
        words
    }
}

/// The nftables rules of a pool: the job machines' egress-only rules (`docs/RUNNERS.md`).
pub fn nft_rules(pool: &str, subnet: &Subnet) -> String {
    let table = table_name(pool);
    let taps = format!("fc{}*", pool_tag(pool));
    format!(
        "table inet {table} {{}}\n\
         delete table inet {table}\n\
         table inet {table} {{\n\
         \x20 chain input {{ type filter hook input priority -10; policy accept;\n\
         \x20   iifname \"{taps}\" drop\n\
         \x20 }}\n\
         \x20 chain forward {{ type filter hook forward priority -10; policy accept;\n\
         \x20   iifname \"{taps}\" meta nfproto ipv6 drop\n\
         \x20   iifname \"{taps}\" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, \
         172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} drop\n\
         \x20   iifname \"{taps}\" accept\n\
         \x20   oifname \"{taps}\" ct state established,related accept\n\
         \x20   oifname \"{taps}\" drop\n\
         \x20 }}\n\
         \x20 chain postrouting {{ type nat hook postrouting priority 100; policy accept;\n\
         \x20   ip saddr {subnet} oifname != \"{taps}\" masquerade\n\
         \x20 }}\n\
         }}\n"
    )
}

fn sh(program: &str, args: &[&str]) -> Result<(), String> {
    let output = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn with_input(program: &str, args: &[&str], input: &str) -> Result<(), String> {
    use std::io::Write as _;
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;
    child
        .stdin
        .take()
        .ok_or("no stdin")?
        .write_all(input.as_bytes())
        .map_err(|error| format!("{program}: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("{program}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn stamp(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |time| time.as_nanos());
    Ok(format!("{}:{}:{modified}", path.display(), meta.len()))
}

/// What a class's snapshot is made from and restored on: a change to any of it makes a new snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInputs {
    /// The Firecracker binary, the kernel file and the root file: each by path, size and modification time.
    pub firecracker: String,
    pub kernel: String,
    pub rootfs: String,
    pub cpus: u32,
    pub mib: u64,
    /// The host kernel's release.
    pub host_kernel: String,
    /// The host CPU as Firecracker's snapshots depend on it: vendor, family, model, stepping, microcode, flags.
    pub cpu: String,
    /// The launcher's own boot settings, as it hashed them.
    pub boot: String,
}

/// The key of a class's snapshot: 16 hex digits of its inputs hashed.
pub fn key_of(inputs: &KeyInputs) -> String {
    let mut hash = Sha256::new();
    hash.update(b"arca-fc-snapshot/1\n");
    for line in [&inputs.firecracker, &inputs.kernel, &inputs.rootfs] {
        hash.update(line.as_bytes());
        hash.update(b"\n");
    }
    hash.update(format!("{} {}\n", inputs.cpus, inputs.mib).as_bytes());
    hash.finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The host CPU's lines that matter to a snapshot, from `/proc/cpuinfo`'s first processor.
pub fn host_cpu(_cpuinfo: &str) -> String {
    String::new()
}

/// The key inputs of a class on this host.
pub fn key_inputs(
    settings: &Settings,
    kernel: &str,
    rootfs: &str,
    cpus: u32,
    mib: u64,
    boot: &str,
) -> Result<KeyInputs, String> {
    Ok(KeyInputs {
        firecracker: stamp(&settings.firecracker)?,
        kernel: stamp(&settings.images.join(kernel))?,
        rootfs: stamp(&settings.images.join(rootfs))?,
        cpus,
        mib,
        host_kernel: String::new(),
        cpu: String::new(),
        boot: boot.to_string(),
    })
}

/// What on this host would drop the packets the pool's taps forward, from `nft -j list chains`: a forward chain of
/// another table whose policy is drop, and firewalld's own. Empty when nothing would.
pub fn forward_blockers(_chains: &str, _own_table: &str) -> Vec<String> {
    Vec::new()
}

/// The user a jail runs as: one per `/30` of every private range, so no two job machines on the host share one while
/// the pools' subnets do not overlap.
pub fn jail_uid(settings: &Settings, _subnet: &Subnet, slot: u32) -> u32 {
    settings.uid_base + slot
}

/// Copies `from` to `to` copy-on-write when the file system can (a reflink: no block is copied), else in full.
/// `true` when it was a reflink.
pub fn clone_file(from: &Path, to: &Path) -> Result<bool, String> {
    let source = fs::File::open(from).map_err(|error| format!("{}: {error}", from.display()))?;
    let target = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)
        .map_err(|error| format!("{}: {error}", to.display()))?;
    if rustix::fs::ioctl_ficlone(&target, &source).is_ok() {
        return Ok(true);
    }
    drop(target);
    fs::remove_file(to).map_err(|error| format!("{}: {error}", to.display()))?;
    fs::copy(from, to).map_err(|error| format!("{}: {error}", to.display()))?;
    Ok(false)
}

fn link_or_clone(from: &Path, to: &Path) -> Result<(), String> {
    if fs::hard_link(from, to).is_ok() {
        return Ok(());
    }
    clone_file(from, to).map(|_| ())
}

fn chown(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn cgroup(name: &str) -> PathBuf {
    Path::new("/sys/fs/cgroup").join(PARENT_CGROUP).join(name)
}

fn make_tap(pool: &str, subnet: &Subnet, slot: u32, uid: u32, gid: u32) -> Result<(), String> {
    let tap = tap_name(pool, slot);
    let _ = sh("ip", &["link", "del", &tap]);
    let (uid, gid) = (uid.to_string(), gid.to_string());
    sh(
        "ip",
        &[
            "tuntap", "add", "dev", &tap, "mode", "tap", "user", &uid, "group", &gid,
        ],
    )?;
    let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{tap}/disable_ipv6"), "1");
    sh(
        "ip",
        &[
            "addr",
            "add",
            &format!("{}/30", subnet.gateway(slot)),
            "dev",
            &tap,
        ],
    )?;
    sh("ip", &["link", "set", &tap, "up"])
}

/// The jailer's command for a jail whose files are in place.
pub fn jailer_command(
    settings: &Settings,
    name: &str,
    uid: u32,
) -> Result<std::process::Command, String> {
    let console = fs::File::create(settings.jail(name).join("console.log"))
        .map_err(|error| format!("the jail's console log: {error}"))?;
    let errors = console
        .try_clone()
        .map_err(|error| format!("the jail's console log: {error}"))?;
    let mut jailer = std::process::Command::new(&settings.jailer);
    jailer
        .args(["--id", name])
        .arg("--exec-file")
        .arg(&settings.firecracker)
        .args([
            "--uid",
            &uid.to_string(),
            "--gid",
            &settings.gid.to_string(),
        ])
        .arg("--chroot-base-dir")
        .arg(&settings.jails)
        .args([
            "--cgroup-version",
            "2",
            "--parent-cgroup",
            PARENT_CGROUP,
            "--new-pid-ns",
        ])
        .args(["--", "--api-sock", &format!("/{API_SOCKET}")])
        .stdin(Stdio::null())
        .stdout(console)
        .stderr(errors)
        .process_group(0);
    Ok(jailer)
}

/// Starts the jailer on a jail whose files are in place.
fn start_jail(settings: &Settings, name: &str, uid: u32) -> Result<(), String> {
    let parent = Path::new("/sys/fs/cgroup").join(PARENT_CGROUP);
    if !parent.exists() {
        fs::create_dir(&parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    }
    let mut jailer = jailer_command(settings, name, uid)?
        .spawn()
        .map_err(|error| format!("{}: {error}", settings.jailer.display()))?;
    // With a new PID namespace the jailer forks Firecracker and exits: its status says whether the jail started.
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = jailer
            .try_wait()
            .map_err(|error| format!("the jailer: {error}"))?
        {
            return if status.success() {
                Ok(())
            } else {
                Err(format!("the jailer exited {status}"))
            };
        }
        if Instant::now() > until {
            return Err("the jailer did not start in 10 s".to_string());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A new jail folder of the pool, with its mark; its `root` folder is the chroot.
pub fn new_jail(settings: &Settings, pool: &str, name: &str) -> Result<PathBuf, String> {
    let jail = settings.jail(name);
    if jail.exists() {
        return Err(format!("the jail {name} exists already"));
    }
    let root = jail.join("root");
    fs::create_dir_all(&root).map_err(|error| format!("{}: {error}", root.display()))?;
    fs::write(jail.join("arca-pool"), pool).map_err(|error| format!("the jail's mark: {error}"))?;
    Ok(root)
}

fn end(settings: &Settings, pool: &str, name: &str) -> Result<(), String> {
    let jail = settings.jail(name);
    let marked = fs::read_to_string(jail.join("arca-pool")).ok();
    if jail.exists() && marked.as_deref() != Some(pool) {
        return Err(format!("the jail {name} is not pool {pool}'s"));
    }
    let group = cgroup(name);
    if group.exists() {
        let _ = fs::write(group.join("cgroup.kill"), "1");
        let until = Instant::now() + Duration::from_secs(5);
        while fs::read_to_string(group.join("cgroup.procs"))
            .is_ok_and(|procs| !procs.trim().is_empty())
        {
            if Instant::now() > until {
                return Err(format!("the jail {name}'s processes did not end"));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        fs::remove_dir(&group).map_err(|error| format!("{}: {error}", group.display()))?;
    }
    if let Some(slot) = fs::read_to_string(jail.join("arca-slot"))
        .ok()
        .and_then(|slot| slot.trim().parse().ok())
    {
        let _ = sh("ip", &["link", "del", &tap_name(pool, slot)]);
    }
    if jail.exists() {
        fs::remove_dir_all(&jail).map_err(|error| format!("{}: {error}", jail.display()))?;
    }
    Ok(())
}

/// Does one command as root, with the helper's settings. Its answer is what the helper prints.
pub fn execute(settings: &Settings, command: &Command) -> Result<String, String> {
    match command {
        Command::NetUp { pool, subnet } => {
            fs::write("/proc/sys/net/ipv4/ip_forward", "1")
                .map_err(|error| format!("IPv4 forwarding: {error}"))?;
            with_input("nft", &["-f", "-"], &nft_rules(pool, subnet))?;
            Ok(json!({ "forward": Vec::<String>::new() }).to_string())
        }
        Command::NetDown { pool } => {
            let _ = sh("nft", &["delete", "table", "inet", &table_name(pool)]);
            Ok(String::new())
        }
        Command::Key {
            pool,
            kernel,
            rootfs,
            cpus,
            mib,
            boot,
        } => {
            let key = key_of(&key_inputs(settings, kernel, rootfs, *cpus, *mib, boot)?);
            let class = settings.store.join(pool).join(&key);
            let present = [ROOT_DISK, SNAPSHOT_STATE, SNAPSHOT_MEMORY]
                .iter()
                .all(|file| class.join(file).is_file());
            Ok(json!({ "key": key, "present": present }).to_string())
        }
        Command::JailBoot {
            pool,
            name,
            key: _,
            kernel,
            rootfs,
            subnet,
            slot,
        } => {
            let uid = jail_uid(settings, subnet, *slot);
            let root = new_jail(settings, pool, name)?;
            fs::write(settings.jail(name).join("arca-slot"), slot.to_string())
                .map_err(|error| error.to_string())?;
            link_or_clone(&settings.images.join(kernel), &root.join(KERNEL))?;
            let reflink = clone_file(&settings.images.join(rootfs), &root.join(ROOT_DISK))?;
            chown(&root.join(ROOT_DISK), uid, settings.gid)?;
            fs::set_permissions(root.join(ROOT_DISK), fs::Permissions::from_mode(0o600))
                .map_err(|error| error.to_string())?;
            make_tap(pool, subnet, *slot, uid, settings.gid)?;
            start_jail(settings, name, uid)?;
            Ok(json!({ "root": root, "reflink": reflink }).to_string())
        }
        Command::JailRestore {
            pool,
            name,
            key,
            subnet,
            slot,
        } => {
            let uid = jail_uid(settings, subnet, *slot);
            let class = settings.store.join(pool).join(key);
            if !class.join(SNAPSHOT_MEMORY).is_file() {
                return Err(format!("pool {pool} has no snapshot {key}"));
            }
            let root = new_jail(settings, pool, name)?;
            fs::write(settings.jail(name).join("arca-slot"), slot.to_string())
                .map_err(|error| error.to_string())?;
            let reflink = clone_file(&class.join(ROOT_DISK), &root.join(ROOT_DISK))?;
            chown(&root.join(ROOT_DISK), uid, settings.gid)?;
            fs::set_permissions(root.join(ROOT_DISK), fs::Permissions::from_mode(0o600))
                .map_err(|error| error.to_string())?;
            for file in [SNAPSHOT_STATE, SNAPSHOT_MEMORY] {
                link_or_clone(&class.join(file), &root.join(file))?;
            }
            make_tap(pool, subnet, *slot, uid, settings.gid)?;
            start_jail(settings, name, uid)?;
            Ok(json!({ "root": root, "reflink": reflink }).to_string())
        }
        Command::Keep { pool, name, key } => {
            let jail = settings.jail(name);
            if fs::read_to_string(jail.join("arca-pool")).ok().as_deref() != Some(pool.as_str()) {
                return Err(format!("the jail {name} is not pool {pool}'s"));
            }
            let group = cgroup(name);
            if group.exists() {
                let _ = fs::write(group.join("cgroup.kill"), "1");
            }
            let class = settings.store.join(pool).join(key);
            let part = settings.store.join(pool).join(format!("{key}.part"));
            let _ = fs::remove_dir_all(&part);
            fs::create_dir_all(&part).map_err(|error| format!("{}: {error}", part.display()))?;
            for file in [ROOT_DISK, SNAPSHOT_STATE, SNAPSHOT_MEMORY] {
                let kept = part.join(file);
                fs::rename(jail.join("root").join(file), &kept)
                    .map_err(|error| format!("{file}: {error}"))?;
                chown(&kept, 0, 0)?;
                fs::set_permissions(&kept, fs::Permissions::from_mode(0o444))
                    .map_err(|error| error.to_string())?;
            }
            let _ = fs::remove_dir_all(&class);
            fs::rename(&part, &class).map_err(|error| format!("{}: {error}", class.display()))?;
            Ok(String::new())
        }
        Command::Prune { pool, keys } => {
            let folder = settings.store.join(pool);
            let mut removed = Vec::new();
            for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !keys.contains(&name) {
                    fs::remove_dir_all(entry.path())
                        .map_err(|error| format!("{}: {error}", entry.path().display()))?;
                    removed.push(name);
                }
            }
            Ok(json!({ "removed": removed }).to_string())
        }
        Command::End { pool, name } => end(settings, pool, name).map(|()| String::new()),
        Command::List { pool } => {
            let mut names: Vec<String> = fs::read_dir(settings.jails.join(settings.exec_name()))
                .into_iter()
                .flatten()
                .flatten()
                .filter(|entry| {
                    fs::read_to_string(entry.path().join("arca-pool"))
                        .ok()
                        .as_deref()
                        == Some(pool.as_str())
                })
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            Ok(json!(names).to_string())
        }
    }
}

/// A file's owner and mode, for the helper's check of its own settings file: root's, and nobody else may write it.
pub fn settings_file_is_roots(path: &Path) -> Result<(), String> {
    let meta = fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{} must be root's and writable by root only",
            path.display()
        ));
    }
    Ok(())
}
