//! Seven offline passes over a disposable ext4 image.
pub mod disk;
mod image;
pub use image::OfflineImage;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    io::{self, Read},
    process::{Command, Stdio},
};

pub const MAX_BYTES: u64 = 512 << 30;
fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn bounded(cmd: &mut Command, max: usize) -> io::Result<Vec<u8>> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut buf = Vec::new();
    let result = child
        .stdout
        .take()
        .unwrap()
        .take(max as u64 + 1)
        .read_to_end(&mut buf);
    if result.is_err() || buf.len() > max {
        let _ = child.kill();
        let _ = child.wait();
        return Err(bad("offline tool exceeded output bound"));
    }
    if !child.wait()?.success() {
        return Err(bad("offline inspection failed"));
    }
    Ok(buf)
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    Rehearsal,
    FencedCutover,
}
#[derive(Serialize, Debug)]
pub struct ResultRow {
    pub pass: &'static str,
    pub changed: bool,
    pub validated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checks: Option<&'static [&'static str]>,
}
pub const NETWORK: &str = "[Match]\nMACAddress=06:00:0a:d9:00:02\n\n[Network]\nKeepConfiguration=static\nDNS=1.1.1.1 8.8.8.8\n\n[Route]\nGateway=169.254.1.1\nGatewayOnLink=yes\n";
const NETWORK_PATH: &str = "/etc/systemd/network/05-arca-fc.network";
const FSTAB: &str = "/etc/fstab";

pub trait Image {
    fn resolved(&self) -> io::Result<bool>;
    fn resolve(&mut self) -> io::Result<()>;
    fn dirty(&self) -> io::Result<bool>;
    fn repair(&mut self) -> io::Result<()>;
    fn check_ext4(&self) -> io::Result<()>;
    fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>>;
    fn write(&mut self, path: &str, content: &[u8]) -> io::Result<()>;
    fn network_enabled(&self) -> io::Result<bool>;
    fn enable_network(&mut self) -> io::Result<()>;
    fn units(&self) -> io::Result<BTreeSet<String>>;
    fn masked(&self, unit: &str) -> io::Result<bool>;
    fn mask(&mut self, unit: &str) -> io::Result<()>;
    fn runtime(&self) -> io::Result<()>;
}
fn fstab(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let text = std::str::from_utf8(bytes).map_err(|_| bad("invalid fstab text"))?;
    let mut out = String::new();
    let mut root = false;
    for line in text.lines() {
        let mut kept = line.to_string();
        let fields = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>();
        if !fields.is_empty() {
            if fields.len() < 4 {
                return Err(bad("invalid fstab entry"));
            }
            if fields[1] == "/" {
                if root {
                    return Err(bad("duplicate root mount"));
                }
                root = true;
                kept = if fields[2] == "ext4" {
                    line.replacen(fields[0], "/dev/vda", 1)
                } else {
                    // File-level sources can originate on a different filesystem.
                    if !fields[3].split(',').all(|o| {
                        matches!(
                            o,
                            "defaults"
                                | "ro"
                                | "rw"
                                | "relatime"
                                | "noatime"
                                | "strictatime"
                                | "nodiratime"
                                | "nodev"
                                | "nosuid"
                                | "noexec"
                                | "sync"
                                | "async"
                        )
                    }) {
                        return Err(bad("source root uses filesystem-specific mount options"));
                    }
                    format!("/dev/vda / ext4 {} 0 1", fields[3])
                };
            } else if matches!(fields[1], "/boot" | "/boot/efi") || fields[2] == "swap" {
                continue;
            } else if !fields[3]
                .split(',')
                .any(|v| matches!(v, "nofail" | "noauto"))
                && (fields[0].starts_with("/dev/") || fields[0].contains('='))
            {
                return Err(bad("required secondary mount has no imported disk"));
            }
        }
        out.push_str(&kept);
        out.push('\n');
    }
    if !root {
        return Err(bad("missing ext4 root mount"));
    }
    Ok(out.into_bytes())
}
pub enum Change {
    Resolve,
    Repair,
    EnableNetwork,
    Write(&'static str, Vec<u8>),
    Mask(String),
}
pub trait Pass {
    fn name(&self) -> &'static str;
    fn dependencies(&self) -> &[&'static str];
    fn detect(&self, image: &dyn Image, mode: Identity) -> io::Result<Vec<Change>>;
    fn propose(&self, changes: &[Change]) -> ResultRow {
        ResultRow {
            pass: self.name(),
            changed: !changes.is_empty(),
            validated: false,
            checks: None,
        }
    }
    fn apply(&self, image: &mut dyn Image, changes: Vec<Change>) -> io::Result<()> {
        for change in changes {
            match change {
                Change::Resolve => image.resolve()?,
                Change::Repair => image.repair()?,
                Change::EnableNetwork => image.enable_network()?,
                Change::Write(path, data) => image.write(path, &data)?,
                Change::Mask(unit) => image.mask(&unit)?,
            }
        }
        Ok(())
    }
    fn validate(&self, image: &dyn Image, mode: Identity) -> io::Result<()> {
        if !self.detect(image, mode)?.is_empty() {
            return Err(bad("offline pass failed validation"));
        }
        Ok(())
    }
}
type Detect = fn(&dyn Image, Identity) -> io::Result<Vec<Change>>;
struct LinuxPass(&'static str, &'static [&'static str], Detect);
impl Pass for LinuxPass {
    fn name(&self) -> &'static str {
        self.0
    }
    fn dependencies(&self) -> &[&'static str] {
        self.1
    }
    fn validate(&self, image: &dyn Image, mode: Identity) -> io::Result<()> {
        if !(self.2)(image, mode)?.is_empty() {
            return Err(bad("offline pass failed validation"));
        }
        if self.name() == "filesystem.ext4" {
            image.check_ext4()?;
        }
        Ok(())
    }
    fn detect(&self, i: &dyn Image, m: Identity) -> io::Result<Vec<Change>> {
        self.2(i, m)
    }
}
fn agent(name: &str) -> bool {
    name.starts_with("cloud-init")
        || name.starts_with("cloud-config.")
        || name.starts_with("cloud-final.")
        || name.starts_with("one-context")
        || name.starts_with("google-guest-agent")
        || name.starts_with("google-startup-scripts")
        || matches!(name, "waagent.service" | "walinuxagent.service")
        || name.ends_with("-first-boot.service")
}
fn masks(i: &dyn Image, units: impl IntoIterator<Item = String>) -> io::Result<Vec<Change>> {
    let mut changes = vec![];
    for unit in units {
        if !i.masked(&unit)? {
            changes.push(Change::Mask(unit));
        }
    }
    Ok(changes)
}
pub fn normalize(i: &mut dyn Image, mode: Identity) -> io::Result<Vec<ResultRow>> {
    let passes = [
        LinuxPass("disk.resolve", &[], |i, _| {
            Ok((!i.resolved()?)
                .then_some(Change::Resolve)
                .into_iter()
                .collect())
        }),
        LinuxPass("filesystem.ext4", &["disk.resolve"], |i, _| {
            Ok(i.dirty()?.then_some(Change::Repair).into_iter().collect())
        }),
        LinuxPass("boot.firecracker", &["filesystem.ext4"], |i, _| {
            let old = i.read(FSTAB)?.ok_or_else(|| bad("missing fstab"))?;
            let new = fstab(&old)?;
            Ok((old != new)
                .then_some(Change::Write(FSTAB, new))
                .into_iter()
                .collect())
        }),
        LinuxPass("network.arca", &["filesystem.ext4"], |i, _| {
            let mut changes = Vec::new();
            if !i.network_enabled()? {
                changes.push(Change::EnableNetwork);
            }
            if i.read(NETWORK_PATH)?.as_deref() != Some(NETWORK.as_bytes()) {
                changes.push(Change::Write(NETWORK_PATH, NETWORK.as_bytes().to_vec()));
            }
            Ok(changes)
        }),
        LinuxPass("agents.detach", &["filesystem.ext4"], |i, _| {
            masks(i, i.units()?.into_iter().filter(|s| agent(s)))
        }),
        LinuxPass("identity.policy", &["agents.detach"], |i, mode| {
            if mode == Identity::Rehearsal {
                masks(
                    i,
                    [
                        "tailscaled.service",
                        "systemd-firstboot.service",
                        "ssh-keygen.service",
                    ]
                    .map(str::to_string),
                )
            } else {
                Ok(vec![])
            }
        }),
        LinuxPass(
            "runtime.validate",
            &["identity.policy", "boot.firecracker", "network.arca"],
            |i, _| {
                i.runtime()?;
                Ok(vec![])
            },
        ),
    ];
    run(
        i,
        mode,
        &passes.iter().map(|p| p as &dyn Pass).collect::<Vec<_>>(),
    )
}
pub fn run(i: &mut dyn Image, mode: Identity, passes: &[&dyn Pass]) -> io::Result<Vec<ResultRow>> {
    let mut done = BTreeSet::new();
    let mut changes = vec![];
    while done.len() < passes.len() {
        let p = passes
            .iter()
            .find(|p| !done.contains(p.name()) && p.dependencies().iter().all(|d| done.contains(d)))
            .ok_or_else(|| bad("invalid pass dependency graph"))?;
        let detected = p.detect(i, mode)?;
        let mut row = p.propose(&detected);
        p.apply(i, detected)?;
        p.validate(i, mode)?;
        row.validated = true;
        if p.name() == "runtime.validate" {
            row.checks = Some(&[
                "systemd-target",
                "networkd-unit",
                "x86_64-systemd",
                "root-permissions",
            ]);
        }
        changes.push(row);
        done.insert(p.name());
    }
    Ok(changes)
}
