use super::{Image, bad, bounded, disk};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// All host-side files are created inside a fresh private work directory. The
/// input disk is always read-only, including when it already is standalone ext4.
pub struct OfflineImage {
    input: PathBuf,
    work: PathBuf,
    resolved: bool,
}
impl OfflineImage {
    pub fn new(input: &Path, work: &Path) -> io::Result<Self> {
        Ok(Self {
            input: input.canonicalize()?,
            work: work.canonicalize()?,
            resolved: false,
        })
    }
    pub fn artifact(&self) -> PathBuf {
        self.work.join("root.ext4")
    }
    fn debug(&self, command: &str, write: bool, max: usize) -> io::Result<Vec<u8>> {
        let mut cmd = Command::new("debugfs");
        if write {
            cmd.arg("-w");
        }
        bounded(
            cmd.current_dir(&self.work)
                .args(["-R", command])
                .arg(self.artifact()),
            max,
        )
    }
    fn stat(&self, path: &str) -> io::Result<String> {
        String::from_utf8(self.debug(&format!("stat {path}"), false, 64 << 10)?)
            .map_err(|_| bad("invalid inode metadata"))
    }
    fn directories(&mut self, path: &str) -> io::Result<()> {
        let mut current = String::new();
        for name in path.trim_matches('/').split('/') {
            current.push('/');
            current.push_str(name);
            if self.stat(&current)?.is_empty() {
                self.debug(&format!("mkdir {current}"), true, 4096)?;
            }
            if !self.stat(&current)?.contains("Type: directory") {
                return Err(bad("missing guest configuration directory"));
            }
        }
        Ok(())
    }
    fn unit_path(name: &str) -> io::Result<String> {
        if name.is_empty()
            || name.len() > 255
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
        {
            return Err(bad("invalid systemd unit name"));
        }
        Ok(format!("/etc/systemd/system/{name}"))
    }
}
impl Image for OfflineImage {
    fn resolved(&self) -> io::Result<bool> {
        Ok(self.resolved && self.artifact().is_file())
    }
    fn resolve(&mut self) -> io::Result<()> {
        let input = if disk::qcow(&self.input)? {
            let (graph, _) = disk::block_graph(std::slice::from_ref(&self.input))?;
            let raw = self.work.join("converted.raw");
            disk::fresh(&raw)?;
            disk::convert(&graph, &raw)?;
            raw
        } else {
            self.input.clone()
        };
        let ranges = disk::ranges(&input)?;
        for (start, size) in ranges {
            let candidate = self.work.join("candidate.ext4");
            disk::sparse_copy(&input, &candidate, start, size)?;
            let stat = bounded(
                Command::new("debugfs")
                    .args(["-R", "stat /etc/fstab"])
                    .arg(&candidate),
                64 << 10,
            )?;
            if stat.starts_with(b"Inode:") {
                if self.resolved {
                    return Err(bad("ambiguous Linux root partitions"));
                }
                fs::rename(candidate, self.artifact())?;
                self.resolved = true;
            } else {
                fs::remove_file(candidate)?;
            }
        }
        if input != self.input {
            fs::remove_file(input)?;
        }
        if !self.resolved {
            return Err(bad("no Linux ext4 root found"));
        }
        Ok(())
    }
    fn dirty(&self) -> io::Result<bool> {
        let mut f = File::open(self.artifact())?;
        let (size, dirty) =
            disk::superblock(&mut f, 0)?.ok_or_else(|| bad("missing ext4 superblock"))?;
        if size != f.metadata()?.len() {
            return Err(bad("ext4 capacity mismatch"));
        }
        Ok(dirty)
    }
    fn repair(&mut self) -> io::Result<()> {
        let status = Command::new("e2fsck")
            .arg("-p")
            .arg(self.artifact())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !matches!(status.code(), Some(0 | 1)) {
            return Err(bad("ext4 journal repair failed"));
        }
        Ok(())
    }
    fn check_ext4(&self) -> io::Result<()> {
        let status = Command::new("e2fsck")
            .arg("-fn")
            .arg(self.artifact())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(bad("ext4 consistency check failed"));
        }
        Ok(())
    }
    fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        let stat = self.stat(path)?;
        if stat.is_empty() {
            return Ok(None);
        }
        if !stat.contains("Type: regular") {
            return Err(bad("expected a guest regular file"));
        }
        self.debug(&format!("cat {path}"), false, 128 << 10)
            .map(Some)
    }
    fn write(&mut self, path: &str, content: &[u8]) -> io::Result<()> {
        let (parent, _) = path
            .rsplit_once('/')
            .ok_or_else(|| bad("invalid guest file"))?;
        self.directories(parent)?;
        let local = self.work.join("payload");
        disk::fresh(&local)?.write_all(content)?;
        let stat = self.stat(path)?;
        let mode = if stat.is_empty() {
            0o644
        } else {
            let mode = stat
                .split("Mode:")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| u32::from_str_radix(s, 8).ok())
                .ok_or_else(|| bad("invalid guest file permissions"))?;
            self.debug(&format!("rm {path}"), true, 4096)?;
            mode & 0o644
        };
        self.debug(&format!("write payload {path}"), true, 4096)?;
        self.debug(&format!("sif {path} mode 0100{mode:03o}"), true, 4096)?;
        for field in ["uid", "gid"] {
            self.debug(&format!("sif {path} {field} 0"), true, 4096)?;
        }
        fs::remove_file(local)
    }
    fn units(&self) -> io::Result<BTreeSet<String>> {
        let mut units = BTreeSet::new();
        for dir in [
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
            "/etc/systemd/system",
        ] {
            let list = self.debug(&format!("ls -p {dir}"), false, 2 << 20)?;
            for line in String::from_utf8_lossy(&list).lines() {
                if let Some(name) = line.split('/').nth(5)
                    && (name.ends_with(".service")
                        || name.ends_with(".socket")
                        || name.ends_with(".timer")
                        || name.ends_with(".target"))
                {
                    units.insert(name.to_owned());
                }
            }
        }
        Ok(units)
    }
    fn masked(&self, unit: &str) -> io::Result<bool> {
        let stat = self.stat(&Self::unit_path(unit)?)?;
        Ok(stat.contains("Type: symlink")
            && stat
                .lines()
                .any(|l| l.trim() == "Fast link dest: \"/dev/null\""))
    }
    fn mask(&mut self, unit: &str) -> io::Result<()> {
        self.directories("/etc/systemd/system")?;
        let path = Self::unit_path(unit)?;
        if !self.stat(&path)?.is_empty() {
            self.debug(&format!("rm {path}"), true, 4096)?;
        }
        self.debug(&format!("symlink {path} /dev/null"), true, 4096)?;
        Ok(())
    }
    fn runtime(&self) -> io::Result<()> {
        let root = self.stat("/")?;
        let mode = root
            .split("Mode:")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .and_then(|s| u32::from_str_radix(s, 8).ok());
        if !root.contains("Type: directory")
            || mode.is_none_or(|m| m & 0o022 != 0 || m & 0o111 != 0o111)
            || root
                .split("User:")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                != Some("0")
        {
            return Err(bad("unsafe root filesystem permissions"));
        }
        let units = self.units()?;
        if !units.contains("multi-user.target") || !units.contains("systemd-networkd.service") {
            return Err(bad("missing required systemd target or service"));
        }
        for path in ["/usr/lib/systemd/systemd", "/lib/systemd/systemd"] {
            if self.stat(path)?.contains("Type: regular") {
                let bin = self.debug(&format!("cat {path}"), false, 16 << 20)?;
                if bin.starts_with(b"\x7fELF\x02\x01") && bin.get(18..20) == Some(&[62, 0]) {
                    return Ok(());
                }
            }
        }
        Err(bad("expected x86_64 systemd executable"))
    }
}
