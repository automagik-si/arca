use super::*;
use std::os::unix::fs::PermissionsExt;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    name: String,
    host: String,
    identity_file: PathBuf,
    known_hosts: PathBuf,
    expected_bytes: u64,
}
// Fixed, read-only remote queries. The SSH destination and paths never become remote shell text.
const PROBE: &str = "set -eu; cat /etc/machine-id; uname -m; getconf _NPROCESSORS_ONLN; awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo; sed -n 's/^PRETTY_NAME=//p' /etc/os-release; echo ARCA_MOUNTS; cat /proc/self/mountinfo; echo ARCA_UNITS; systemctl list-unit-files --no-legend --no-pager --plain";
impl Ssh {
    fn transport(&self) -> io::Result<Vec<String>> {
        if self.host.is_empty()
            || self.host.starts_with('-')
            || !self
                .host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-@".contains(&c))
        {
            return Err(invalid("invalid SSH destination"));
        }
        // These argv also form rsync's -e transport string. Exclude whitespace and quoting.
        for p in [&self.identity_file, &self.known_hosts] {
            if !p.is_absolute()
                || !p
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(c))
            {
                return Err(invalid("invalid SSH credential reference"));
            }
        }
        Ok(vec![
            "-F".into(),
            "/dev/null".into(),
            "-oBatchMode=yes".into(),
            "-oIdentitiesOnly=yes".into(),
            "-oStrictHostKeyChecking=yes".into(),
            format!("-oUserKnownHostsFile={}", self.known_hosts.display()),
            "-oConnectTimeout=15".into(),
            "-i".into(),
            self.identity_file.display().to_string(),
        ])
    }
}
/// Directories the copy leaves out, whatever is mounted there.
const OMITTED: [&str; 5] = ["proc", "sys", "dev", "run", "tmp"];

fn omitted(path: &Path) -> bool {
    OMITTED
        .iter()
        .any(|dir| path.starts_with(Path::new("/").join(dir)))
}

/// One line of /proc/self/mountinfo.
struct Mount<'a> {
    dev: &'a str,
    target: PathBuf,
    fstype: &'a str,
    source: &'a str,
    options: &'a str,
}
impl<'a> Mount<'a> {
    fn parse(line: &'a str) -> io::Result<Self> {
        let parts = || {
            let (mount, fs) = line.split_once(" - ")?;
            let mut mount = mount.split(' ').skip(2);
            let mut fs = fs.splitn(3, ' ');
            Some(Self {
                dev: mount.next()?,
                target: unescape(mount.nth(1)?).into(),
                fstype: fs.next()?,
                source: fs.next()?,
                options: fs.next()?,
            })
        };
        parts()
            .filter(|m| m.target.is_absolute())
            .ok_or_else(|| invalid("invalid mount inventory"))
    }
    /// The directories an overlay shows, or None when the options do not tell where they are.
    fn layers(&self) -> Option<Vec<PathBuf>> {
        let mut upper = None;
        let mut lower = vec![];
        for option in self.options.split(',') {
            match option.split_once('=') {
                Some(("upperdir", dir)) => upper = Some(PathBuf::from(unescape(dir))),
                Some(("lowerdir" | "lowerdir+" | "datadir+", dirs)) => {
                    lower.extend(unescape(dirs).split(':').map(PathBuf::from));
                }
                _ => {}
            }
        }
        if lower.is_empty() {
            return None;
        }
        // A long list has relative paths. Docker starts them at HOME for HOME/ID/merged with
        // upperdir=ID/diff, containerd at HOME for upperdir=HOME/N/fs
        // and lowerdir=N/fs. Nothing else is guessed.
        let home = match &upper {
            Some(dir) if dir.is_absolute() => lower
                .iter()
                .chain([dir])
                .all(|dir| dir.ends_with("fs"))
                .then(|| dir.parent()?.parent())
                .flatten(),
            Some(dir) => self.target.parent()?.parent().filter(|home| {
                dir.ends_with("diff")
                    && dir
                        .parent()
                        .is_some_and(|id| home.join(id).join("merged") == self.target)
            }),
            None => None,
        };
        lower
            .iter()
            .chain(&upper)
            .map(|dir| {
                if dir.is_absolute() {
                    Some(dir.clone())
                } else {
                    home.map(|home| home.join(dir))
                }
            })
            .collect()
    }
}
/// The kernel writes a space, tab, newline, backslash or comma in a path as \ooo.
fn unescape(text: &str) -> String {
    let mut parts = text.split('\\');
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        match part.get(..3).map(|code| u8::from_str_radix(code, 8)) {
            Some(Ok(byte)) => {
                out.push(byte.into());
                out.push_str(&part[3..]);
            }
            _ => {
                out.push('\\');
                out.push_str(part);
            }
        }
    }
    out
}

struct Mounts<'a>(Vec<Mount<'a>>);
impl<'a> Mounts<'a> {
    fn parse(text: &'a str) -> io::Result<Self> {
        let mounts = text.lines().map(Mount::parse).collect::<io::Result<_>>()?;
        Ok(Self(mounts))
    }
    /// Does rsync -x from / read this path?
    fn copied(&self, path: &Path) -> bool {
        if omitted(path) || path.components().any(|part| part.as_os_str() == "..") {
            return false;
        }
        // Of several mounts on one directory, the last is the visible one.
        self.0
            .iter()
            .filter(|m| path.starts_with(&m.target))
            .max_by_key(|m| m.target.components().count())
            .is_some_and(|m| m.target == Path::new("/") || self.root_bind(m))
    }
    /// A bind mount of a root file system directory, which rsync -x copies like any other
    /// directory. Only file systems with one st_dev count: a btrfs subvolume shows the root's
    /// number in mountinfo and has its own in stat, so rsync -x skips it.
    fn root_bind(&self, m: &Mount) -> bool {
        matches!(m.fstype, "ext2" | "ext3" | "ext4" | "xfs")
            && self
                .0
                .iter()
                .rfind(|root| root.target == Path::new("/"))
                .is_some_and(|root| root.dev == m.dev)
            && m.target.parent().is_some_and(|dir| self.copied(dir))
    }
    /// True when the copy loses nothing without this mount.
    fn safe(&self, m: &Mount) -> bool {
        let at = |dir: &str| m.target.starts_with(dir);
        if at("/boot") || omitted(&m.target) || m.target == Path::new("/") {
            return true;
        }
        match m.fstype {
            // Memory, and handles of kernel namespaces.
            "tmpfs" | "nsfs" => true,
            // A snap is a file in /var/lib/snapd/snaps. Other images may be a disk of their own.
            "squashfs" => {
                m.source.starts_with("/dev/loop") && (at("/snap") || at("/var/lib/snapd/snap"))
            }
            // Container layers: the copy has them when it reads each directory they come from.
            "overlay" => m
                .layers()
                .is_some_and(|dirs| dirs.iter().all(|dir| self.copied(dir))),
            _ => self.root_bind(m),
        }
    }
    /// rsync -x copies one device. Refuse any other mount that may hold data, by name.
    fn validate(&self) -> io::Result<()> {
        if !self.0.iter().any(|m| m.target == Path::new("/")) {
            return Err(invalid("SSH source lists no root filesystem"));
        }
        let mut refused: Vec<_> = self.0.iter().filter(|m| !self.safe(m)).collect();
        if refused.is_empty() {
            return Ok(());
        }
        // The disk first, then what sits on it, and the many container layers last.
        refused.sort_by_key(|m| (m.fstype == "overlay", m.target.components().count()));
        let uncopied_mounts = refused
            .iter()
            .map(|m| format!("{} ({})", m.target.display(), m.fstype))
            .collect();
        Err(wire::Refusal { uncopied_mounts }.into())
    }
}
impl Adapter for Ssh {
    fn name(&self) -> &str {
        &self.name
    }
    fn inspect(&self, r: &dyn Runner) -> io::Result<Inventory> {
        if !(16 << 20..=wire::MAX_BYTES).contains(&self.expected_bytes)
            || !self.expected_bytes.is_multiple_of(4096)
        {
            return Err(invalid("invalid ext4 capacity"));
        }
        let mut args = self.transport()?;
        args.extend([self.host.clone(), PROBE.into()]);
        let probe = r.run("ssh", &args)?;
        let probe = std::str::from_utf8(&probe).map_err(|_| invalid("invalid Linux inventory"))?;
        let (meta, rest) = probe
            .split_once("\nARCA_MOUNTS\n")
            .ok_or_else(|| invalid("missing mount inventory"))?;
        let (mounts, units) = rest
            .split_once("\nARCA_UNITS\n")
            .ok_or_else(|| invalid("missing unit inventory"))?;
        let [machine, arch, cpu, ram, os] = meta
            .lines()
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| invalid("invalid Linux metadata"))?;
        let mut identity = serde_json::to_vec(self)?;
        identity.extend(machine.as_bytes());
        let mut i = inventory(
            self.expected_bytes,
            wire::sha(&identity),
            cpu.parse().map_err(|_| invalid("invalid CPU count"))?,
            ram.parse().map_err(|_| invalid("invalid memory size"))?,
        );
        i.arch = arch.into();
        i.os = os.trim_matches('"').into();
        let mounts = Mounts::parse(mounts)?;
        mounts.validate()?;
        i.mounts = mounts
            .0
            .iter()
            .map(|m| m.target.display().to_string())
            .collect();
        for line in units.lines() {
            let mut fields = line.split_whitespace();
            if let Some(unit) = fields.next() {
                i.units.push(unit.to_owned());
                if unit.ends_with(".service") && fields.next() == Some("enabled") {
                    i.services.push(unit.to_owned());
                }
            }
        }
        i.warnings = [
            "guest-may-contain-credentials",
            "cloud-metadata-may-be-unavailable",
        ]
        .map(|s| Warning { code: s.into() })
        .to_vec();
        Ok(i)
    }
    fn materialize(&self, r: &dyn Runner, work: &Path) -> io::Result<PathBuf> {
        let image = work.join("linux.ext4");
        if image.is_file() {
            return Ok(image);
        }
        let root = work.join("tree");
        if !root.exists() {
            fs::create_dir(&root)?;
        }
        if !fs::symlink_metadata(&root)?.is_dir() {
            return Err(invalid("invalid snapshot tree"));
        }
        let ssh = format!("ssh {}", self.transport()?.join(" "));
        let mut args = vec![
            "-aHAXSx".into(),
            "--numeric-ids".into(),
            "--super".into(),
            "--delete".into(),
            "--partial".into(),
            "-e".into(),
            ssh,
        ];
        for name in OMITTED {
            args.push(format!("--exclude=/{name}/***"));
        }
        args.extend([
            "--".into(),
            format!("{}:/", self.host),
            root.display().to_string(),
        ]);
        r.run("rsync", &args)?;
        r.run("rsync", &args)?;
        // rsync preserves the root directory mode. The enclosing snapshot directory remains private.
        for dir in OMITTED {
            let p = root.join(dir);
            if !p.exists() {
                fs::create_dir(&p)?;
            }
            if !fs::symlink_metadata(&p)?.is_dir() {
                return Err(invalid("invalid guest pseudo-filesystem directory"));
            }
            if dir == "tmp" {
                fs::set_permissions(p, fs::Permissions::from_mode(0o1777))?;
            }
        }
        let temp = work.join("linux.partial");
        if temp.exists() {
            fs::remove_file(&temp)?;
        }
        arca_import_normalize::disk::fresh(&temp)?.set_len(self.expected_bytes)?;
        r.run(
            "mkfs.ext4",
            &[
                "-q".into(),
                "-F".into(),
                "-d".into(),
                root.display().to_string(),
                temp.display().to_string(),
            ],
        )?;
        fs::rename(temp, &image)?;
        Ok(image)
    }
}
