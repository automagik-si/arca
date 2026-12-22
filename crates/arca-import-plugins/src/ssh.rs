use super::*;
use std::{
    collections::HashSet,
    os::unix::fs::{MetadataExt, PermissionsExt},
};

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
const PROBE: &str = "set -eu; cat /etc/machine-id; uname -m; getconf _NPROCESSORS_ONLN; awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo; sed -n 's/^PRETTY_NAME=//p' /etc/os-release; echo ARCA_MOUNTS; cat /proc/self/mountinfo; echo ARCA_POOLS; d=/var/snap/lxd/common/lxd/storage-pools; if [ -d $d ]; then ls -A $d || echo unreadable; fi; echo ARCA_UNITS; systemctl list-unit-files --no-legend --no-pager --plain";
/// Runs rsync on the source in a shell that looks after it. Every 10 seconds the shell reports
/// whether rsync has read data since: with --checksum it reads up to 1,900 files before it sends
/// anything about them. When the report finds the connection gone, it ends rsync. It needs only sh
/// and /proc there, and writes no file.
///
/// Nothing here signals a process by its number: the number may belong to another process by then.
/// `kill 0` reaches the shell's own process group, and only when the shell leads it, which is what
/// OpenSSH's server arranges. Elsewhere rsync ends at its next write.
fn sender() -> String {
    let script = [
        // A shell gives a background command an empty input, so keep the connection in 3.
        "exec 3<&0; rsync \"$@\" <&3 3<&- & p=$!; exec 3<&- </dev/null; trap \"\" PIPE".into(),
        "read -r _ _ _ _ g _ </proc/$$/stat; i=0; n=".into(),
        // Until rsync has ended. A new process with its number has another parent.
        "while read -r _ _ z q _ </proc/$p/stat && [ \"$z\" != Z ] && [ \"$q\" = $$ ]".to_owned()
            + " && sleep 1 >/dev/null 2>&1",
        "do i=$((i+1)); [ $i -lt 10 ] && continue; i=0; s=$n; read -r _ n </proc/$p/io".into(),
        format!("[ \"$n\" = \"$s\" ] && m=arca-source-waits || m={READS}"),
        "echo $m >&2 || { [ \"$g\" = $$ ] && kill 0; break; }".into(),
        "done; wait $p; exit $?".into(),
    ];
    format!("exec sh -c '{}' arca", script.join("; "))
}
impl Ssh {
    fn probe(&self, r: &dyn Runner) -> io::Result<String> {
        let mut args = self.transport()?;
        args.extend([self.host.clone(), PROBE.into()]);
        String::from_utf8(r.run("ssh", &args)?).map_err(|_| invalid("invalid Linux inventory"))
    }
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
            // A dead connection ends after 5 minutes. The text of an earlier copy names this time.
            "-oServerAliveInterval=30".into(),
            "-oServerAliveCountMax=10".into(),
            "-i".into(),
            self.identity_file.display().to_string(),
        ])
    }
}
/// Where LXD's snap makes one folder per pool. It mounts the pools in a namespace of its own, so
/// the mount table does not show them.
const LXD_POOLS: &str = "/var/snap/lxd/common/lxd/storage-pools";
/// Directories the copy leaves out.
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
            && !omitted(&m.target)
            && m.target.parent().is_some_and(|dir| self.copied(dir))
    }
    /// What the copy means for this mount's data.
    fn judge(&self, m: &Mount) -> Data {
        let at = |dir: &str| m.target.starts_with(dir);
        let is = |dir: &str| m.target == Path::new(dir);
        let safe = match m.fstype {
            // Docker's btrfs driver and others nest subvolumes that no mount shows.
            "btrfs" if is("/") => return Data::Missed("btrfs, rsync skips its nested subvolumes"),
            _ if is("/") => return Data::Known,
            _ if at("/proc") || at("/sys") => true,
            // These snaps mount data where the mount table of the machine does not show it.
            "tmpfs" | "nsfs" if at("/var/snap/lxd") || is("/run/snapd/ns/docker.mnt") => {
                return Data::Missed("a snap with mounts of its own that are not visible here");
            }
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
            // The owner of these three expects a new /tmp and boot files from Arca.
            _ if is("/tmp") || is("/boot") || is("/boot/efi") => return Data::Known,
            // The kernel's own file systems, in the directories the copy leaves out.
            "devtmpfs" | "devpts" | "mqueue" | "hugetlbfs" | "ramfs" | "rpc_pipefs" | "proc"
            | "sysfs" | "cgroup" | "cgroup2" => omitted(&m.target),
            // A desktop session's view of files that are elsewhere.
            fuse if fuse.starts_with("fuse.") && at("/run/user") => true,
            _ => self.root_bind(m),
        };
        if safe { Data::None } else { Data::Missed("") }
    }
    /// Refuse, by name, every mount and pool with data that rsync -x from / does not read. Return
    /// the mounts that hold data and may stay behind. Container mounts are not among them: they
    /// go away when the owner stops the services between plan and apply.
    fn validate(&self, pools: &str) -> io::Result<Vec<String>> {
        if !self.0.iter().any(|m| m.target == Path::new("/")) {
            return Err(invalid("SSH source lists no root filesystem"));
        }
        let mut known = vec![];
        let mut missed = vec![];
        for m in &self.0 {
            match self.judge(m) {
                Data::None => {}
                Data::Known => known.push(format!("{} ({})", m.target.display(), m.fstype)),
                Data::Missed(why) => missed.push((m, why)),
            }
        }
        if missed.is_empty() && pools.is_empty() {
            return Ok(known);
        }
        // The disk first, then what sits on it, and the many container layers last.
        missed.sort_by_key(|(m, _)| (m.fstype == "overlay", m.target.components().count()));
        let pools = pools
            .lines()
            .map(|pool| format!("{LXD_POOLS}/{pool} (LXD pool)"));
        let uncopied_mounts = pools
            .chain(missed.iter().map(|(m, why)| {
                let why = if why.is_empty() { m.fstype } else { why };
                format!("{} ({why})", m.target.display())
            }))
            .collect();
        Err(wire::Refusal {
            uncopied_mounts,
            ..Default::default()
        }
        .into())
    }
    /// Does a tree from an earlier copy have files where a mount is now? rsync -x sends such a
    /// directory without its content and leaves what the receiver has there, with exit code 0.
    fn hide_old_files(&self, tree: &Path) -> io::Result<bool> {
        for m in &self.0 {
            if m.target == Path::new("/") || omitted(&m.target) || self.root_bind(m) {
                continue;
            }
            if occupied(tree, &m.target)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
/// Is `path` a directory with content in the tree? It never follows a link of the guest: rsync
/// replaces a link with the directory that the source has now.
fn occupied(tree: &Path, path: &Path) -> io::Result<bool> {
    let mut at = tree.to_owned();
    for part in path.components().skip(1) {
        at.push(part);
        match fs::symlink_metadata(&at) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(fs::read_dir(at)?.next().is_some())
}
/// Leave one name of every file with several. rsync keeps two names on one file when the source now
/// has two equal files there, with the mode of only one. It links the names again that belong
/// together, without a transfer.
fn separate_links(tree: &Path) -> io::Result<()> {
    let mut seen = HashSet::new();
    let mut dirs = vec![tree.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_dir() {
                dirs.push(entry.path());
            } else if meta.nlink() > 1 && !seen.insert(meta.ino()) {
                fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(())
}
/// Open the tree and lock it. rsync and its children share the lock, so nothing that a killed
/// apply left running can still write old data into it.
fn lock(tree: &Path) -> io::Result<File> {
    if !tree.exists() {
        fs::create_dir(tree)?;
    }
    if !fs::symlink_metadata(tree)?.is_dir() {
        return Err(invalid("invalid snapshot tree"));
    }
    let lock = File::open(tree)?;
    // The processes of an apply that was just stopped need a moment to end.
    let started = Instant::now();
    while lock.try_lock().is_err() {
        if started.elapsed() > Duration::from_secs(10) {
            return Err(wire::Refusal {
                earlier_copy: true,
                ..Default::default()
            }
            .into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(lock)
}
/// A probe output's mount table, LXD pools and units.
fn sections(rest: &str) -> io::Result<(Mounts<'_>, &str, &str)> {
    let (mounts, units) = rest
        .split_once("\nARCA_UNITS\n")
        .ok_or_else(|| invalid("missing unit inventory"))?;
    let (mounts, pools) = mounts
        .split_once("\nARCA_POOLS")
        .ok_or_else(|| invalid("missing pool inventory"))?;
    Ok((
        Mounts::parse(mounts)?,
        pools.trim_start_matches('\n'),
        units,
    ))
}
enum Data {
    /// No data, or data that the copy reads elsewhere.
    None,
    /// The root, and disks whose content the import leaves behind on purpose.
    Known,
    /// Data that would be missing, with the reason when the type does not tell it.
    Missed(&'static str),
}
fn exit_code(e: &io::Error) -> Option<i32> {
    Some(e.get_ref()?.downcast_ref::<Exit>()?.0)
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
        let probe = self.probe(r)?;
        let (meta, rest) = probe
            .split_once("\nARCA_MOUNTS\n")
            .ok_or_else(|| invalid("missing mount inventory"))?;
        let (mounts, pools, units) = sections(rest)?;
        let [machine, arch, cpu, ram, os] = meta
            .lines()
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| invalid("invalid Linux metadata"))?;
        let known = mounts.validate(pools)?;
        let mut identity = serde_json::to_vec(self)?;
        identity.extend(machine.as_bytes());
        // The plan digest covers the fingerprint, so a change of these mounts needs a new plan.
        identity.extend(serde_json::to_vec(&known)?);
        let mut i = inventory(
            self.expected_bytes,
            wire::sha(&identity),
            cpu.parse().map_err(|_| invalid("invalid CPU count"))?,
            ram.parse().map_err(|_| invalid("invalid memory size"))?,
        );
        i.arch = arch.into();
        i.os = os.trim_matches('"').into();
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
    fn materialize(&self, r: &dyn Runner, work: &Path, rehearsal: bool) -> io::Result<PathBuf> {
        let root = work.join("tree");
        let mut held = lock(&root)?;
        let image = work.join("linux.ext4");
        if image.is_file() {
            return Ok(image);
        }
        let mut carried = fs::read_dir(&root)?.next().is_some();
        if carried {
            let probe = self.probe(r)?;
            let (_, rest) = probe
                .split_once("\nARCA_MOUNTS\n")
                .ok_or_else(|| invalid("missing mount inventory"))?;
            if sections(rest)?.0.hide_old_files(&root)? {
                fs::remove_dir_all(&root)?;
                held = lock(&root)?;
                carried = false;
            } else {
                separate_links(&root)?;
            }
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
            format!("--rsync-path={}", sender()),
        ];
        for name in OMITTED {
            args.push(format!("--exclude=/{name}/***"));
        }
        args.extend([
            "--".into(),
            format!("{}:/", self.host),
            root.display().to_string(),
        ]);
        let mut last = args.clone();
        if carried {
            // By default rsync skips a file with the same size and the same second of change. An
            // earlier copy may have such a file with other content, so compare the content.
            last.insert(0, "--checksum".into());
        }
        let vanished = work.join(wire::VANISHED);
        if vanished.exists() {
            fs::remove_file(&vanished)?;
        }
        let mut gone = false;
        for pass in [&args, &last] {
            gone = match r.run_locked(&held, "rsync", pass) {
                Ok(_) => false,
                // Files disappeared between the listing and the copy, and nothing else failed.
                Err(e) if exit_code(&e) == Some(24) => {
                    if !rehearsal {
                        return Err(wire::Refusal {
                            source_changed: true,
                            ..Default::default()
                        }
                        .into());
                    }
                    true
                }
                Err(e) => return Err(e),
            };
        }
        if gone {
            File::create(&vanished)?;
        }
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
        r.run_locked(
            &held,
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
