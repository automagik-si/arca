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
const PROBE: &str = "set -eu; cat /etc/machine-id; uname -m; getconf _NPROCESSORS_ONLN; awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo; sed -n 's/^PRETTY_NAME=//p' /etc/os-release; echo ARCA_MOUNTS; findmnt -rn -o TARGET; echo ARCA_UNITS; systemctl list-unit-files --no-legend --no-pager --plain";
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
/// rsync -x copies one device. Only deliberately excluded or obsolete mounts
/// may sit outside it, including descendants such as /sys/fs/cgroup.
fn validate_mounts(mounts: &[String]) -> io::Result<()> {
    if !mounts.iter().any(|p| p == "/")
        || mounts.iter().any(|p| {
            let p = Path::new(p);
            p != Path::new("/")
                && !["/proc", "/sys", "/dev", "/run", "/tmp", "/boot"]
                    .iter()
                    .any(|root| p.starts_with(root))
        })
    {
        return Err(invalid(
            "SSH source has an additional filesystem outside the root copy",
        ));
    }
    Ok(())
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
        i.mounts = mounts.lines().map(str::to_owned).collect();
        validate_mounts(&i.mounts)?;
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
        for name in ["proc", "sys", "dev", "run", "tmp"] {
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
        for dir in ["proc", "sys", "dev", "run", "tmp"] {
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_separate_data_filesystems_before_copying() {
        assert!(validate_mounts(&["/".into(), "/dev/shm".into(), "/boot/efi".into()]).is_ok());
        for path in ["/home", "/var", "/run-data"] {
            assert!(validate_mounts(&["/".into(), path.into()]).is_err());
        }
    }
}
