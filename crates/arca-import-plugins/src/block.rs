use super::*;
use arca_import_normalize::disk;
use std::os::unix::fs::MetadataExt;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    name: String,
    vcpu: u32,
    mem_mib: u64,
    source: Source,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Source {
    Raw {
        path: PathBuf,
    },
    Qcow2 {
        path: PathBuf,
        #[serde(default)]
        backing: Vec<PathBuf>,
    },
    Rbd {
        snapshot: String,
    },
}
impl Source {
    fn paths(&self) -> Vec<PathBuf> {
        match self {
            Self::Raw { path } => vec![path.clone()],
            Self::Qcow2 { path, backing } => std::iter::once(path.clone())
                .chain(backing.iter().cloned())
                .collect(),
            Self::Rbd { .. } => vec![],
        }
    }
}
/// Read guest metadata from each candidate at its byte offset, without opening a
/// kernel block device. Only mount points and unit names leave the guest.
fn raw_inventory(r: &dyn Runner, path: &Path, i: &mut Inventory) -> io::Result<()> {
    let name = path
        .to_str()
        .filter(|p| !p.contains('?'))
        .ok_or_else(|| invalid("unsupported block filename"))?;
    for (offset, _) in disk::ranges(path)? {
        let image = format!("{name}?offset={offset}");
        let probe = |command: &str| r.run("debugfs", &["-R".into(), command.into(), image.clone()]);
        let table = probe("cat /etc/fstab")?;
        let mounts: Vec<_> = String::from_utf8_lossy(&table)
            .lines()
            .filter_map(|line| {
                line.split('#')
                    .next()?
                    .split_whitespace()
                    .nth(1)
                    .map(str::to_owned)
            })
            .collect();
        if !mounts.iter().any(|m| m == "/") {
            continue;
        }
        if !i.mounts.is_empty() {
            return Err(invalid("ambiguous Linux root filesystems"));
        }
        i.mounts = mounts;
        let release = probe("cat /usr/lib/os-release")?;
        if let Some(os) = String::from_utf8_lossy(&release)
            .lines()
            .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        {
            i.os = os.trim_matches('"').to_owned();
        }
        for dir in ["/usr/lib/systemd/system", "/etc/systemd/system"] {
            let listing = probe(&format!("ls -p {dir}"))?;
            i.units.extend(
                String::from_utf8_lossy(&listing)
                    .lines()
                    .filter_map(|line| line.split('/').nth(5))
                    .filter(|unit| {
                        unit.ends_with(".service")
                            || unit.ends_with(".target")
                            || unit.ends_with(".socket")
                    })
                    .map(str::to_owned),
            );
        }
        i.units.sort();
        i.units.dedup();
        i.services = i
            .units
            .iter()
            .filter(|u| u.ends_with(".service"))
            .cloned()
            .collect();
    }
    Ok(())
}
impl Adapter for Block {
    fn name(&self) -> &str {
        &self.name
    }
    fn inspect(&self, r: &dyn Runner) -> io::Result<Inventory> {
        let mut identity = serde_json::to_vec(self)?;
        let bytes = match &self.source {
            Source::Rbd { snapshot } => {
                let (pool, image, snap) = snapshot
                    .split_once('/')
                    .and_then(|(p, s)| s.split_once('@').map(|(i, s)| (p, i, s)))
                    .ok_or_else(|| invalid("expected pool/image@snapshot"))?;
                if [pool, image, snap].into_iter().any(|s| {
                    s.is_empty()
                        || s.starts_with('-')
                        || !s
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                }) {
                    return Err(invalid("invalid snapshot reference"));
                }
                let output = r.run(
                    "rbd",
                    &[
                        "info".into(),
                        "--format".into(),
                        "json".into(),
                        snapshot.clone(),
                    ],
                )?;
                let info: Value = serde_json::from_slice(&output)?;
                let snapshots = r.run(
                    "rbd",
                    &[
                        "snap".into(),
                        "ls".into(),
                        "--format".into(),
                        "json".into(),
                        format!("{pool}/{image}"),
                    ],
                )?;
                let snapshots: Vec<Value> = serde_json::from_slice(&snapshots)?;
                let snap_id = snapshots
                    .iter()
                    .find(|row| row["name"] == snap)
                    .and_then(|row| row["id"].as_u64())
                    .ok_or_else(|| invalid("missing immutable snapshot ID"))?;
                let image_id = info["id"]
                    .as_str()
                    .ok_or_else(|| invalid("missing RBD image ID"))?;
                identity.extend(serde_json::to_vec(&(image_id, snap_id))?);
                info["size"]
                    .as_u64()
                    .ok_or_else(|| invalid("unknown snapshot size"))?
            }
            source => {
                let paths = source.paths();
                if paths.iter().any(|p| !p.is_absolute())
                    || disk::qcow(&paths[0])? != matches!(source, Source::Qcow2 { .. })
                {
                    return Err(invalid("invalid local disk format or path"));
                }
                let (_, bytes) = disk::block_graph(&paths)?;
                for p in paths {
                    let m = fs::metadata(p)?;
                    identity.extend(serde_json::to_vec(&(
                        m.dev(),
                        m.ino(),
                        m.len(),
                        m.ctime(),
                        m.ctime_nsec(),
                    ))?);
                }
                bytes
            }
        };
        let mut i = inventory(bytes, wire::sha(&identity), self.vcpu, self.mem_mib);
        if let Source::Raw { path } = &self.source {
            raw_inventory(r, path, &mut i)?;
        }
        if i.mounts.is_empty() {
            i.warnings.push(Warning {
                code: "guest-metadata-checked-offline".into(),
            });
        }
        Ok(i)
    }
    fn materialize(&self, r: &dyn Runner, work: &Path, _rehearsal: bool) -> io::Result<PathBuf> {
        if let Source::Raw { path } = &self.source {
            return Ok(path.clone());
        }
        let output = work.join("disk.raw");
        if output.is_file() {
            return Ok(output);
        }
        let temp = work.join("disk.partial");
        if temp.exists() {
            fs::remove_file(&temp)?;
        }
        let dest = temp
            .to_str()
            .ok_or_else(|| invalid("invalid staging path"))?
            .to_owned();
        match &self.source {
            Source::Qcow2 { .. } => {
                let (graph, _) = disk::block_graph(&self.source.paths())?;
                r.run(
                    "qemu-img",
                    &[
                        "convert".into(),
                        "-O".into(),
                        "raw".into(),
                        format!("json:{graph}"),
                        dest,
                    ],
                )?;
            }
            Source::Rbd { snapshot } => {
                r.run("rbd", &["export".into(), snapshot.clone(), dest])?;
            }
            Source::Raw { .. } => unreachable!(),
        }
        fs::rename(temp, &output)?;
        Ok(output)
    }
}
