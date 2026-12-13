//! Installed manifests and executables live together in an administrator- or user-owned directory.
use super::*;
use rustix::fs::{self as fd, Mode, OFlags};
use std::{
    fs::{self, File},
    io::{Seek, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub name: String,
    pub protocol: String,
    pub executable: String,
    pub sha256: String,
    pub capabilities: Vec<String>,
}

fn safe(meta: &fs::Metadata) -> bool {
    (meta.uid() == 0 || meta.uid() == rustix::process::geteuid().as_raw())
        && meta.mode() & 0o022 == 0
}
fn dir(path: &Path) -> io::Result<File> {
    let dir = File::from(fd::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if !safe(&dir.metadata()?) {
        return Err(invalid("unsafe plugin directory"));
    }
    Ok(dir)
}
fn regular(dir: &File, name: &str) -> io::Result<File> {
    if !matches!(
        Path::new(name).components().collect::<Vec<_>>().as_slice(),
        [Component::Normal(_)]
    ) || name.contains('/')
    {
        return Err(invalid("expected a plugin directory entry"));
    }
    let file = File::from(fd::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let meta = file.metadata()?;
    if !meta.is_file() || !safe(&meta) {
        return Err(invalid("unsafe plugin file"));
    }
    Ok(file)
}
pub struct Verified {
    pub manifest: Manifest,
    pub(crate) image: File,
}
impl Verified {
    pub fn load(path: &Path, name: &str) -> io::Result<Self> {
        if !id_ok(name) {
            return Err(invalid("invalid plugin name"));
        }
        let dir = dir(path)?;
        let mut found = None;
        for ext in ["json", "toml"] {
            let file = match regular(&dir, &format!("{name}.{ext}")) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                other => other?,
            };
            if found.is_some() {
                return Err(invalid("duplicate plugin manifest"));
            }
            let mut text = String::new();
            file.take(65537).read_to_string(&mut text)?;
            if text.len() > 65536 {
                return Err(invalid("manifest too large"));
            }
            let manifest: Manifest = if ext == "json" {
                serde_json::from_str(&text).map_err(|_| invalid("invalid JSON manifest"))?
            } else {
                toml::from_str(&text).map_err(|_| invalid("invalid TOML manifest"))?
            };
            found = Some(manifest);
        }
        let mut manifest = found.ok_or_else(|| invalid("missing plugin manifest"))?;
        manifest.sha256.make_ascii_lowercase();
        if manifest.name != name
            || manifest.protocol != PROTOCOL
            || !methods_ok(&manifest.capabilities)
            || !digest_ok(&manifest.sha256)
        {
            return Err(invalid("invalid plugin manifest fields"));
        }
        let file = regular(&dir, &manifest.executable)?;
        if file.metadata()?.mode() & 0o111 == 0 {
            return Err(invalid("plugin is not executable"));
        }
        // Execute an immutable snapshot of precisely the bytes we hashed. Leave this sealed
        // descriptor open through exec so shebang interpreters can also open /proc/self/fd/N.
        let flags = fd::MemfdFlags::ALLOW_SEALING | fd::MemfdFlags::CLOEXEC;
        let image_fd = match fd::memfd_create("arca-import", flags | fd::MemfdFlags::EXEC) {
            // Kernels before MFD_EXEC created executable memfds by default.
            Err(rustix::io::Errno::INVAL) => fd::memfd_create("arca-import", flags)?,
            other => other?,
        };
        let mut image = File::from(image_fd);
        let max = 256 << 20;
        if io::copy(&mut file.take(max + 1), &mut image)? > max {
            return Err(invalid("plugin too large"));
        }
        image.flush()?;
        fd::fcntl_add_seals(
            &image,
            fd::SealFlags::WRITE
                | fd::SealFlags::GROW
                | fd::SealFlags::SHRINK
                | fd::SealFlags::SEAL,
        )?;
        image.rewind()?;
        if hash_reader(&image)? != manifest.sha256 {
            return Err(invalid("plugin SHA-256 mismatch"));
        }
        let image = File::from(fd::open(
            format!("/proc/self/fd/{}", image.as_raw_fd()),
            OFlags::RDONLY,
            Mode::empty(),
        )?);
        Ok(Self { manifest, image })
    }
}
pub fn list(path: &Path) -> io::Result<serde_json::Value> {
    let _dir = dir(path)?;
    let mut names = BTreeSet::new();
    for item in fs::read_dir(path)? {
        let file = item?.path();
        if matches!(
            file.extension().and_then(|s| s.to_str()),
            Some("json" | "toml")
        ) && let Some(name) = file.file_stem().and_then(|s| s.to_str())
        {
            names.insert(name.to_owned());
        }
    }
    Ok(names
        .into_iter()
        .map(|name| match Verified::load(path, &name) {
            Ok(v) => serde_json::json!({"name":name,"verified":true,"sha256":v.manifest.sha256}),
            Err(_) => serde_json::json!({"name":name,"verified":false}),
        })
        .collect())
}
