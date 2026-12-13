//! Installed manifests and executables live together in an administrator- or user-owned directory.
use crate::{digest_ok, hash_reader, id_ok, invalid};
use rustix::fs::{self as fd, Mode, OFlags};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    marker::PhantomData,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path},
};

const MANIFEST_LIMIT: u64 = 64 << 10;
const IMAGE_LIMIT: u64 = 256 << 20;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub name: String,
    pub protocol: String,
    pub executable: String,
    pub sha256: String,
    pub capabilities: Vec<String>,
}

fn trusted_owner(uid: u32) -> bool {
    uid == 0 || uid == rustix::process::geteuid().as_raw()
}

#[test]
fn only_root_and_the_current_user_are_trusted() {
    let current = rustix::process::geteuid().as_raw();
    assert!(trusted_owner(0));
    assert!(trusted_owner(current));
    assert!(!trusted_owner(if current == 1 { 2 } else { 1 }));
}

fn safe(meta: &fs::Metadata) -> bool {
    trusted_owner(meta.uid()) && meta.mode() & 0o022 == 0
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
    if name.contains('/')
        || !matches!(
            Path::new(name).components().next(),
            Some(Component::Normal(_))
        )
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
fn check_name(name: &str) -> io::Result<()> {
    if !id_ok(name) {
        return Err(invalid("invalid plugin name"));
    }
    Ok(())
}

/// Each protocol owns its manifest constraints and executable image label.
pub trait Protocol {
    const IMAGE_NAME: &'static str;
    fn accepts(manifest: &Manifest) -> bool;
}

pub struct Verified<P> {
    protocol: PhantomData<P>,
    pub manifest: Manifest,
    pub(crate) image: File,
}
impl<P: Protocol> Verified<P> {
    pub fn load(path: &Path, name: &str) -> io::Result<Self> {
        check_name(name)?;
        Self::load_from(&dir(path)?, name)
    }

    fn load_from(dir: &File, name: &str) -> io::Result<Self> {
        let mut found = None;
        for ext in ["json", "toml"] {
            let file = match regular(dir, &format!("{name}.{ext}")) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                other => other?,
            };
            if found.is_some() {
                return Err(invalid("duplicate plugin manifest"));
            }
            let mut text = String::new();
            file.take(MANIFEST_LIMIT + 1).read_to_string(&mut text)?;
            if text.len() as u64 > MANIFEST_LIMIT {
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
        if manifest.name != name || !P::accepts(&manifest) || !digest_ok(&manifest.sha256) {
            return Err(invalid("invalid plugin manifest fields"));
        }
        let file = regular(dir, &manifest.executable)?;
        let metadata = file.metadata()?;
        if metadata.mode() & 0o111 == 0 {
            return Err(invalid("plugin is not executable"));
        }
        if metadata.len() > IMAGE_LIMIT {
            return Err(invalid("plugin too large"));
        }
        // Execute an immutable snapshot of precisely the bytes we hashed. Leave this sealed
        // descriptor open through exec so shebang interpreters can also open /proc/self/fd/N.
        let flags = fd::MemfdFlags::ALLOW_SEALING | fd::MemfdFlags::CLOEXEC;
        let image_fd = match fd::memfd_create(P::IMAGE_NAME, flags | fd::MemfdFlags::EXEC) {
            // Kernels before MFD_EXEC created executable memfds by default.
            Err(rustix::io::Errno::INVAL) => fd::memfd_create(P::IMAGE_NAME, flags)?,
            other => other?,
        };
        let mut image = File::from(image_fd);
        if io::copy(&mut file.take(IMAGE_LIMIT + 1), &mut image)? > IMAGE_LIMIT {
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
        Ok(Self {
            manifest,
            image,
            protocol: PhantomData,
        })
    }
}
pub fn list<P: Protocol>(path: &Path) -> io::Result<serde_json::Value> {
    let directory = dir(path)?;
    let mut names = BTreeSet::new();
    for item in fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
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
        .map(|name| {
            match check_name(&name).and_then(|_| Verified::<P>::load_from(&directory, &name)) {
                Ok(v) => {
                    serde_json::json!({"name":name,"verified":true,"sha256":v.manifest.sha256})
                }
                Err(_) => serde_json::json!({"name":name,"verified":false}),
            }
        })
        .collect())
}
