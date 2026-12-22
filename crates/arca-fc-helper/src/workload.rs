//! Install OCI image backing files at the paths recorded by Firecracker.
//! The same operation precedes both boot and snapshot load.

use std::ffi::OsStr;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, flock, open, openat, statat, unlinkat};

use crate::{
    FileLock, JAIL_USERS, Settings, WORKSPACE_USERS, chown, clone_file, file_ok, jail_uid,
    lock_jail, shipped, start_lock,
};

pub const WORKLOAD_DATA_DISK: &str = "workload-data.ext4";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadImageFormat {
    Erofs,
    Squashfs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadImage {
    name: String,
    format: WorkloadImageFormat,
}

impl WorkloadImage {
    pub fn parse(name: &str) -> Result<Self, String> {
        let (digest, suffix) = name.split_once('.').ok_or("invalid OCI image file name")?;
        let (version, extension) = suffix
            .split_once('.')
            .ok_or("missing OCI image file version")?;
        let number = version
            .strip_prefix('v')
            .ok_or("invalid OCI image file version")?;
        if number.is_empty()
            || number.starts_with('0')
            || !number.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("invalid OCI image file version".into());
        }
        let format = match extension {
            "erofs" => WorkloadImageFormat::Erofs,
            "squashfs" => WorkloadImageFormat::Squashfs,
            _ => return Err("invalid OCI image file extension".into()),
        };
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid OCI image file digest".into());
        }
        Ok(Self {
            name: name.into(),
            format,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn format(&self) -> WorkloadImageFormat {
        self.format
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadData {
    /// An ext4 template in the image directory. Each jail gets its own clone.
    Scratch(String),
    /// A provisioned ext4 file in <store>/.workload-data/<pool>.
    Persistent(String),
}

impl WorkloadData {
    pub(crate) fn parse(kind: &str, name: &str) -> Result<Self, String> {
        let name = file_ok(name)?;
        if !name.ends_with(".ext4") {
            return Err("the workload data disk must have an .ext4 suffix".into());
        }
        match kind {
            "scratch" => Ok(Self::Scratch(name)),
            "persistent" => Ok(Self::Persistent(name)),
            _ => Err("unknown workload data disk type".into()),
        }
    }

    pub(crate) fn words(&self) -> (&str, &str) {
        match self {
            Self::Scratch(name) => ("scratch", name),
            Self::Persistent(name) => ("persistent", name),
        }
    }
}

fn regular(path: &Path) -> Result<Metadata, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!(
            "{} must be a nonempty regular file",
            path.display()
        ));
    }
    Ok(meta)
}

fn read_only_image(settings: &Settings, source: &Path, dest: &Path) -> Result<(), String> {
    let meta = regular(source)?;
    let reserved = settings.uid_base..settings.uid_base + JAIL_USERS + 1 + WORKSPACE_USERS;
    if meta.mode() & 0o666 != 0o444 || reserved.contains(&meta.uid()) {
        return Err(format!(
            "{} must be readable and immutable to jail users",
            source.display()
        ));
    }
    // Keep one backing inode for DAX over all jails. The image and jail
    // directories must reside on the same filesystem.
    fs::hard_link(source, dest).map_err(|error| format!("linking {}: {error}", source.display()))
}

pub(super) fn protected(path: &Path) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o022 != 0
    {
        return Err(format!(
            "{} is not a protected volume directory",
            path.display()
        ));
    }
    Ok(())
}

pub(crate) fn publish(settings: &Settings, image: &WorkloadImage) -> Result<String, String> {
    let _lock = start_lock(settings)?;
    let path = settings.images.join(image.name());
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() && meta.len() != 0 && meta.mode() & 0o777 == 0o444 => {
            return Ok(String::new());
        }
        Ok(_) => return Err("unsafe existing workload image".into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.to_string()),
    }
    let temporary = settings.images.join(format!(".{}.part", image.name()));
    staged(&temporary, &path, |file| {
        const MAX_IMAGE: u64 = 5 << 30;
        let bytes = io::copy(&mut io::stdin().lock().take(MAX_IMAGE + 1), &mut &*file)
            .map_err(|err| err.to_string())?;
        if bytes == 0 || bytes > MAX_IMAGE {
            return Err("invalid workload image size".into());
        }
        file.set_permissions(fs::Permissions::from_mode(0o444))
            .map_err(|err| err.to_string())
    })
}

/// The volumes a microVM's disk may be.
pub(crate) const VOLUMES: &[&str] = &[".workload-data"];

/// The folders of a pool's volumes, from the one in the store down: `kind` is where that kind of volume is kept.
fn volume_folders(settings: &Settings, kind: &[&str], pool: &str) -> Vec<PathBuf> {
    let mut path = settings.store.clone();
    kind.iter()
        .chain([&pool])
        .map(|part| {
            path.push(part);
            path.clone()
        })
        .collect()
}

pub(crate) fn provision(
    settings: &Settings,
    kind: &[&str],
    pool: &str,
    name: &str,
    bytes: u64,
) -> Result<String, String> {
    let _lock = start_lock(settings)?;
    if !crate::pool_ranges(settings)?.contains_key(pool) {
        return Err("unknown workload pool".into());
    }
    let folders = volume_folders(settings, kind, pool);
    for path in &folders {
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.to_string()),
        }
        protected(path)?;
    }
    let dir = folders.last().expect("the pool's folder");
    let path = dir.join(name);
    match fs::symlink_metadata(&path) {
        Ok(meta)
            if meta.is_file()
                && meta.len() == bytes
                && meta.nlink() == 1
                && meta.mode() & 0o777 == 0o600 =>
        {
            return Ok(String::new());
        }
        Ok(_) => return Err("workload volume size differs or the volume is attached".into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.to_string()),
    }
    let temporary = dir.join(format!(".{name}.part"));
    staged(&temporary, &path, |file| {
        file.set_len(bytes).map_err(|err| err.to_string())?;
        let path = temporary
            .to_str()
            .ok_or("workload volume path is not UTF-8")?;
        crate::sh("/usr/sbin/mkfs.ext4", &["-F", "-q", "-m", "0", path])
    })
}

pub(crate) fn remove(
    settings: &Settings,
    kind: &[&str],
    pool: &str,
    name: &str,
    sys_block: &Path,
) -> Result<String, String> {
    remove_checked(
        settings,
        kind,
        pool,
        name,
        sys_block,
        crate::loop_status::backing_identity,
    )
}

fn remove_checked(
    settings: &Settings,
    kind: &[&str],
    pool: &str,
    name: &str,
    sys_block: &Path,
    probe: impl Fn(&OsStr) -> io::Result<Option<(u64, u64)>>,
) -> Result<String, String> {
    let _lock = start_lock(settings)?;
    if !crate::pool_ranges(settings)?.contains_key(pool) {
        return Err("unknown workload pool".into());
    }
    let folders = volume_folders(settings, kind, pool);
    for path in &folders {
        if fs::symlink_metadata(path).is_err_and(|err| err.kind() == io::ErrorKind::NotFound) {
            return Ok(String::new());
        }
        protected(path)?;
    }
    let dir = folders.last().expect("the pool's folder");
    remove_volume(dir, name, sys_block, probe)
}

pub(super) fn open_volume_dir(dir: &Path) -> Result<File, String> {
    protected(dir)?;
    open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|err| err.to_string())
}

pub(super) fn lock_volume(
    dir: &File,
    name: &str,
    required_mode: Option<u32>,
) -> Result<Option<(FileLock, Metadata)>, String> {
    let volume = match openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(err) => return Err(format!("could not open the workload volume: {err}")),
    };
    flock(&volume, FlockOperation::NonBlockingLockExclusive)
        .map_err(|err| format!("could not lock the workload volume exclusively: {err}"))?;
    let volume = FileLock(volume);
    let meta = volume.file().metadata().map_err(|err| err.to_string())?;
    if !meta.is_file()
        || meta.nlink() != 1
        || required_mode.is_some_and(|mode| meta.mode() & 0o7777 != mode)
    {
        return Err("the workload volume is unsafe or still attached".into());
    }
    Ok(Some((volume, meta)))
}

pub(super) fn remove_volume(
    dir: &Path,
    name: &str,
    sys_block: &Path,
    probe: impl Fn(&OsStr) -> io::Result<Option<(u64, u64)>>,
) -> Result<String, String> {
    let dir = open_volume_dir(dir)?;
    let Some((volume, meta)) = lock_volume(&dir, name, Some(0o600))? else {
        dir.sync_all().map_err(|err| err.to_string())?;
        return Ok(String::new());
    };
    check_loop_backing(sys_block, &meta, probe)?;
    let named = statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|err| err.to_string())?;
    if named.st_dev != meta.dev()
        || named.st_ino != meta.ino()
        || named.st_nlink != 1
        || named.st_mode != meta.mode()
    {
        return Err("the workload volume changed during removal".into());
    }
    unlinkat(&dir, name, AtFlags::empty()).map_err(|err| err.to_string())?;
    drop(volume);
    dir.sync_all().map_err(|err| err.to_string())?;
    Ok(String::new())
}

fn check_loop_backing(
    sys_block: &Path,
    volume: &Metadata,
    probe: impl Fn(&OsStr) -> io::Result<Option<(u64, u64)>>,
) -> Result<(), String> {
    let unknown = |err| format!("could not verify workload volume loop attachments: {err}");
    for device in fs::read_dir(sys_block).map_err(unknown)? {
        let device = device.map_err(unknown)?.file_name();
        let Some(number) = device.as_bytes().strip_prefix(b"loop") else {
            continue;
        };
        if number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
            continue;
        }
        if probe(&device).map_err(unknown)? == Some((volume.dev(), volume.ino())) {
            return Err("the workload volume backs a loop device".into());
        }
    }
    Ok(())
}

pub(crate) fn staged(
    temporary: &Path,
    target: &Path,
    write: impl FnOnce(&File) -> Result<(), String>,
) -> Result<String, String> {
    // The caller holds the helper's lock and the staging directory is protected.
    match fs::remove_file(temporary) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.to_string()),
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temporary)
        .map_err(|err| err.to_string())?;
    let publish = || -> io::Result<()> {
        file.sync_all()?;
        fs::rename(temporary, target)?;
        File::open(target.parent().expect("workload store path"))?.sync_all()
    };
    let result = write(&file).and_then(|()| publish().map_err(|err| err.to_string()));
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result.map(|()| String::new())
}

fn data_disk(
    settings: &Settings,
    pool: &str,
    data: &WorkloadData,
    dest: &Path,
) -> Result<(), String> {
    match data {
        WorkloadData::Scratch(name) => {
            let source = shipped(settings, name)?;
            regular(&source)?;
            clone_file(&source, dest, 0o600).map(|_| ())
        }
        WorkloadData::Persistent(name) => {
            let volumes = settings.store.join(".workload-data");
            protected(&volumes)?;
            let pool = volumes.join(pool);
            let dir = open_volume_dir(&pool)?;
            let source = pool.join(name);
            let (_lock, meta) = lock_volume(&dir, name, Some(0o600))?
                .ok_or_else(|| format!("{} is missing", source.display()))?;
            if meta.len() == 0 {
                return Err(format!(
                    "{} must be a nonempty regular file",
                    source.display()
                ));
            }
            // start_lock serializes this check and link. The jail's link
            // remains until the helper reaps the stopped jail.
            fs::hard_link(source, dest)
                .map_err(|error| format!("attaching workload volume: {error}"))
        }
    }
}

pub(crate) fn install(
    settings: &Settings,
    pool: &str,
    jail_name: &str,
    image: &WorkloadImage,
    data: &WorkloadData,
) -> Result<(), String> {
    let _start = start_lock(settings)?;
    let jail = settings.jail(jail_name);
    let _jail = lock_jail(&jail)?.ok_or("the workload jail is missing")?;
    if fs::read_to_string(jail.join("arca-pool")).ok().as_deref() != Some(pool) {
        return Err("the workload jail belongs to another pool".into());
    }
    let users = crate::pool_ranges(settings)?
        .get(pool)
        .copied()
        .flatten()
        .ok_or("the workload jail's pool has no UID range")?;
    let slot = fs::read_to_string(jail.join("arca-slot"))
        .map_err(|error| format!("workload slot: {error}"))?;
    let slot = crate::number::<u32>(&slot, "slot")?;
    if slot >= crate::POOL_USERS {
        return Err("workload slot is outside its pool's UID range".into());
    }
    let root = jail.join("root");
    let image_path = root.join(image.name());
    let data_path = root.join(WORKLOAD_DATA_DISK);
    read_only_image(settings, &settings.images.join(image.name()), &image_path)?;
    let (kind, name) = data.words();
    let install = WorkloadData::parse(kind, name).and_then(|data| {
        data_disk(settings, pool, &data, &data_path)?;
        // For persistent volumes this changes the shared inode's owner.
        // S7 tooling must expect the owner from the most recent attachment.
        if let Err(error) = chown(&data_path, jail_uid(settings, users, slot), settings.gid) {
            let _ = fs::remove_file(&data_path);
            return Err(error);
        }
        Ok(())
    });
    if install.is_err() {
        let _ = fs::remove_file(&image_path);
    }
    install
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn workload_device_arguments_only_accept_pinned_images_and_named_ext4_disks() {
        let digest = "ab".repeat(32);
        let image = format!("{digest}.v1.erofs");
        let parse = |image: &str, kind: &str, disk: &str| {
            crate::Command::parse(
                &["jail-image", "test", "test-job", image, kind, disk].map(str::to_owned),
            )
        };
        for name in [&image, &format!("{digest}.v1.squashfs")] {
            let command = parse(name, "scratch", "empty.ext4").unwrap();
            assert_eq!(command, crate::Command::parse(&command.args()).unwrap());
        }
        for suffix in [
            "erofs",
            "squashfs",
            "v.erofs",
            "v0.erofs",
            "v01.erofs",
            "v1.extra.erofs",
            "v1/erofs",
            "v1.raw",
        ] {
            assert!(parse(&format!("{digest}.{suffix}"), "scratch", "empty.ext4").is_err());
        }
        assert!(parse("root.erofs", "scratch", "empty.ext4").is_err());
        assert!(parse(&image, "persistent", "../data.ext4").is_err());
        assert!(parse(&image, "persistent", "data").is_err());
        assert!(parse(&image, "raw", "empty.ext4").is_err());
        let remove = |disk: &str| {
            crate::Command::parse(&["workload-volume-remove", "test", disk].map(str::to_owned))
        };
        let command = remove("data.ext4").unwrap();
        assert_eq!(command, crate::Command::parse(&command.args()).unwrap());
        assert!(remove("../data.ext4").is_err());
        assert!(remove("data").is_err());
    }

    #[test]
    fn jailed_images_share_the_inode_and_writable_volumes_have_one_attachment() {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let lab = std::env::temp_dir().join(format!(
            "arca-fc-workload-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&lab).unwrap();
        let _cleanup = std::mem::DropGuard::new(lab.clone(), |dir| {
            fs::remove_dir_all(dir).unwrap();
        });
        let settings = Settings {
            images: lab.join("images"),
            store: lab.join("store"),
            jails: lab.join("jails"),
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            workspace_storage: Default::default(),
            vm_import_max_bytes: None,
            gpu_services: false,
            uid_base: 200000,
            gid: 200000,
        };
        let volumes = settings.store.join(".workload-data/test");
        fs::create_dir_all(&volumes).unwrap();
        fs::create_dir(&settings.jails).unwrap();
        crate::reserve_pool(&settings, "test", 1).unwrap();
        for directory in [&volumes, &settings.store.join(".workload-data")] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::create_dir(&settings.images).unwrap();
        let source = settings
            .images
            .join(format!("{}.v1.erofs", "ab".repeat(32)));
        fs::write(&source, b"image").unwrap();
        let backing = lab.join("backing.erofs");
        assert!(read_only_image(&settings, &source, &backing).is_err());
        fs::set_permissions(&source, fs::Permissions::from_mode(0o444)).unwrap();
        read_only_image(&settings, &source, &backing).unwrap();
        let restored = lab.join("restored.erofs");
        read_only_image(&settings, &source, &restored).unwrap();
        let inode = fs::metadata(&source).unwrap().ino();
        assert_eq!(fs::metadata(backing).unwrap().ino(), inode);
        assert_eq!(fs::metadata(restored).unwrap().ino(), inode);

        let volume = volumes.join("data.ext4");
        fs::write(&volume, b"persistent data").unwrap();
        fs::set_permissions(&volume, fs::Permissions::from_mode(0o600)).unwrap();
        let data = WorkloadData::Persistent("data.ext4".into());
        let disk = lab.join("first.ext4");
        let second = lab.join("second.ext4");
        data_disk(&settings, "test", &data, &disk).unwrap();
        assert!(data_disk(&settings, "test", &data, &second).is_err());
        assert!(
            remove(
                &settings,
                VOLUMES,
                "test",
                "data.ext4",
                Path::new("/sys/block")
            )
            .is_err()
        );
        fs::remove_file(&disk).unwrap();
        data_disk(&settings, "test", &data, &second).unwrap();
        assert_eq!(fs::read(&second).unwrap(), b"persistent data");
        let other = volumes.join("other.ext4");
        fs::write(&other, b"other volume").unwrap();
        fs::remove_file(second).unwrap();
        let sys_block = lab.join("sys/block");
        fs::create_dir_all(sys_block.join("loop0")).unwrap();
        let identity = |file: &File| {
            let meta = file.metadata().unwrap();
            (meta.dev(), meta.ino())
        };
        let remove = |sys_block: &Path, status: io::Result<Option<(u64, u64)>>| {
            remove_checked(
                &settings,
                VOLUMES,
                "test",
                "data.ext4",
                sys_block,
                |device| {
                    assert_eq!(device, "loop0");
                    status.as_ref().copied().map_err(|err| err.kind().into())
                },
            )
        };
        let held = File::open(&volume).unwrap();
        flock(&held, FlockOperation::LockShared).unwrap();
        assert!(
            remove(&sys_block, Ok(None))
                .unwrap_err()
                .contains("exclusively")
        );
        assert_eq!(fs::read(&volume).unwrap(), b"persistent data");
        let target = identity(&held);
        assert!(data_disk(&settings, "test", &data, &disk).is_err());
        held.unlock().unwrap();
        assert!(
            remove(&sys_block, Ok(Some(target)))
                .unwrap_err()
                .contains("backs a loop device")
        );
        assert!(
            remove(&sys_block, Err(io::ErrorKind::PermissionDenied.into()))
                .unwrap_err()
                .contains("could not verify workload volume loop attachments")
        );
        assert_eq!(fs::read(&volume).unwrap(), b"persistent data");
        assert!(remove(&lab.join("missing"), Ok(None)).is_err());
        assert!(volume.is_file());
        // An unrelated loop keeps its inode alive after the backing filename disappears.
        let unrelated = File::open(&other).unwrap();
        fs::remove_file(&other).unwrap();
        assert!(!other.exists());
        assert_ne!(identity(&unrelated), target);
        remove(&sys_block, Ok(Some(identity(&unrelated)))).unwrap();
        remove(&sys_block, Ok(None)).unwrap();
        assert!(!volume.exists());
    }
}
