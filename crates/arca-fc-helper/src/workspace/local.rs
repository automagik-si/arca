use super::*;
use crate::workload::{lock_volume, open_volume_dir, remove_volume};
use rustix::fs::{AtFlags, Gid, Mode, OFlags, Uid, fchmod, fchown, openat, unlinkat};
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;

const SIZE: u64 = 20 * 1024 * 1024 * 1024;

fn directory(settings: &Settings) -> PathBuf {
    settings.store.join(".workspace-data")
}

fn private_dir(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.mode() & 0o7777 == 0o700 => {
            crate::workload::protected(path)?;
            Ok(true)
        }
        Ok(_) => Err("workspace data directory must have mode 0700".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

pub(super) fn create(settings: &Settings, id: &str) -> Result<(), String> {
    let path = directory(settings);
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .and_then(|()| fs::File::open(&settings.store)?.sync_all())
                .map_err(|error| error.to_string())?;
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.to_string()),
    }
    private_dir(&path)?;
    let dir = open_volume_dir(&path)?;
    let name = format!("ws-{id}.img");
    let file = fs::File::from(
        openat(
            &dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|error| error.to_string())?,
    );
    let result = (|| {
        fchmod(&file, Mode::RUSR | Mode::WUSR)?;
        file.set_len(SIZE)?;
        file.sync_all()?;
        dir.sync_all()
    })();
    if result.is_err() {
        let _ = unlinkat(&dir, name.as_str(), AtFlags::empty());
    }
    result.map_err(|error| error.to_string())
}

pub(super) struct Disk {
    file: fs::File,
    path: PathBuf,
}

impl Disk {
    pub(super) fn open(
        settings: &Settings,
        id: &str,
        required_mode: Option<u32>,
    ) -> Result<Option<Self>, String> {
        let path = directory(settings);
        if !private_dir(&path)? {
            return Ok(None);
        }
        let name = format!("ws-{id}.img");
        let dir = open_volume_dir(&path)?;
        Ok(
            lock_volume(&dir, &name, required_mode)?.map(|(file, _)| Self {
                file,
                path: path.join(name),
            }),
        )
    }

    pub(super) fn attach(&self, root: &Path, uid: u32, gid: u32) -> Result<(), String> {
        fchown(
            &self.file,
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
        )
        .map_err(|error| error.to_string())?;
        fs::hard_link(&self.path, root.join(DATA_DISK)).map_err(|error| error.to_string())
    }

    pub(super) fn restore(&self) -> Result<(), String> {
        fchown(
            &self.file,
            Some(rustix::process::geteuid()),
            Some(rustix::process::getegid()),
        )
        .and_then(|()| fchmod(&self.file, Mode::RUSR | Mode::WUSR))
        .map_err(|error| error.to_string())
    }
}

pub(super) fn remove(settings: &Settings, id: &str) -> Result<(), String> {
    let dir = directory(settings);
    if private_dir(&dir)? {
        remove_volume(
            &dir,
            &format!("ws-{id}.img"),
            Path::new("/sys/block"),
            crate::loop_status::backing_identity,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{FlockOperation, flock};

    #[test]
    fn local_workspace_disk_lifecycle_and_loop_guards() {
        let dir = std::env::temp_dir().join(format!("arca-ws-disk-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let settings: Settings = serde_json::from_value(json!({
            "store": dir, "images": dir, "jails":dir, "firecracker":"firecracker",
            "jailer":"jailer", "uidBase":200000, "gid":200000
        }))
        .unwrap();
        assert_eq!(settings.workspace_storage, WorkspaceStorage::Rbd);
        assert_eq!(json!(WorkspaceStorage::Rbd), "rbd");
        assert_eq!(json!(WorkspaceStorage::Local), "local");
        let settings = Settings {
            workspace_storage: WorkspaceStorage::Local,
            ..settings
        };
        let id = "svc_0123456789abcdef0123456789abcdef";
        execute(&settings, &WorkspaceCommand::Create(id.into())).unwrap();
        assert!(execute(&settings, &WorkspaceCommand::Create(id.into())).is_err());
        let volume_dir = directory(&settings);
        let filename = format!("ws-{id}.img");
        let volume = volume_dir.join(&filename);
        let original = fs::metadata(&volume).unwrap();
        assert_eq!(original.len(), SIZE);
        assert_eq!(original.blocks(), 0);
        assert_eq!(original.mode() & 0o7777, 0o600);
        assert_eq!(fs::metadata(&volume_dir).unwrap().mode() & 0o7777, 0o700);

        let held = fs::File::open(&volume).unwrap();
        flock(&held, FlockOperation::LockShared).unwrap();
        assert!(
            Disk::open(&settings, id, Some(0o600))
                .err()
                .unwrap()
                .contains("exclusively")
        );
        let sys_block = dir.join("sys/block");
        fs::create_dir_all(sys_block.join("loop0")).unwrap();
        let remove = |status: std::io::Result<_>| {
            remove_volume(&volume_dir, &filename, &sys_block, |name| {
                assert_eq!(name, "loop0");
                status
                    .as_ref()
                    .copied()
                    .map_err(|error| error.kind().into())
            })
        };
        assert!(remove(Ok(None)).unwrap_err().contains("exclusively"));
        drop(held);

        let root = dir.join("root");
        fs::create_dir(&root).unwrap();
        let disk = Disk::open(&settings, id, Some(0o600)).unwrap().unwrap();
        let (uid, gid) = if rustix::process::geteuid().is_root() {
            (settings.uid_base, settings.gid)
        } else {
            (original.uid(), original.gid())
        };
        disk.attach(&root, uid, gid).unwrap();
        assert_eq!(
            fs::metadata(root.join(DATA_DISK)).unwrap().ino(),
            original.ino()
        );
        assert_eq!(
            (
                fs::metadata(&volume).unwrap().uid(),
                fs::metadata(&volume).unwrap().gid()
            ),
            (uid, gid)
        );
        drop(disk);
        assert!(Disk::open(&settings, id, Some(0o600)).is_err());
        assert!(remove(Ok(None)).is_err());
        fs::remove_file(root.join(DATA_DISK)).unwrap();
        fs::set_permissions(&volume, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(Disk::open(&settings, id, Some(0o600)).is_err());
        Disk::open(&settings, id, None)
            .unwrap()
            .unwrap()
            .restore()
            .unwrap();
        let restored = fs::metadata(&volume).unwrap();
        assert_eq!(
            (restored.uid(), restored.gid()),
            (original.uid(), original.gid())
        );
        assert_eq!(restored.mode() & 0o7777, 0o600);
        assert!(
            remove(Ok(Some((restored.dev(), restored.ino()))))
                .unwrap_err()
                .contains("backs a loop device")
        );
        assert!(remove(Err(std::io::ErrorKind::PermissionDenied.into())).is_err());
        let other = dir.join("unrelated");
        let backing = fs::File::create(&other).unwrap();
        fs::remove_file(other).unwrap();
        let other = backing.metadata().unwrap();
        remove(Ok(Some((other.dev(), other.ino())))).unwrap();
        assert!(!volume.exists());
        remove(Ok(None)).unwrap();

        fs::remove_dir(volume_dir).unwrap();
        std::os::unix::fs::symlink(&root, directory(&settings)).unwrap();
        assert!(execute(&settings, &WorkspaceCommand::Create(id.into())).is_err());
        assert!(Disk::open(&settings, id, Some(0o600)).is_err());
    }
}
