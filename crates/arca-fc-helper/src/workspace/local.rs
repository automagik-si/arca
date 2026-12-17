use super::*;
use crate::workload::{lock_volume, open_volume_dir, remove_volume};
use rustix::fs::{AtFlags, Gid, Mode, OFlags, Uid, fchmod, fchown, linkat, openat, unlinkat};
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;

const SIZE: u64 = 20 * 1024 * 1024 * 1024;

pub(super) fn directory(settings: &Settings) -> PathBuf {
    settings.store.join(".workspace-data")
}

pub(super) fn private_dir(path: &Path) -> Result<bool, String> {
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

pub(super) fn refuse_existing(settings: &Settings, id: &str) -> Result<(), String> {
    match fs::symlink_metadata(directory(settings).join(format!("ws-{id}.img"))) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
        Ok(_) => Err("workspace has a local disk; refusing an RBD operation".into()),
    }
}

// All disk operations for an ID hold the helper's workspace ownership lock.
fn clear_staging(dir: &fs::File, id: &str) -> std::io::Result<()> {
    match unlinkat(dir, format!(".ws-{id}.staging"), AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn create(settings: &Settings, id: &str) -> Result<(), String> {
    create_with_sync(settings, id, fs::File::sync_all)
}

fn create_with_sync(
    settings: &Settings,
    id: &str,
    sync_publish: impl FnOnce(&fs::File) -> std::io::Result<()>,
) -> Result<(), String> {
    let dir = ensure_directory(settings)?;
    publish_disk(&dir, id, |file| file.set_len(SIZE), sync_publish)
}

pub(super) fn ensure_directory(settings: &Settings) -> Result<fs::File, String> {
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
    open_volume_dir(&path)
}

fn publish_disk(
    dir: &fs::File,
    id: &str,
    fill: impl FnOnce(&fs::File) -> std::io::Result<()>,
    sync_publish: impl FnOnce(&fs::File) -> std::io::Result<()>,
) -> Result<(), String> {
    let name = format!("ws-{id}.img");
    let staging = format!(".ws-{id}.staging");
    clear_staging(dir, id).map_err(|error| error.to_string())?;
    let file = fs::File::from(
        openat(
            dir,
            staging.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|error| error.to_string())?,
    );
    let publish = (|| {
        fchmod(&file, Mode::RUSR | Mode::WUSR)?;
        fill(&file)?;
        file.sync_all()?;
        linkat(dir, staging.as_str(), dir, name.as_str(), AtFlags::empty())?;
        Ok::<_, std::io::Error>(())
    })();
    let unstaged = clear_staging(dir, id);
    publish.map_err(|error| error.to_string())?;
    if let Err(error) = unstaged.and_then(|()| sync_publish(dir)) {
        // An exclusive link succeeded, so this is our disk to undo.
        let cleanup = unlinkat(dir, name.as_str(), AtFlags::empty())
            .map_err(std::io::Error::from)
            .and_then(|()| clear_staging(dir, id))
            .and_then(|()| dir.sync_all());
        return Err(match cleanup {
            Ok(()) => error.to_string(),
            Err(cleanup) => format!("{error}; undoing workspace disk publication: {cleanup}"),
        });
    }
    Ok(())
}

pub(super) fn adopt(settings: &Settings, id: &str, image: &str, bytes: u64) -> std::io::Result<()> {
    let imports = raw_image::directory(&settings.store, ".vm-imports")?;
    let mut source = raw_image::source(&imports, image)?;
    // Hold the verified descriptor through clone/copy even if the basename is unlinked.
    raw_image::verify_content(&mut source, image)?;
    if source.metadata()?.len() != bytes {
        return Err(std::io::Error::other("image size changed before adoption"));
    }
    let dir = raw_image::directory(&settings.store, ".workspace-data")?;
    publish_disk(
        &dir,
        id,
        |mut target| {
            if rustix::fs::ioctl_ficlone(target, &source).is_err() {
                std::io::copy(&mut source, &mut target)?;
            }
            Ok(())
        },
        fs::File::sync_all,
    )
    .map_err(std::io::Error::other)
}

pub(super) struct Disk {
    lock: FileLock,
    path: PathBuf,
}

pub(super) fn open_for_export(settings: &Settings, id: &str) -> Result<FileLock, String> {
    let dir = open_volume_dir(&directory(settings))?;
    let meta = dir.metadata().map_err(|error| error.to_string())?;
    if meta.mode() & 0o7777 != 0o700 || meta.uid() != rustix::process::geteuid().as_raw() {
        return Err("workspace data directory must be owned by the helper with mode 0700".into());
    }
    let (disk, _) = lock_volume(&dir, &format!("ws-{id}.img"), Some(0o600))?
        .ok_or("workspace disk is missing")?;
    Ok(disk)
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
        clear_staging(&dir, id).map_err(|error| error.to_string())?;
        let Some((lock, _meta)) = lock_volume(&dir, &name, required_mode)? else {
            return Ok(None);
        };

        Ok(Some(Self {
            lock,
            path: path.join(name),
        }))
    }

    pub(super) fn for_boot(
        settings: &Settings,
        id: &str,
        imported: bool,
    ) -> Result<Option<Self>, String> {
        let disk = Self::open(settings, id, Some(0o600))?;
        if let Some(disk) = &disk {
            let file = disk.lock.file();
            if imported {
                raw_image::validate(file).map_err(|e| e.to_string())?;
            } else if file.metadata().map_err(|e| e.to_string())?.len() != SIZE {
                return Err("workspace disk must be 20 GiB".into());
            }
        }
        Ok(disk)
    }

    pub(super) fn attach(&self, root: &Path, uid: u32, gid: u32) -> Result<(), String> {
        fchown(
            self.lock.file(),
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
        )
        .map_err(|error| error.to_string())?;
        fs::hard_link(&self.path, root).map_err(|error| error.to_string())
    }

    pub(super) fn restore(&self) -> Result<(), String> {
        fchown(
            self.lock.file(),
            Some(rustix::process::geteuid()),
            Some(rustix::process::getegid()),
        )
        .and_then(|()| fchmod(self.lock.file(), Mode::RUSR | Mode::WUSR))
        .map_err(|error| error.to_string())
    }
}

pub(super) fn remove(settings: &Settings, id: &str) -> Result<(), String> {
    let dir = directory(settings);
    if private_dir(&dir)? {
        clear_staging(&open_volume_dir(&dir)?, id).map_err(|error| error.to_string())?;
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
    use sha2::{Digest, Sha256};
    use std::io::{Cursor, Read as _};

    struct CheckOnFirstFlush<F>(Vec<u8>, Option<F>);

    impl<F: FnOnce()> std::io::Write for CheckOnFirstFlush<F> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if let Some(check) = self.1.take() {
                check();
            }
            Ok(())
        }
    }

    #[test]
    fn cold_export_resumes_and_preserves_the_source() {
        let dir = std::env::temp_dir().join(format!("arca-ws-export-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let settings = Settings {
            store: dir.clone(),
            images: dir.clone(),
            jails: dir.clone(),
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            uid_base: 200000,
            gid: 200000,
            workspace_storage: WorkspaceStorage::Local,
            vm_import_max_bytes: None,
        };
        let id = "svc_0123456789abcdef0123456789abcdef";
        let command = Command::Workspace(WorkspaceCommand::ExportDisk(id.into()));
        assert_eq!(Command::parse(&command.args()).unwrap(), command);
        assert!(WorkspaceCommand::parse(&["export-disk", "../disk"]).is_err());

        let data = directory(&settings);
        fs::DirBuilder::new().mode(0o700).create(&data).unwrap();
        let path = data.join(format!("ws-{id}.img"));
        let mut contents = vec![42; raw_image::CHUNK * 2 + 9];
        contents[1080..1082].copy_from_slice(&[0x53, 0xef]);
        fs::File::create(&path)
            .unwrap()
            .write_all(&contents)
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let original = fs::metadata(&path).unwrap();
        let staging = data.join(format!(".ws-{id}.staging"));
        fs::write(&staging, b"staging").unwrap();

        let cgroups = dir.join("cgroups");
        fs::create_dir(&cgroups).unwrap();
        fs::write(cgroups.join("cgroup.controllers"), "").unwrap();
        let run = |offset, prefix_sha256| {
            let mut input = Vec::new();
            raw_image::write_frame(
                &mut input,
                &raw_image::ExportRequest {
                    id: id.into(),
                    offset,
                    prefix_sha256,
                },
            )
            .unwrap();
            let mut output = Vec::new();
            export_disk(&settings, &cgroups, id, &mut input.as_slice(), &mut output).unwrap();
            Cursor::new(output)
        };
        let refuse = |reason: &str| {
            let mut output = run(0, None);
            let reply: serde_json::Value = raw_image::read_frame(&mut output).unwrap();
            assert_eq!(reply["ok"], false);
            assert!(reply["error"].as_str().unwrap().contains(reason), "{reply}");
            assert_eq!(output.position() as usize, output.get_ref().len());
        };

        for offset in [0, raw_image::CHUNK + 7, contents.len()] {
            let mut output = run(
                offset as u64,
                (offset > 0).then(|| raw_image::hex(&Sha256::digest(&contents[..offset]))),
            );
            let admission: serde_json::Value = raw_image::read_frame(&mut output).unwrap();
            assert_eq!(
                admission,
                json!({"ok":true,"id":id,"bytes":contents.len(),"offset":offset})
            );
            let mut body = vec![0; contents.len() - offset];
            output.read_exact(&mut body).unwrap();
            assert_eq!(body, contents[offset..]);
            let receipt: serde_json::Value = raw_image::read_frame(&mut output).unwrap();
            assert_eq!(
                receipt,
                json!({"ok":true,"id":id,"bytes":contents.len(),"sha256":raw_image::hex(&Sha256::digest(&contents))})
            );
            assert_eq!(output.position() as usize, output.get_ref().len());
        }
        let wrong: serde_json::Value =
            raw_image::read_frame(&mut run(10, Some("0".repeat(64)))).unwrap();
        assert_eq!(wrong["ok"], false);
        assert!(
            wrong["error"]
                .as_str()
                .unwrap()
                .contains("prefix checksum mismatch")
        );
        let past_end: serde_json::Value =
            raw_image::read_frame(&mut run(contents.len() as u64 + 1, None)).unwrap();
        assert_eq!(past_end["ok"], false);

        let other_id = "svc_01fedcba9876543201fedcba98765432";
        assert_ne!(id, other_id);
        assert_eq!(&id[4..6], &other_id[4..6]);
        let mut request = Vec::new();
        raw_image::write_frame(
            &mut request,
            &raw_image::ExportRequest {
                id: id.into(),
                offset: 0,
                prefix_sha256: None,
            },
        )
        .unwrap();
        std::thread::scope(|scope| {
            let settings = &settings;
            let mut output = CheckOnFirstFlush(
                Vec::new(),
                Some(|| {
                    // Pause at the admission frame, before any disk bytes stream.
                    let (done, pending) = std::sync::mpsc::channel();
                    scope.spawn(move || {
                        let shard = DiskOwnership::lock(settings, other_id).map(drop);
                        let disk = open_for_export(settings, id).err();
                        let _ = done.send((shard, disk));
                    });
                    let (shard, disk) = pending
                        .recv_timeout(std::time::Duration::from_secs(2))
                        .expect("lock checks blocked during export");
                    shard.unwrap();
                    assert!(disk.unwrap().contains("exclusively"));
                }),
            );
            export_disk(settings, &cgroups, id, &mut request.as_slice(), &mut output).unwrap();
            let admission: serde_json::Value =
                raw_image::read_frame(&mut output.0.as_slice()).unwrap();
            assert_eq!(admission["ok"], true);
        });

        let owner = DiskOwnership::lock(&settings, id).unwrap();
        refuse("workspace disk lock");
        drop(owner);
        let disk = open_for_export(&settings, id).unwrap();
        refuse("exclusively");
        drop(disk);
        let jail = settings.jail(&name(id));
        fs::create_dir_all(&jail).unwrap();
        refuse("jail still exists");
        let mut truncated = [0, 0, 0, 1].as_slice();
        let mut reply = Vec::new();
        export_disk(&settings, &cgroups, id, &mut truncated, &mut reply).unwrap();
        assert!(truncated.is_empty());
        assert_eq!(
            raw_image::read_frame::<serde_json::Value>(&mut reply.as_slice()).unwrap(),
            json!({"ok":false,"error":"workspace jail still exists"})
        );
        fs::remove_dir(&jail).unwrap();
        std::os::unix::fs::symlink(data.join("missing"), &jail).unwrap();
        refuse("jail still exists");
        fs::remove_file(&jail).unwrap();

        let group = cgroup(&cgroups, &name(id));
        fs::create_dir_all(&group).unwrap();
        fs::write(group.join("cgroup.procs"), "").unwrap();
        fs::write(group.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        refuse("cgroup is populated");
        fs::remove_file(group.join("cgroup.events")).unwrap();
        refuse("cannot read workspace cgroup state");
        fs::write(group.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        let mut output = run(0, None);
        assert_eq!(
            raw_image::read_frame::<serde_json::Value>(&mut output).unwrap()["ok"],
            true
        );

        let link = data.join("extra-link");
        fs::hard_link(&path, &link).unwrap();
        refuse("unsafe or still attached");
        fs::remove_file(&link).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
        refuse("mode 0700");
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::read(&staging).unwrap(), b"staging");
        assert_eq!(fs::read(&path).unwrap(), contents);
        let after = fs::metadata(&path).unwrap();
        assert_eq!(after.modified().unwrap(), original.modified().unwrap());
        assert_eq!(after.mode(), original.mode());
        assert_eq!(after.uid(), original.uid());
        assert_eq!(after.gid(), original.gid());
    }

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
        let volume_dir = directory(&settings);
        let filename = format!("ws-{id}.img");
        let volume = volume_dir.join(&filename);
        let staged = volume_dir.join(format!(".ws-{id}.staging"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&volume_dir)
            .unwrap();
        // A killed creator can leave a private partial file. Nothing can boot it.
        fs::File::create(&staged).unwrap();
        assert!(!volume.exists());
        let failure = create_with_sync(&settings, id, |_| {
            assert_eq!(fs::metadata(&volume).unwrap().len(), SIZE);
            assert!(!staged.exists());
            Err(rustix::io::Errno::IO.into())
        });
        assert_eq!(
            failure.unwrap_err(),
            std::io::Error::from(rustix::io::Errno::IO).to_string()
        );
        assert!(!volume.exists());
        execute(
            &settings,
            &WorkspaceCommand::Create(id.into(), WorkspaceStorage::Local),
        )
        .unwrap();
        let original = fs::metadata(&volume).unwrap();
        assert!(!staged.exists());
        assert!(
            execute(
                &settings,
                &WorkspaceCommand::Create(id.into(), WorkspaceStorage::Local)
            )
            .is_err()
        );
        assert_eq!(fs::metadata(&volume).unwrap().ino(), original.ino());
        assert!(!staged.exists());
        assert_eq!(original.len(), SIZE);
        assert_eq!(original.blocks(), 0);
        assert_eq!(original.mode() & 0o7777, 0o600);
        assert_eq!(fs::metadata(&volume_dir).unwrap().mode() & 0o7777, 0o700);

        // A helper exit after publication may leave both names. Boot cleans up the
        // staging name and can open the completed final disk.
        fs::hard_link(&volume, &staged).unwrap();
        drop(Disk::open(&settings, id, Some(0o600)).unwrap().unwrap());
        assert!(!staged.exists());
        fs::File::options()
            .write(true)
            .open(&volume)
            .unwrap()
            .set_len(0)
            .unwrap();
        let boot = WorkspaceCommand::Boot {
            id: id.into(),
            storage: WorkspaceStorage::Local,
            kernel: "vmlinux".into(),
            rootfs: "workspace.ext4".into(),
            network: WorkspaceNetwork {
                address: "192.0.2.10".parse().unwrap(),
                dns: "192.0.2.53".parse().unwrap(),
                standalone: true,
                routed_tcp_ports: vec![],
                ingress: vec![],
                egress: vec![],
            },
        };
        assert_eq!(
            execute(&settings, &boot).unwrap_err().into_inner(),
            "workspace disk must be 20 GiB"
        );
        fs::File::options()
            .write(true)
            .open(&volume)
            .unwrap()
            .set_len(SIZE)
            .unwrap();
        let settings = Settings {
            workspace_storage: WorkspaceStorage::Rbd,
            ..settings
        };
        assert!(
            execute(
                &settings,
                &WorkspaceCommand::Remove(id.into(), WorkspaceStorage::Rbd)
            )
            .unwrap_err()
            .into_inner()
            .contains("has a local disk")
        );
        assert_eq!(fs::metadata(&volume).unwrap().ino(), original.ino());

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
        held.unlock().unwrap();

        let root = dir.join("root");
        fs::create_dir(&root).unwrap();
        let disk = Disk::open(&settings, id, Some(0o600)).unwrap().unwrap();
        let (uid, gid) = if rustix::process::geteuid().is_root() {
            (settings.uid_base, settings.gid)
        } else {
            (original.uid(), original.gid())
        };
        disk.attach(&root.join(DATA_DISK), uid, gid).unwrap();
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
        // Keep the open file description alive as a forked child would.
        let _inherited = disk.lock.file().try_clone().unwrap();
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
        let err = remove(Ok(Some((restored.dev(), restored.ino())))).unwrap_err();
        assert!(err.contains("backs a loop device"), "got: {err}");
        assert!(remove(Err(std::io::ErrorKind::PermissionDenied.into())).is_err());
        let other = dir.join("unrelated");
        let backing = fs::File::create(&other).unwrap();
        fs::remove_file(other).unwrap();
        let other = backing.metadata().unwrap();
        remove(Ok(Some((other.dev(), other.ino())))).unwrap();
        assert!(!volume.exists());
        remove(Ok(None)).unwrap();
        for _ in 0..2 {
            execute(
                &settings,
                &WorkspaceCommand::Remove(id.into(), WorkspaceStorage::Local),
            )
            .unwrap();
        }

        fs::remove_dir(volume_dir).unwrap();
        std::os::unix::fs::symlink(&root, directory(&settings)).unwrap();
        assert!(
            execute(
                &settings,
                &WorkspaceCommand::Create(id.into(), WorkspaceStorage::Local)
            )
            .is_err()
        );
        assert!(Disk::open(&settings, id, Some(0o600)).is_err());
    }
}
