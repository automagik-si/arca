//! The isolated workspace template jail and its immutable, shared snapshot store.

use super::*;
use std::os::unix::fs::OpenOptionsExt as _;
use std::time::SystemTime;

const FILES: [&str; 3] = [ROOT_DISK, SNAPSHOT_STATE, SNAPSHOT_MEMORY];
const TAP_MARK: &str = "arca-snapshot-tap";
// Allow ample time for template boot, capture and publication.
const BUILD_MAX_AGE: Duration = Duration::from_secs(60 * 60);
// Bump when the workspace template or restore device layout changes.
const DEVICE_SCHEMA: &str = "arca-workspace-devices/1";

pub(super) fn key(mut inputs: KeyInputs, rootfs_digest: &str) -> String {
    inputs.boot = json!([DEVICE_SCHEMA, rootfs_digest, inputs.boot]).to_string();
    key_of(&inputs)
}

fn jail_name(key: &str) -> String {
    // Runner names require a hyphen, and live workspaces start with ws-.
    format!("wsgolden{key}")
}

fn tap_name(jail: &str) -> String {
    format!("fcwg{}", pool_tag(jail))
}

fn store(settings: &Settings) -> PathBuf {
    settings.store.join("workspace.golden")
}

fn regular(path: &Path) -> Result<fs::Metadata, String> {
    let error = |reason: &dyn std::fmt::Display| format!("{}: {reason}", path.display());
    let meta = fs::symlink_metadata(path).map_err(|err| error(&err))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(error(&"expected a nonempty regular file"));
    }
    Ok(meta)
}

pub(super) fn link_read_only(source: &Path, dest: &Path) -> Result<(), String> {
    let meta = regular(source)?;
    if meta.mode() & 0o222 != 0 {
        return Err(format!("{} must be read-only", source.display()));
    }
    // A jail user must never own the shared inode and gain chmod access.
    if meta.uid() == rustix::process::geteuid().as_raw()
        && meta.mode() & 0o444 == 0o444
        && fs::hard_link(source, dest).is_ok()
    {
        return Ok(());
    }
    clone_file(source, dest, 0o444).map(|_| ())
}

fn check_directory(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.is_dir()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o022 == 0 =>
        {
            Ok(true)
        }
        Ok(_) => Err(format!(
            "{} is not a protected snapshot directory",
            path.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn valid_class(class: &Path) -> bool {
    check_directory(class).is_ok_and(|exists| exists)
        && FILES.iter().all(|file| {
            regular(&class.join(file)).is_ok_and(|meta| {
                meta.mode() & 0o222 == 0 && meta.uid() == rustix::process::geteuid().as_raw()
            })
        })
}

pub(super) fn ready(settings: &Settings, key: &str) -> Result<String, String> {
    let store = store(settings);
    let _lock = start_lock(settings)?;
    let ready = check_directory(&store)? && valid_class(&store.join(key));
    Ok(json!({ "ready": ready }).to_string())
}

pub(super) fn install(settings: &Settings, key: &str, root: &Path) -> Result<(), String> {
    let store = store(settings);
    // Keep/prune cannot replace or unlink the files before all three jail links are in place.
    let _lock = start_lock(settings)?;
    let class = store.join(key);
    if !check_directory(&store)? || !valid_class(&class) {
        return Err(format!("no valid workspace snapshot {key}"));
    }
    for file in FILES {
        link_read_only(&class.join(file), &root.join(file))?;
    }
    Ok(())
}

fn setup_tap(settings: &Settings, jail: &Path, tap: &str, uid: u32) -> Result<(), String> {
    let _lock = start_lock(settings)?;
    if Path::new(NET_DEVICES).join(tap).exists() {
        return Err(format!("workspace snapshot tap {tap} already exists"));
    }
    // Record ownership before creating the tap so recovery can clean it after a partial start.
    fs::write(jail.join(TAP_MARK), []).map_err(|error| error.to_string())?;
    add_tap(IP, tap, uid, settings.gid)?;
    with_input(
        "nft",
        &["-f", "-"],
        &format!(
            "table netdev {tap} {{}}\ndelete table netdev {tap}\n         table netdev {tap} {{\n           chain ingress {{ type filter hook ingress device \"{tap}\" priority -500; policy drop; }}\n           chain egress {{ type filter hook egress device \"{tap}\" priority -500; policy drop; }}\n         }}"
        ),
    )?;
    sh(IP, &["link", "set", tap, "up"])
}

pub(super) fn clean_tap(settings: &Settings, jail: &Path, name: &str) -> Result<(), String> {
    let mark = jail.join(TAP_MARK);
    match fs::symlink_metadata(&mark) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    }
    let _lock = start_lock(settings)?;
    let tap = tap_name(name);
    let _ = sh(IP, &["link", "del", &tap]);
    if Path::new(NET_DEVICES).join(&tap).exists() {
        return Err(format!("workspace snapshot tap {tap} is still present"));
    }
    with_input(
        "nft",
        &["-f", "-"],
        &format!("table netdev {tap} {{}}\ndelete table netdev {tap}\n"),
    )?;
    fs::remove_file(mark).map_err(|error| error.to_string())
}

pub(super) fn boot(
    settings: &Settings,
    key: &str,
    kernel: &str,
    rootfs: &str,
) -> Result<String, String> {
    let name = jail_name(key);
    let cgroups = Path::new(CGROUPS);
    sweep_orphans(
        settings,
        cgroups,
        Path::new(NET_DEVICES),
        &name,
        SystemTime::now(),
    )?;
    let (root, _lock) = new_build_jail(settings, cgroups, &name)?;
    let jail = settings.jail(&name);
    // The original workspace UID is reserved and is never used by a tenant jail.
    let uid = settings.uid_base + JAIL_USERS;
    let tap = tap_name(&name);
    let prepared = (|| {
        install_cold_images(settings, &root, kernel, rootfs)?;
        let disk = root.join(DATA_DISK);
        fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&disk)
            .and_then(|disk| disk.set_len(4096))
            .map_err(|error| format!("workspace snapshot placeholder: {error}"))?;
        chown(&disk, uid, settings.gid)?;
        chown(&root.join(FIRECRACKER_LOG), uid, settings.gid)?;
        setup_tap(settings, &jail, &tap, uid)?;
        start_jail(
            settings,
            cgroups,
            Path::new(NET_DEVICES),
            IP,
            MARK,
            &name,
            uid,
        )
    })();
    if let Err(cause) = prepared {
        return Err(
            match end_locked(settings, cgroups, Path::new(NET_DEVICES), IP, MARK, &name) {
                Ok(()) => cause,
                Err(cleanup) => format!("{cause}; cleaning workspace snapshot: {cleanup}"),
            },
        );
    }
    Ok(json!({ "root": root, "tap": tap }).to_string())
}

fn sweep_orphans(
    settings: &Settings,
    cgroups: &Path,
    net: &Path,
    target: &str,
    now: SystemTime,
) -> Result<(), String> {
    let parent = settings.jails.join(settings.exec_name());
    let entries = match fs::read_dir(&parent) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        result => result.map_err(|error| format!("{}: {error}", parent.display()))?,
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                eprintln!("arca-fc-helper: reading {}: {error}", parent.display());
                continue;
            }
        };
        let file_name = entry.file_name();
        let Some((name, key)) = file_name
            .to_str()
            .and_then(|name| name.strip_prefix("wsgolden").map(|key| (name, key)))
        else {
            continue;
        };
        // The build handles its own jail under an exclusive lock and propagates cleanup errors.
        if name == target || key_ok(key).is_err() {
            continue;
        }
        if let Err(error) = reap_orphan(settings, cgroups, net, &entry, name, now) {
            eprintln!("arca-fc-helper: reaping workspace snapshot jail {name}: {error}");
        }
    }
    Ok(())
}

fn reap_orphan(
    settings: &Settings,
    cgroups: &Path,
    net: &Path,
    entry: &fs::DirEntry,
    name: &str,
    now: SystemTime,
) -> Result<(), String> {
    if !entry
        .file_type()
        .map_err(|error| error.to_string())?
        .is_dir()
    {
        return Ok(());
    }
    let jail = entry.path();
    let Some(_lock) = lock_jail_with(&jail, rustix::fs::FlockOperation::NonBlockingLockExclusive)?
    else {
        return Ok(());
    };
    // The marker is written under the jail lock before a build can start.
    let marker = jail.join("arca-pool");
    let metadata = match fs::symlink_metadata(&marker) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        result => result.map_err(|error| format!("{}: {error}", marker.display()))?,
    };
    if !metadata.is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || !metadata.modified().is_ok_and(|modified| {
            now.duration_since(modified)
                .is_ok_and(|age| age >= BUILD_MAX_AGE)
        })
        || marked(&jail).is_err()
        || !processes(cgroups, &cgroup(cgroups, name))?.is_empty()
    {
        return Ok(());
    }
    recover_legacy_tap_mark(settings, &jail, name, net)?;
    end_locked(settings, cgroups, net, IP, MARK, name)
}

fn new_build_jail(
    settings: &Settings,
    cgroups: &Path,
    name: &str,
) -> Result<(PathBuf, FileLock), String> {
    let jail = settings.jail(name);
    if let Some(_lock) = lock_jail(&jail)? {
        marked(&jail)?;
        if !processes(cgroups, &cgroup(cgroups, name))?.is_empty() {
            return Err(format!("workspace snapshot jail {name} is still running"));
        }
        recover_legacy_tap_mark(settings, &jail, name, Path::new(NET_DEVICES))?;
        end_locked(settings, cgroups, Path::new(NET_DEVICES), IP, MARK, name)?;
    }
    new_jail(settings, MARK, name)
}

fn recover_legacy_tap_mark(
    settings: &Settings,
    jail: &Path,
    name: &str,
    net: &Path,
) -> Result<(), String> {
    let _lock = start_lock(settings)?;
    let mark = jail.join(TAP_MARK);
    let tap = tap_name(name);
    if mark.exists() || !net.join(&tap).exists() {
        return Ok(());
    }
    // Older builds created the tap before writing the mark. Only reclaim a tap
    // from that window when no other golden jail could have claimed its tag.
    let parent = jail.parent().ok_or("a jail has a parent folder")?;
    for sibling in fs::read_dir(parent).map_err(|error| error.to_string())? {
        let sibling = sibling.map_err(|error| error.to_string())?;
        let sibling_name = sibling.file_name();
        let Some(sibling_name) = sibling_name.to_str() else {
            continue;
        };
        if sibling_name != name && is_snapshot_jail(sibling_name) && tap_name(sibling_name) == tap {
            return Err(format!(
                "workspace snapshot tap {tap} may belong to {sibling_name}"
            ));
        }
    }
    fs::write(mark, []).map_err(|error| error.to_string())
}

pub(super) fn is_snapshot_jail(name: &str) -> bool {
    name.starts_with("wsgolden")
}

fn marked(jail: &Path) -> Result<(), String> {
    if fs::read_to_string(jail.join("arca-pool")).ok().as_deref() != Some(MARK) {
        return Err(format!(
            "{} is not a marked workspace snapshot jail",
            jail.display()
        ));
    }
    Ok(())
}

pub(super) fn stop(settings: &Settings, key: &str, abort: bool) -> Result<String, String> {
    let name = jail_name(key);
    let jail = settings.jail(&name);
    let cgroups = Path::new(CGROUPS);
    let Some(_lock) = lock_jail(&jail)? else {
        return if abort {
            Ok(String::new())
        } else {
            Err(format!("workspace snapshot jail {name} is missing"))
        };
    };
    marked(&jail)?;
    if abort {
        end_locked(settings, cgroups, Path::new(NET_DEVICES), IP, MARK, &name)?;
    } else {
        // Snapshot creation is synchronous. Stop the paused VM and wait for its
        // cgroup to be empty before the helper opens files from its jail.
        end_cgroup(cgroups, &cgroup(cgroups, &name))?;
    }
    Ok(String::new())
}

pub(super) fn keep(settings: &Settings, key: &str) -> Result<String, String> {
    let name = jail_name(key);
    let jail = settings.jail(&name);
    let _lock =
        lock_jail(&jail)?.ok_or_else(|| format!("workspace snapshot jail {name} is missing"))?;
    marked(&jail)?;
    let cgroups = Path::new(CGROUPS);
    // Stop and publish under one jail lock. A competing build cannot mistake a
    // successfully captured snapshot for a crashed jail between these steps.
    end_cgroup(cgroups, &cgroup(cgroups, &name))?;
    let root = jail.join("root");
    for file in FILES {
        regular(&root.join(file))?;
    }
    clean_tap(settings, &jail, &name)?;

    let _store_lock = start_lock(settings)?;
    let store = store(settings);
    if !check_directory(&store)? {
        folder(&store, FOLDER_MODE)?;
    }
    let class = store.join(key);
    if !valid_class(&class) {
        let stage = store.join(format!("{key}.part"));
        remove_jail(&stage)?;
        folder(&stage, FOLDER_MODE)?;
        let staged = (|| {
            let owner = fs::metadata(&store).map_err(|error| error.to_string())?;
            link_read_only(&root.join(ROOT_DISK), &stage.join(ROOT_DISK))?;
            for file in [SNAPSHOT_STATE, SNAPSHOT_MEMORY] {
                keep_file(
                    &root.join(file),
                    &stage.join(file),
                    (owner.uid(), owner.gid()),
                )?;
            }
            for file in FILES {
                sync(&stage.join(file))?;
            }
            sync(&stage)?;
            remove_jail(&class)?;
            fs::rename(&stage, &class).map_err(|error| format!("{}: {error}", class.display()))?;
            sync(&store)
        })();
        if let Err(cause) = staged {
            return Err(match remove_jail(&stage) {
                Ok(()) => cause,
                Err(cleanup) => format!("{cause}; removing snapshot staging directory: {cleanup}"),
            });
        }
    }
    // The placeholder is disposed of with the jail, together with its kernel and log.
    remove_jail(&jail)?;
    Ok(String::new())
}

fn sync(path: &Path) -> Result<(), String> {
    fs::File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|error| format!("syncing {}: {error}", path.display()))
}

pub(super) fn prune(settings: &Settings, keep: &[String]) -> Result<String, String> {
    let store = store(settings);
    let _lock = start_lock(settings)?;
    let mut removed = Vec::new();
    if check_directory(&store)? {
        for entry in fs::read_dir(&store).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry
                .file_type()
                .map_err(|error| error.to_string())?
                .is_dir()
                && !keep.contains(&name)
            {
                remove_jail(&entry.path())?;
                removed.push(name);
            }
        }
        sync(&store)?;
    }
    Ok(json!({ "removed": removed }).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(test: &str) -> Settings {
        let dir = std::env::temp_dir().join(format!("ws-snapshot-{test}-{}", std::process::id()));
        Settings {
            firecracker: dir.join("firecracker"),
            jailer: dir.join("jailer"),
            jails: dir.join("jails"),
            store: dir.join("store"),
            images: dir.join("images"),
            uid_base: 1000,
            workspace_storage: Default::default(),
            vm_import_max_bytes: None,
            gpu_services: false,
            gid: rustix::process::getegid().as_raw(),
        }
    }

    #[test]
    fn snapshot_key_changes_with_each_compatibility_input() {
        let inputs = KeyInputs {
            firecracker: "firecracker:123:456".into(),
            kernel: "vmlinux:123:456".into(),
            rootfs: "rootfs.ext4:123:456".into(),
            cpus: 2,
            mib: 4096,
            host_kernel: "5.10.1".into(),
            cpu: host_cpu("model name: Test CPU\nmicrocode: 1\nflags: fpu\n"),
            boot: "arca.role=workspace arca.snapshot=template".into(),
        };
        let base = key(inputs.clone(), "rootfs-digest");
        for changed in [
            KeyInputs {
                firecracker: "firecracker:123:789".into(),
                ..inputs.clone()
            },
            KeyInputs {
                kernel: "vmlinux:123:789".into(),
                ..inputs.clone()
            },
            KeyInputs {
                rootfs: "rootfs.ext4:123:789".into(),
                ..inputs.clone()
            },
            KeyInputs {
                cpus: 4,
                ..inputs.clone()
            },
            KeyInputs {
                mib: 2048,
                ..inputs.clone()
            },
            KeyInputs {
                host_kernel: "5.10.2".into(),
                ..inputs.clone()
            },
            KeyInputs {
                cpu: host_cpu("model name: Test CPU\nmicrocode: 2\nflags: fpu\n"),
                ..inputs.clone()
            },
            KeyInputs {
                cpu: host_cpu("model name: Test CPU\nmicrocode: 1\nflags: fpu sse\n"),
                ..inputs.clone()
            },
            KeyInputs {
                boot: format!("{} debug", inputs.boot),
                ..inputs.clone()
            },
        ] {
            assert_ne!(base, key(changed, "rootfs-digest"));
        }
        assert_ne!(base, key(inputs, "another-rootfs-digest"));
    }

    #[test]
    fn golden_ready_and_prune_are_disjoint_from_runner_pools() {
        assert!(pool_ok("workspace").is_ok());
        assert!(pool_ok("workspace.golden").is_err());
        let settings = settings("store");
        fs::create_dir_all(&settings.jails).unwrap();
        let key = "0123456789abcdef";
        let runner = settings.store.join("workspace").join(key);
        let golden = settings.store.join("workspace.golden").join(key);
        for class in [&runner, &golden] {
            folder(class, FOLDER_MODE).unwrap();
            for file in FILES {
                let path = class.join(file);
                fs::write(&path, "snapshot fixture").unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o444)).unwrap();
            }
        }
        assert_eq!(
            ready(&settings, key).unwrap(),
            json!({ "ready": true }).to_string()
        );
        assert_eq!(
            prune(&settings, &[]).unwrap(),
            json!({ "removed": [key] }).to_string()
        );
        assert!(runner.is_dir());
        assert!(!golden.exists());
        assert_eq!(
            ready(&settings, key).unwrap(),
            json!({ "ready": false }).to_string()
        );
        fs::remove_dir_all(settings.store.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_new_build_replaces_a_dead_golden_jail_but_leaves_a_running_one() {
        let settings = settings("recover");
        let cgroups = settings.jails.with_file_name("cgroups");
        fs::create_dir_all(&settings.jails).unwrap();
        fs::create_dir_all(&cgroups).unwrap();
        fs::write(cgroups.join("cgroup.controllers"), "memory").unwrap();
        let name = jail_name("0123456789abcdef");
        let (root, lock) = new_jail(&settings, MARK, &name).unwrap();
        fs::write(root.join("stale-build"), "stale").unwrap();
        drop(lock);

        let group = cgroup(&cgroups, &name);
        fs::create_dir_all(&group).unwrap();
        fs::write(group.join("cgroup.procs"), "42\n").unwrap();
        assert!(
            new_build_jail(&settings, &cgroups, &name)
                .unwrap_err()
                .contains("still running")
        );
        assert!(root.join("stale-build").exists());

        fs::remove_dir_all(&group).unwrap();
        let (new_root, _lock) = new_build_jail(&settings, &cgroups, &name).unwrap();
        assert_eq!(new_root, root);
        assert!(!new_root.join("stale-build").exists());
        marked(&settings.jail(&name)).unwrap();
        fs::remove_dir_all(settings.jails.parent().unwrap()).unwrap();
    }

    #[test]
    fn orphan_sweep_only_reaps_stale_unlocked_jails_without_processes() {
        let settings = settings("orphan-sweep");
        let cgroups = settings.jails.with_file_name("cgroups");
        let net = settings.jails.with_file_name("net");
        for dir in [&settings.jails, &cgroups, &net] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(cgroups.join("cgroup.controllers"), "memory").unwrap();
        let keys = [
            "0000000000000000",
            "1111111111111111",
            "2222222222222222",
            "3333333333333333",
        ];
        let now = SystemTime::now();
        let mut held = None;
        for (index, key) in keys.iter().enumerate() {
            let name = jail_name(key);
            let (_, lock) = new_jail(&settings, MARK, &name).unwrap();
            if index != 1 {
                fs::File::open(settings.jail(&name).join("arca-pool"))
                    .unwrap()
                    .set_times(
                        fs::FileTimes::new()
                            .set_modified(now - BUILD_MAX_AGE - Duration::from_secs(1)),
                    )
                    .unwrap();
            }
            if index == 2 {
                held = Some(lock);
            }
            if index == 3 {
                let group = cgroup(&cgroups, &name);
                fs::create_dir_all(&group).unwrap();
                fs::write(group.join("cgroup.procs"), "42\n").unwrap();
            }
        }
        let symlink = settings.jail(&jail_name("4444444444444444"));
        std::os::unix::fs::symlink(&settings.jails, &symlink).unwrap();
        let target = jail_name("5555555555555555");
        sweep_orphans(&settings, &cgroups, &net, &target, now).unwrap();
        assert!(!settings.jail(&jail_name(keys[0])).exists());
        assert!(
            keys[1..]
                .iter()
                .all(|key| settings.jail(&jail_name(key)).is_dir())
        );
        assert!(symlink.symlink_metadata().unwrap().is_symlink());
        drop(held);
        fs::remove_dir_all(settings.jails.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_broken_orphan_does_not_block_other_golden_builds() {
        let settings = settings("broken-orphan");
        let cgroups = settings.jails.with_file_name("cgroups");
        let net = settings.jails.with_file_name("net");
        for dir in [&settings.jails, &cgroups, &net] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(cgroups.join("cgroup.controllers"), "memory").unwrap();
        let broken = jail_name("0000000000000000");
        let stale = jail_name("1111111111111111");
        let fresh = jail_name("2222222222222222");
        let now = SystemTime::now();
        for name in [&broken, &stale] {
            let (_, _lock) = new_jail(&settings, MARK, name).unwrap();
            fs::File::open(settings.jail(name).join("arca-pool"))
                .unwrap()
                .set_times(
                    fs::FileTimes::new().set_modified(now - BUILD_MAX_AGE - Duration::from_secs(1)),
                )
                .unwrap();
        }
        let wedged = cgroup(&cgroups, &broken);
        fs::create_dir_all(&wedged).unwrap();
        fs::write(wedged.join("cgroup.procs"), "").unwrap();

        sweep_orphans(&settings, &cgroups, &net, &fresh, now).unwrap();
        assert!(settings.jail(&broken).is_dir());
        assert!(!settings.jail(&stale).exists());
        let (root, _lock) = new_build_jail(&settings, &cgroups, &fresh).unwrap();
        assert!(root.is_dir());
        assert!(
            new_build_jail(&settings, &cgroups, &broken)
                .unwrap_err()
                .contains("cgroup.events")
        );
        fs::remove_dir_all(settings.jails.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_stale_legacy_build_recovers_its_unmarked_tap() {
        let settings = settings("legacy-tap");
        fs::create_dir_all(&settings.jails).unwrap();
        let net = settings.jails.with_file_name("net");
        fs::create_dir_all(&net).unwrap();
        let name = jail_name("0123456789abcdef");
        let (_, _lock) = new_jail(&settings, MARK, &name).unwrap();
        let jail = settings.jail(&name);
        recover_legacy_tap_mark(&settings, &jail, &name, &net).unwrap();
        assert!(!jail.join(TAP_MARK).exists());
        fs::write(net.join(tap_name(&name)), []).unwrap();
        recover_legacy_tap_mark(&settings, &jail, &name, &net).unwrap();
        assert!(jail.join(TAP_MARK).is_file());
        fs::remove_dir_all(settings.jails.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_snapshot_class_requires_three_protected_nonempty_regular_files() {
        let dir = std::env::temp_dir().join(format!("ws-snapshot-class-{}", std::process::id()));
        let class = dir.join("class");
        let installed = dir.join("installed");
        folder(&class, FOLDER_MODE).unwrap();
        folder(&installed, FOLDER_MODE).unwrap();

        for file in FILES {
            let path = class.join(file);
            fs::write(&path, "snapshot fixture").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o444)).unwrap();
        }
        let memory = class.join(SNAPSHOT_MEMORY);
        let installed_memory = installed.join(SNAPSHOT_MEMORY);
        assert!(valid_class(&class));
        link_read_only(&memory, &installed_memory).unwrap();
        assert_eq!(
            fs::metadata(&memory).unwrap().ino(),
            fs::metadata(&installed_memory).unwrap().ino()
        );
        assert_eq!(fs::metadata(installed_memory).unwrap().mode() & 0o222, 0);

        let state = class.join(SNAPSHOT_STATE);
        fs::remove_file(&state).unwrap();
        assert!(!valid_class(&class));
        std::os::unix::fs::symlink(memory, &state).unwrap();
        assert!(!valid_class(&class));
        fs::remove_file(&state).unwrap();
        fs::File::create(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(!valid_class(&class));
        fs::remove_dir_all(dir).unwrap();
    }
}
