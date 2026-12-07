//! The isolated workspace template jail and its immutable, shared snapshot store.

use super::*;
use std::os::unix::fs::OpenOptionsExt as _;

const FILES: [&str; 3] = [ROOT_DISK, SNAPSHOT_STATE, SNAPSHOT_MEMORY];
const TAP_MARK: &str = "arca-snapshot-tap";

fn jail_name(key: &str) -> String {
    // Runner names require a hyphen, and live workspaces start with ws-.
    format!("wsgolden{key}")
}

fn tap_name(jail: &str) -> String {
    format!("fcwg{}", pool_tag(jail))
}

fn store(settings: &Settings) -> PathBuf {
    settings.store.join("workspace")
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
    add_tap(tap, uid, settings.gid)?;
    if let Err(error) = fs::write(jail.join(TAP_MARK), []) {
        let _ = sh(IP, &["link", "del", tap]);
        return Err(error.to_string());
    }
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
    let (root, _lock) = new_jail(settings, MARK, &name)?;
    let jail = settings.jail(&name);
    // The original workspace UID is reserved and is never used by a tenant jail.
    let uid = settings.uid_base + JAIL_USERS;
    let tap = tap_name(&name);
    let cgroups = Path::new(CGROUPS);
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
    if !processes(cgroups, &cgroup(cgroups, &name))?.is_empty() {
        return Err(format!("workspace snapshot jail {name} is still running"));
    }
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
