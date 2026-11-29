//! The helper under its caller's umask. A production host whose service manager runs the launcher with `UMask=0077`
//! (which sudo keeps) had the jailer's folder `<jails>/firecracker` made `0700`, and the launcher could not reach the
//! jail's API socket. A test file of its own: a umask is the whole process's, and the tests of one file share a process.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use arca_fc_helper::{Settings, new_jail};

const KEY: &str = "0123456789abcdef";

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).expect("metadata").mode() & 0o7777
}

/// The helper's folders as a host has them before its first jail: no `<jails>/firecracker` yet, no pool in the store.
fn lab() -> (PathBuf, PathBuf) {
    let dir = PathBuf::from("/tmp").join(format!("afh-umask-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for folder in ["", "bin", "jails", "store", "images"] {
        fs::create_dir_all(dir.join(folder)).expect("folder");
        fs::set_permissions(dir.join(folder), fs::Permissions::from_mode(0o755)).expect("mode");
    }
    fs::write(dir.join("bin/firecracker"), "firecracker").expect("firecracker");
    fs::write(dir.join("bin/jailer"), "jailer").expect("jailer");
    let settings = dir.join("firecracker.json");
    fs::write(
        &settings,
        serde_json::json!({
            "firecracker": dir.join("bin/firecracker"),
            "jailer": dir.join("bin/jailer"),
            "jails": dir.join("jails"),
            "store": dir.join("store"),
            "images": dir.join("images"),
            "uidBase": 200000,
            "gid": 200000,
        })
        .to_string(),
    )
    .expect("settings");
    (dir, settings)
}

#[test]
fn the_helpers_folders_have_their_own_modes_under_a_umask_of_077() {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let (dir, path) = lab();
    let settings = Settings::read(&path).expect("settings");

    // The first jail makes the jailer's folder: the launcher, in the jails' group, must pass through it.
    let root = new_jail(&settings, "acme", "acme-0-1").expect("jail");
    assert_eq!(
        mode(&dir.join("jails/firecracker")),
        0o755,
        "the jailer's folder"
    );
    assert_eq!(mode(root.parent().expect("jail")), 0o750, "the jail");
    assert_eq!(mode(&root), 0o750, "the jail's root");

    // A jailer's folder a helper of an earlier release left 0700 is given its mode again.
    fs::set_permissions(
        dir.join("jails/firecracker"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("close it");
    new_jail(&settings, "acme", "acme-0-2").expect("jail");
    assert_eq!(
        mode(&dir.join("jails/firecracker")),
        0o755,
        "made right again"
    );

    // `keep` through the binary, which is started with the same umask: the pool's folder in the store and the class's.
    let jail = dir.join("jails/firecracker/acme-s-1");
    fs::create_dir_all(jail.join("root")).expect("jail");
    fs::write(jail.join("arca-pool"), "acme").expect("mark");
    for file in ["rootfs.ext4", "snap.state", "snap.mem"] {
        fs::write(jail.join("root").join(file), file).expect("file");
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_arca-fc-helper"))
        .env("ARCA_FC_HELPER_SETTINGS", &path)
        .args(["keep", "acme", "acme-s-1", KEY])
        .output()
        .expect("the helper runs");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(mode(&dir.join("store/acme")), 0o755, "the pool's folder");
    assert_eq!(
        mode(&dir.join("store/acme").join(KEY)),
        0o755,
        "the class's"
    );
    assert_eq!(
        mode(&dir.join("store/acme").join(KEY).join("snap.mem")),
        0o444
    );

    let _ = fs::remove_dir_all(&dir);
}
