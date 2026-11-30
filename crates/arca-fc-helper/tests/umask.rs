//! The helper under its caller's umask. A production host whose service manager runs the launcher with `UMask=0077`
//! (which sudo keeps) had the jailer's folder `<jails>/firecracker` made `0700`, and the launcher could not reach the
//! jail's API socket. A test file of its own: a umask is the whole process's, and the tests of one file share a process.

use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use arca_fc_helper::{PARENT_CGROUP, Settings, new_jail, start_jail};

const KEY: &str = "0123456789abcdef";

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).expect("metadata").mode() & 0o7777
}

/// The lab's folder, removed when dropped, a panic's unwinding included: only the folder [`lab`] made.
struct Made(PathBuf);

impl Drop for Made {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The helper's folders as a host has them before its first jail: no `<jails>/firecracker` yet, no pool in the store.
/// Its folder is made new and 0700 by the mkdir itself: its creation fails when the name is there, and another name is
/// tried, at most 64, so nothing that was there before is used or removed. Its removal is armed at once.
fn lab() -> (Made, PathBuf) {
    let made = (0..64)
        .map(|n| PathBuf::from("/tmp").join(format!("afh-umask-{}-{n}", std::process::id())))
        .find_map(|dir| match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => Some(Made(dir)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
            Err(error) => panic!("{}: {error}", dir.display()),
        })
        .expect(
            "64 lab folder names under /tmp are all taken: remove the stale afh-umask-* folders",
        );
    let dir = made.0.clone();
    for folder in ["bin", "jails", "store", "images"] {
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
    (made, settings)
}

#[test]
fn the_helpers_folders_have_their_own_modes_under_a_umask_of_077() {
    // As root the binary ignores `ARCA_FC_HELPER_SETTINGS` and acts on the host's own settings, jails and store: the
    // test runs it as a user, and refuses root before it touches the filesystem.
    assert!(
        !rustix::process::geteuid().is_root(),
        "the helper's tests run the binary as a user, never as root"
    );
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let (made, path) = lab();
    let dir = made.0.clone();
    let settings = Settings::read(&path).expect("settings");

    // The first jail makes the jailer's folder: the launcher, in the jails' group, must pass through it.
    let (root, _lock) = new_jail(&settings, "acme", "acme-0-1").expect("jail");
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

    // A start runs the jailer under the jail's mask, and the helper's own mask is its own again after it.
    let cgroups = dir.join("cgroup");
    let group = cgroups.join(PARENT_CGROUP).join("acme-0-3");
    fs::create_dir_all(&group).expect("cgroup");
    fs::write(group.join("cgroup.procs"), "").expect("procs");
    let jailer = dir.join("bin/jailer");
    let script = format!(
        "#!/bin/sh\numask > {dir}/jailer-umask\necho $$ >> {procs}\n",
        dir = dir.display(),
        procs = group.join("cgroup.procs").display()
    );
    let status = std::process::Command::new("sh")
        .args([
            "-c",
            "rm -f \"$2\" && printf %s \"$1\" > \"$2\" && chmod 0755 \"$2\"",
        ])
        .args(["sh", &script])
        .arg(&jailer)
        .status()
        .expect("sh runs");
    assert!(status.success(), "the stub jailer is written");
    new_jail(&settings, "acme", "acme-0-3").expect("jail");
    // No `ip` is there: a start that succeeds deletes no tap, and a test never runs the host's.
    let ip = dir.join("bin/ip").display().to_string();
    start_jail(
        &settings,
        &cgroups,
        &dir.join("net"),
        &ip,
        "acme",
        "acme-0-3",
        200_003,
    )
    .expect("started");
    assert_eq!(
        fs::read_to_string(dir.join("jailer-umask"))
            .expect("the jailer's umask")
            .trim(),
        "0007",
        "the jailer's"
    );
    let now = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    assert_eq!(
        now.as_raw_mode(),
        0o077,
        "the process's own, after the start"
    );
}
