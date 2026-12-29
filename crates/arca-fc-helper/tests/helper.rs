//! The root helper itself: its pure parts (the pool's nftables rules, the snapshot key, the host CPU, what would drop
//! forwarded packets, the jail users) and the real `execute()` through the binary, on temp folders named by
//! `ARCA_FC_HELPER_SETTINGS`, for every command that runs without root: the argument refusal, `list`, `end`, `keep`,
//! `prune` and `key`, the pool mark refusals, a link planted in a jail, folders another user may write. The commands
//! that need root (a tap, nftables, the jailer under its chroot) are the lab's.

use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};

use arca_fc_helper::{
    FIRECRACKER_LOG, GUEST_MAC, HelperStore, JAILER_ERRORS_MAX, KeyInputs, PARENT_CGROUP,
    POOL_USERS, POOLS, SETTINGS_PATH, START_LOCK, Settings, Subnet, clone_file, end_jail,
    forward_blockers, host_cpu, jail_uid, jailer_command, key_of, list_jails, mark_slot, new_jail,
    new_jail_then, nft_rules, pool_tag, run_jailer, start_jail, tap_name,
};

static SCRATCH: AtomicU64 = AtomicU64::new(0);
const KEY: &str = "0123456789abcdef";
const BOOT: &str = "fedcba9876543210";

/// A lab of the helper's folders, `dir`, inside a private temporary folder, with its settings file.
struct Lab {
    top: PathBuf,
    dir: PathBuf,
    settings: PathBuf,
}

impl Lab {
    fn new() -> Self {
        // The top folder is made new and 0700 by the mkdir itself: its creation fails when the name is there, and
        // another name is tried, at most 64, so nothing that was there before is used or removed. Its removal
        // ([`Lab`]'s drop) is armed at once. What a test opens up on purpose is inside it.
        let top = (0..64)
            .map(|_| {
                let n = SCRATCH.fetch_add(1, Ordering::SeqCst);
                std::env::temp_dir().join(format!("afh-{}-{n}", std::process::id()))
            })
            .find_map(|top| match fs::DirBuilder::new().mode(0o700).create(&top) {
                Ok(()) => Some(top),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(error) => panic!("{}: {error}", top.display()),
            })
            .expect("64 temporary lab folder names are all taken");
        let dir = top.join("lab");
        let lab = Self {
            settings: dir.join("firecracker.json"),
            dir: dir.clone(),
            top,
        };
        for folder in ["bin", "jails/firecracker", "store", "images"] {
            fs::create_dir_all(dir.join(folder)).expect("folder");
        }
        for folder in ["", "bin", "jails", "jails/firecracker", "store", "images"] {
            fs::set_permissions(dir.join(folder), fs::Permissions::from_mode(0o755)).expect("mode");
        }
        fs::write(dir.join("bin/firecracker"), "firecracker").expect("firecracker");
        fs::write(dir.join("bin/jailer"), "jailer").expect("jailer");
        fs::write(
            &lab.settings,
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
        // The lab's `ip`: it records what it was asked and changes nothing, failing as `ip` does without the right to.
        write_stub(
            Path::new(&lab.ip()),
            &format!(
                "#!/bin/sh\necho \"$*\" >> {}\necho 'ip: the lab changes no device' >&2\nexit 2\n",
                lab.dir.join("ip.calls").display()
            ),
        );
        fs::set_permissions(lab.ip(), fs::Permissions::from_mode(0o755)).expect("mode");
        lab
    }

    /// The lab of a test that runs the helper's binary: such a test refuses root before it touches the filesystem.
    fn user() -> Self {
        assert!(
            !rustix::process::geteuid().is_root(),
            "the helper's tests run the binary as a user, never as root"
        );
        Self::new()
    }

    fn settings(&self) -> Settings {
        Settings::read(&self.settings).expect("settings")
    }

    fn helper(&self, args: &[&str]) -> Output {
        // As root the binary ignores `ARCA_FC_HELPER_SETTINGS` and acts on the host's own settings, jails and store.
        assert!(
            !rustix::process::geteuid().is_root(),
            "the helper's tests run the binary as a user, never as root"
        );
        std::process::Command::new(env!("CARGO_BIN_EXE_arca-fc-helper"))
            .env("ARCA_FC_HELPER_SETTINGS", &self.settings)
            .args(args)
            .output()
            .expect("the helper runs")
    }

    /// A jail as the helper leaves one, marked with `pool`; its `root` holds `files`.
    fn jail(&self, name: &str, pool: &str, files: &[&str]) -> PathBuf {
        let jail = self.dir.join("jails/firecracker").join(name);
        fs::create_dir_all(jail.join("root")).expect("jail");
        fs::write(jail.join("arca-pool"), pool).expect("mark");
        for file in files {
            fs::write(jail.join("root").join(file), format!("{file} of {name}")).expect("file");
        }
        jail
    }

    /// The lab's list of the host's network devices (`/sys/class/net`): a folder per device, none at first.
    fn net(&self) -> PathBuf {
        let net = self.dir.join("net");
        fs::create_dir_all(&net).expect("net");
        net
    }

    /// The stub the lab's ends delete a tap with, in place of the host's `ip`; what it was asked is in `ip.calls`.
    fn ip(&self) -> String {
        self.dir.join("bin/ip").display().to_string()
    }

    fn store(&self) -> PathBuf {
        self.dir.join("store")
    }

    /// A file as the host's owner puts one in the image folder: nobody else may write it, whatever this test's umask.
    fn image(&self, name: &str, bytes: &str) -> PathBuf {
        let path = self.dir.join("images").join(name);
        fs::write(&path, bytes).expect("image");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).expect("mode");
        path
    }

    /// The helper with the lab's own programs only, and `input` to read.
    fn helper_with(&self, args: &[String], input: &[u8]) -> Output {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        assert!(!rustix::process::geteuid().is_root());
        let mut helper = Command::new(env!("CARGO_BIN_EXE_arca-fc-helper"))
            .env("ARCA_FC_HELPER_SETTINGS", &self.settings)
            .env("PATH", self.dir.join("bin"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the helper runs");
        // One that refuses its arguments reads nothing.
        let _ = helper.stdin.take().expect("stdin").write_all(input);
        helper.wait_with_output().expect("the helper ends")
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.top);
    }
}

#[test]
fn workspace_disk_backend_collisions_are_refused_by_the_helper() {
    let lab = Lab::user();
    let id = "svc_0123456789abcdef0123456789abcdef";
    let image = format!("ws-{id}");
    let fixture = lab.dir.join("rbd-image");
    let rbd = lab.dir.join("bin/rbd");
    write_stub(
        &rbd,
        r#"#!/bin/sh
case "$1" in
  create) printf '%s' "$8" > "$FIXTURE" ;;
  ls) if [ -f "$FIXTURE" ]; then read -r image < "$FIXTURE"; printf '["%s"]' "$image"; else printf '[]'; fi ;;
  device)
    if [ "$ATTACHED" = yes ]; then
      read -r image < "$FIXTURE"
      printf '[{"pool":"incus","namespace":"arca-workspaces","name":"%s","snap":"-","device":"/dev/rbd7"}]' "$image"
    else printf '[]'; fi ;;
  image-meta) exit 1 ;;
  rm) /bin/rm "$FIXTURE" ;;
  *) exit 2 ;;
esac
"#,
    );
    fs::set_permissions(&rbd, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_arca-fc-helper"))
            .env("ARCA_FC_HELPER_SETTINGS", &lab.settings)
            .env("PATH", lab.dir.join("bin"))
            .env("FIXTURE", &fixture)
            .env(
                "ATTACHED",
                if matches!(args[0], "boot-device" | "restore") {
                    "yes"
                } else {
                    "no"
                },
            )
            .arg("workspace")
            .args(args)
            .output()
            .unwrap()
    };
    let succeeds = |args: &[&str]| {
        let output = run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let refuses = |args: &[&str], message: &str| {
        let output = run(args);
        assert_eq!(
            output.status.code(),
            Some(if matches!(args[0], "boot-device" | "restore") {
                arca_fc_helper::workspace::EXTERNAL_LAUNCH_REFUSED
            } else {
                1
            }),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let net = r#"{"address":"192.0.2.2","dns":"192.0.2.53","ingress":[],"egress":[]}"#;
    succeeds(&["create", id]);
    succeeds(&["clean", id]);
    let marker = lab.dir.join("jails/arca-workspace-disks").join(id);
    assert_eq!(fs::read(&marker).unwrap(), b"rbd");
    let mut settings: serde_json::Value =
        serde_json::from_slice(&fs::read(&lab.settings).unwrap()).unwrap();
    settings["workspaceStorage"] = serde_json::json!("local");
    fs::write(&lab.settings, settings.to_string()).unwrap();

    for legacy in [false, true] {
        if legacy {
            // A disk made by an older helper may never have had a marker.
            fs::remove_file(&marker).unwrap();
        }
        for args in [
            vec!["remove", id, "local"],
            vec!["create", id, "local"],
            vec!["boot", id, "vmlinux", "root.ext4", net, "local"],
        ] {
            refuses(&args, "refusing a local disk operation");
        }
        refuses(
            &["boot-device", id, "vmlinux", "root.ext4", "/dev/rbd7", net],
            "refusing an external-device operation",
        );
        refuses(
            &["restore", id, KEY, "/dev/rbd7", net],
            "refusing an external-device operation",
        );
        if legacy {
            assert!(!marker.exists());
        }
        assert!(
            !lab.settings()
                .jail(&format!("ws-{}", id.trim_start_matches("svc_")))
                .exists()
        );
        assert_eq!(fs::read_to_string(&fixture).unwrap(), image);
        assert!(!lab.store().join(".workspace-data").exists());
    }
    succeeds(&["remove", id]);
    succeeds(&["remove", id]);
    succeeds(&["create", id, "local"]);
    refuses(
        &["boot-device", id, "vmlinux", "root.ext4", "/dev/rbd0", net],
        "has a local disk",
    );
    refuses(&["restore", id, KEY, "/dev/rbd7", net], "has a local disk");
    let disk = lab
        .store()
        .join(".workspace-data")
        .join(format!("{image}.img"));
    assert!(disk.is_file());
    // Positive deletion of a present disk is covered with fake loop devices in
    // the local disk tests. Exercise the retry after deletion without runner devices.
    fs::remove_file(disk).unwrap();
    succeeds(&["remove", id, "local"]);
    succeeds(&["remove", id, "local"]);
}

#[test]
fn imported_disk_adoption_checks_size_and_preserves_both_existing_files() {
    let lab = Lab::user();
    let settings = lab.settings();
    let mut bytes = vec![0; 4096];
    bytes[1080..1082].copy_from_slice(&[0x53, 0xef]);
    let images = settings.store.join(".vm-imports");
    fs::create_dir(&images).unwrap();
    fs::set_permissions(&images, fs::Permissions::from_mode(0o700)).unwrap();
    let source = images.join("linux.ext4");
    fs::write(&source, &bytes).unwrap();
    let id = "svc_0123456789abcdef0123456789abcdef";
    let adopt = |size: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_arca-fc-helper"))
            .env("ARCA_FC_HELPER_SETTINGS", &lab.settings)
            .env("PATH", lab.dir.join("bin"))
            .args(["workspace", "adopt-image", id, "linux.ext4", size])
            .output()
            .unwrap()
    };
    assert!(!adopt("2048").status.success());
    let result = adopt("4096");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let disk = settings
        .store
        .join(".workspace-data")
        .join(format!("ws-{id}.img"));
    assert_eq!(fs::read(&disk).unwrap(), bytes);
    assert_eq!(mode(&disk), 0o600);
    bytes[0] = 42;
    fs::write(&disk, &bytes).unwrap();
    assert!(!adopt("4096").status.success());
    assert_eq!(fs::read(disk).unwrap(), bytes);
    assert_eq!(fs::read(source).unwrap()[0], 0);
}

#[test]
fn guest_answers_takes_only_the_address_that_the_workspace_has() {
    let lab = Lab::user();
    let id = "svc_0123456789abcdef0123456789abcdef";
    let ask = |id, address| lab.helper(&["workspace", "guest-answers", id, address]);
    let nobody = |output: Output| {
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"{\"arp\":false,\"ssh\":false}\n");
    };
    nobody(ask(id, "192.0.2.2"));
    let jail = lab.jail(&format!("ws-{}", &id[4..]), "workspace/", &[]);
    fs::write(jail.join("arca-workspace-address"), "192.0.2.2").unwrap();
    // It has an address and no tap: a stop is at work.
    nobody(ask(id, "192.0.2.2"));
    let other = ask(id, "192.0.2.3");
    assert_eq!(other.status.code(), Some(1));
    let why = String::from_utf8_lossy(&other.stderr);
    assert!(why.contains("another address"), "{why}");
    for (id, address) in [
        (id, "::1"),
        (id, "192.0.2"),
        (id, "192.0.2.2/32"),
        ("svc_1", "192.0.2.2"),
    ] {
        assert_eq!(ask(id, address).status.code(), Some(2), "{id} {address}");
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).expect("metadata").mode() & 0o7777
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
fn store_reports_private_settings_even_after_the_store_directory_disappears() {
    let lab = Lab::user();
    let reply = || {
        let output = lab.helper(&["store"]);
        assert!(output.status.success() && output.stderr.is_empty());
        HelperStore::parse(&output.stdout).unwrap()
    };
    assert_eq!(reply(), HelperStore::Store(lab.store()));
    fs::remove_dir(lab.store()).unwrap();
    assert_eq!(reply(), HelperStore::Store(lab.store()));
    fs::write(&lab.settings, "{}").unwrap();
    assert_eq!(reply(), HelperStore::Unavailable);
    fs::remove_file(&lab.settings).unwrap();
    assert_eq!(reply(), HelperStore::Unavailable);
}

#[test]
fn store_reports_missing_system_settings() {
    // The test never replaces the host's system settings.
    if !matches!(fs::metadata(SETTINGS_PATH), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return;
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_arca-fc-helper"))
        .env_remove("ARCA_FC_HELPER_SETTINGS")
        .arg("store")
        .output()
        .unwrap();
    assert!(output.status.success() && output.stderr.is_empty());
    assert_eq!(
        HelperStore::parse(&output.stdout),
        Some(HelperStore::MissingSystemSettings)
    );
}

/// Writes the executable stub `script` at `path` from a child shell, never from this process. A test thread that forks
/// while this process holds a file open for write hands that descriptor to its child until the child's exec, and an exec
/// of the file meanwhile fails with ETXTBSY ("Text file busy"); a rename into place would not help, since the leaked
/// descriptor is on the same inode. The old file is unlinked first, so the stub is a new inode only the shell ever
/// opened for write, and the shell has exited when this returns.
fn write_stub(path: &Path, script: &str) {
    let status = std::process::Command::new("sh")
        .args([
            "-c",
            "rm -f \"$2\" && printf %s \"$1\" > \"$2\"",
            "sh",
            script,
        ])
        .arg(path)
        .status()
        .expect("sh runs");
    assert!(status.success(), "the stub {} is written", path.display());
}

/// The release script, the installer and Arca's start read this line. It is not Arca's own (`Automagik Arca ...`): Arca's
/// updater replaces the programs that say that one, and it must never take this file for one of them.
#[test]
fn it_says_its_version_without_its_settings_and_not_as_arca_says_its_own() {
    let lab = Lab::user();
    fs::remove_file(&lab.settings).expect("remove the settings");
    let output = lab.helper(&["--version"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("arca-fc-helper {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        lab.helper(&["--version", "list"]).status.code(),
        Some(2),
        "it is a whole command line, not a flag"
    );
}

#[test]
fn arguments_outside_the_command_set_are_refused_before_anything() {
    let lab = Lab::user();
    lab.jail("acme-0-1", "acme", &[]);
    for args in [
        vec!["bogus"],
        vec![],
        vec!["list", "acme", "extra"],
        vec!["end", "acme", "other-0-1"],
        vec!["end", "acme", "acme-0-1/../x"],
        vec!["key", "acme", "../vmlinux", "root.ext4", "2", "4096", BOOT],
        vec!["key", "acme", "vmlinux", "root.ext4", "3", "4096", BOOT],
        vec!["key", "acme", "vmlinux", "root.ext4", "2", "4096", "NOTHEX"],
        vec![
            "jail-restore",
            "acme",
            "acme-0-2",
            KEY,
            "8.8.8.0/24",
            "0",
            "0",
        ],
        vec![
            "jail-restore",
            "acme",
            "acme-0-2",
            KEY,
            "10.217.0.0/24",
            "64",
        ],
        vec!["prune", "acme", "../other"],
    ] {
        let output = lab.helper(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?} is refused");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("refused"),
            "{args:?}"
        );
    }
    assert!(
        lab.dir.join("jails/firecracker/acme-0-1").is_dir(),
        "nothing was done"
    );
}

#[test]
fn list_names_the_pools_jails_only() {
    let lab = Lab::user();
    lab.jail("acme-0-2", "acme", &[]);
    lab.jail("acme-0-1", "acme", &[]);
    lab.jail("acme-0-3", "acme-two", &[]);
    let output = lab.helper(&["list", "acme"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(text(&output), r#"["acme-0-1","acme-0-2"]"#);
}

#[test]
fn end_refuses_a_jail_of_another_pool_and_ends_its_own() {
    let lab = Lab::user();
    let foreign = lab.jail("acme-0-1", "other", &["rootfs.ext4"]);
    let own = lab.jail("acme-0-2", "acme", &["rootfs.ext4"]);
    let refused = lab.helper(&["end", "acme", "acme-0-1"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(foreign.join("root/rootfs.ext4").is_file(), "left as it is");
    let ended = lab.helper(&["end", "acme", "acme-0-2"]);
    assert!(ended.status.success(), "{ended:?}");
    assert!(!own.exists());
    // A jail that is gone already ends again without error.
    assert!(lab.helper(&["end", "acme", "acme-0-2"]).status.success());
}

#[test]
fn keep_moves_a_snapshot_into_the_store_read_only_and_owned_like_it() {
    let lab = Lab::user();
    // A missing pool folder is made with the helper's folder mode; one that exists keeps the mode, owner and inode
    // it has (the helper's mkdir answers "already exists" for it). The existing ones get their mode by chmod, which
    // no umask masks.
    let identity = |pool: &str| {
        let meta = fs::symlink_metadata(lab.store().join(pool)).expect(pool);
        (meta.mode() & 0o7777, meta.ino(), meta.uid(), meta.gid())
    };
    let mut existing = Vec::new();
    for (pool, pool_mode) in [("beta", 0o700), ("gamma", 0o750)] {
        fs::create_dir(lab.store().join(pool)).expect("existing pool");
        fs::set_permissions(
            lab.store().join(pool),
            fs::Permissions::from_mode(pool_mode),
        )
        .expect("mode");
        existing.push((pool, identity(pool)));
    }
    for (pool, pool_mode) in [("acme", 0o755), ("beta", 0o700), ("gamma", 0o750)] {
        let name = format!("{pool}-s-1");
        let jail = lab.jail(&name, pool, &["rootfs.ext4", "snap.state", "snap.mem"]);
        let output = lab.helper(&["keep", pool, &name, KEY]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(mode(&lab.store().join(pool)), pool_mode, "{pool}");
        let class = lab.store().join(pool).join(KEY);
        let owner = fs::metadata(lab.store()).expect("store").uid();
        for file in ["rootfs.ext4", "snap.state", "snap.mem"] {
            let kept = class.join(file);
            assert_eq!(
                fs::read_to_string(&kept).expect("kept"),
                format!("{file} of {name}")
            );
            assert_eq!(mode(&kept), 0o444, "{file}");
            assert_eq!(fs::metadata(&kept).expect("kept").uid(), owner, "{file}");
            assert!(!jail.join("root").join(file).exists());
        }
        let record = class.join("snapshot.json");
        assert_eq!(mode(&record), 0o444);
        let (ours, stores) = (
            fs::metadata(&record).expect("record"),
            fs::metadata(lab.store()).expect("store"),
        );
        assert_eq!((ours.uid(), ours.gid()), (stores.uid(), stores.gid()));
        let sizes: serde_json::Map<String, serde_json::Value> =
            ["rootfs.ext4", "snap.state", "snap.mem"]
                .iter()
                .map(|file| {
                    let bytes = format!("{file} of {name}").len();
                    ((*file).to_string(), bytes.into())
                })
                .collect();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&record).expect("record"))
                .expect("json"),
            serde_json::json!({ "key": KEY, "files": sizes })
        );
        let mut held: Vec<String> = fs::read_dir(&class)
            .expect("class")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .into_string()
                    .expect("name")
            })
            .collect();
        held.sort();
        assert_eq!(
            held,
            ["rootfs.ext4", "snap.mem", "snap.state", "snapshot.json"]
        );
    }
    // A pool path that is a file or a dangling link fails the keep, naming it, and is left as it is.
    fs::write(lab.store().join("file"), "not a pool").expect("file");
    std::os::unix::fs::symlink(lab.dir.join("nowhere"), lab.store().join("dangling"))
        .expect("link");
    existing.push(("file", identity("file")));
    existing.push(("dangling", identity("dangling")));
    for pool in ["file", "dangling"] {
        let name = format!("{pool}-s-1");
        let jail = lab.jail(&name, pool, &["rootfs.ext4", "snap.state", "snap.mem"]);
        let output = lab.helper(&["keep", pool, &name, KEY]);
        assert!(!output.status.success(), "{pool}: {output:?}");
        let path = lab.store().join(pool).display().to_string();
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(&path),
            "{output:?}"
        );
        assert!(
            jail.join("root/snap.mem").is_file(),
            "{pool}: the snapshot stays"
        );
    }
    assert_eq!(
        fs::read_to_string(lab.store().join("file")).expect("file"),
        "not a pool"
    );
    for (pool, before) in existing {
        assert_eq!(
            identity(pool),
            before,
            "{pool}: the same mode, inode and owner"
        );
    }
    assert_eq!(
        fs::read_link(lab.store().join("dangling")).expect("link"),
        lab.dir.join("nowhere")
    );
    assert!(!lab.dir.join("nowhere").exists());
}

#[test]
fn keep_refuses_a_link_planted_in_the_jail() {
    let lab = Lab::user();
    let jail = lab.jail("acme-s-1", "acme", &["rootfs.ext4", "snap.state"]);
    let outside = lab.dir.join("outside");
    fs::write(&outside, "not the helper's").expect("outside");
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).expect("mode");
    std::os::unix::fs::symlink(&outside, jail.join("root/snap.mem")).expect("link");
    let output = lab.helper(&["keep", "acme", "acme-s-1", KEY]);
    assert!(!output.status.success(), "a link is refused: {output:?}");
    assert_eq!(mode(&outside), 0o600, "the link's target is untouched");
    assert!(
        !lab.store().join("acme").join(KEY).exists(),
        "no snapshot kept"
    );
    // A hard link to a file elsewhere is refused too.
    fs::remove_file(jail.join("root/snap.mem")).expect("unlink");
    fs::hard_link(&outside, jail.join("root/snap.mem")).expect("hard link");
    let output = lab.helper(&["keep", "acme", "acme-s-1", KEY]);
    assert!(
        !output.status.success(),
        "a hard link is refused: {output:?}"
    );
    assert_eq!(mode(&outside), 0o600);
}

#[test]
fn keep_refuses_another_pools_jail() {
    let lab = Lab::user();
    lab.jail(
        "acme-s-1",
        "other",
        &["rootfs.ext4", "snap.state", "snap.mem"],
    );
    let output = lab.helper(&["keep", "acme", "acme-s-1", KEY]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!lab.store().join("acme").join(KEY).exists());
}

#[test]
fn prune_deletes_only_the_pools_unlisted_snapshots() {
    let lab = Lab::user();
    for class in [
        "acme/0000000000000001",
        "acme/0000000000000002",
        "acme/0000000000000003.part",
        "other/0000000000000002",
    ] {
        fs::create_dir_all(lab.store().join(class)).expect("class");
        fs::write(lab.store().join(class).join("snap.mem"), "memory").expect("memory");
    }
    let output = lab.helper(&["prune", "acme", "0000000000000001"]);
    assert!(output.status.success(), "{output:?}");
    assert!(lab.store().join("acme/0000000000000001/snap.mem").is_file());
    assert!(!lab.store().join("acme/0000000000000002").exists());
    assert!(!lab.store().join("acme/0000000000000003.part").exists());
    assert!(
        lab.store()
            .join("other/0000000000000002/snap.mem")
            .is_file(),
        "another pool's snapshots stay"
    );
}

#[test]
fn key_answers_the_key_and_whether_the_store_has_it() {
    let lab = Lab::user();
    lab.image("vmlinux", "kernel");
    lab.image("root.ext4", "root");
    let ask = |boot: &str| {
        let output = lab.helper(&["key", "acme", "vmlinux", "root.ext4", "2", "4096", boot]);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_str::<serde_json::Value>(&text(&output)).expect("json")
    };
    let answer = ask(BOOT);
    let key = answer["key"].as_str().expect("key").to_string();
    assert_eq!(key.len(), 16);
    assert_eq!(answer["present"], false);
    let class = lab.store().join("acme").join(&key);
    fs::create_dir_all(&class).expect("class");
    let seal = |class: &Path, key: &str| {
        let meta = fs::metadata(class).expect("class");
        arca_fc_helper::seal_class_snapshot(class, key, (meta.uid(), meta.gid()))
    };
    let memory = class.join("snap.mem");
    let resize = |path: &Path, bytes: u64| {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("file")
            .set_len(bytes)
            .expect("size");
    };
    for file in ["rootfs.ext4", "snap.state", "snap.mem"] {
        fs::write(class.join(file), file).expect("file");
    }
    // A class of 4096 MiB: the memory file is that large, all of it a hole here.
    resize(&memory, 4096 << 20);
    assert_eq!(
        ask(BOOT)["present"],
        false,
        "files nothing recorded: an older helper's, or a keep cut short"
    );
    seal(&class, &key).expect("sealed");
    assert_eq!(ask(BOOT)["present"], true);
    // Any file of another size than recorded.
    for file in ["rootfs.ext4", "snap.state", "snap.mem"] {
        let path = class.join(file);
        let whole = fs::metadata(&path).expect("file").len();
        for bytes in [whole - 1, whole + 1, 0] {
            resize(&path, bytes);
            assert_eq!(ask(BOOT)["present"], false, "{file} of {bytes} bytes");
        }
        resize(&path, whole);
        assert_eq!(ask(BOOT)["present"], true, "{file} whole again");
    }
    // A memory file recorded as it is, but not of the class's size.
    resize(&memory, 2048 << 20);
    fs::remove_file(class.join("snapshot.json")).expect("record");
    seal(&class, &key).expect("sealed");
    assert_eq!(ask(BOOT)["present"], false, "half the class's memory");
    resize(&memory, 4096 << 20);
    // The record of another snapshot, and one that is damaged.
    fs::remove_file(class.join("snapshot.json")).expect("record");
    seal(&class, KEY).expect("sealed");
    assert_eq!(ask(BOOT)["present"], false, "another key's record");
    fs::remove_file(class.join("snapshot.json")).expect("record");
    fs::write(class.join("snapshot.json"), "{").expect("record");
    assert_eq!(ask(BOOT)["present"], false, "a damaged record");
    fs::remove_file(class.join("snapshot.json")).expect("record");
    seal(&class, &key).expect("sealed");
    assert_eq!(ask(BOOT)["present"], true);
    // The right record, but behind a link, larger than any the helper writes, or in place of it a FIFO or a folder.
    let record = class.join("snapshot.json");
    let whole = fs::read(&record).expect("record");
    fs::rename(&record, class.join("moved.json")).expect("moved");
    std::os::unix::fs::symlink("moved.json", &record).expect("link");
    assert_eq!(ask(BOOT)["present"], false, "a link to the record");
    fs::remove_file(&record).expect("link");
    let padded = |bytes: usize| [whole.clone(), vec![b' '; bytes - whole.len()]].concat();
    fs::write(&record, padded(64 * 1024)).expect("record");
    assert_eq!(ask(BOOT)["present"], true, "as large as one may be");
    fs::write(&record, padded(64 * 1024 + 1)).expect("record");
    assert_eq!(ask(BOOT)["present"], false, "too large");
    fs::remove_file(&record).expect("record");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &record,
        rustix::fs::Mode::from_raw_mode(0o600),
    )
    .expect("fifo");
    assert_eq!(ask(BOOT)["present"], false, "a FIFO");
    fs::remove_file(&record).expect("fifo");
    fs::create_dir(&record).expect("folder");
    assert_eq!(ask(BOOT)["present"], false, "a folder");
    fs::remove_dir(&record).expect("folder");
    fs::rename(class.join("moved.json"), &record).expect("back");
    assert_eq!(ask(BOOT)["present"], true);
    // A file replaced by a link to one of the same size.
    let state = class.join("snap.state");
    fs::rename(&state, class.join("moved")).expect("moved");
    std::os::unix::fs::symlink("moved", &state).expect("link");
    assert_eq!(ask(BOOT)["present"], false, "a link");
    assert_ne!(
        ask("0000000000000000")["key"],
        key.as_str(),
        "other boot settings, another key"
    );
}

#[test]
fn class_key_tracks_image_contents_not_mtime() {
    use std::fs::FileTimes;
    use std::time::{Duration, UNIX_EPOCH};

    let lab = Lab::new();
    let settings = lab.settings();
    let image = lab.image("root.ext4", "");
    fs::set_permissions(&image, fs::Permissions::from_mode(0o644)).unwrap();
    let write_at = |bytes, seconds| {
        fs::write(&image, bytes).unwrap();
        let mtime = UNIX_EPOCH + Duration::from_secs(seconds);
        fs::File::open(&image)
            .unwrap()
            .set_times(FileTimes::new().set_modified(mtime))
            .unwrap();
    };
    let key = || {
        let inputs =
            arca_fc_helper::key_inputs(&settings, "vmlinux", "root.ext4", 2, 4096, BOOT).unwrap();
        key_of(&inputs)
    };
    lab.image("vmlinux", "kernel");
    write_at(b"image-a", 1_000);
    let original = key();
    let original_metadata = fs::metadata(&image).unwrap();
    write_at(b"image-b", 1_000);
    let changed_metadata = fs::metadata(&image).unwrap();
    assert_eq!(original_metadata.len(), changed_metadata.len());
    assert_eq!(
        original_metadata.modified().unwrap(),
        changed_metadata.modified().unwrap()
    );
    let changed = key();
    assert_ne!(
        original, changed,
        "a one-byte image edit must change the snapshot key"
    );
    write_at(b"image-b", 2_000);
    assert_eq!(
        changed,
        key(),
        "mtime alone must leave the snapshot key unchanged"
    );
}

#[test]
fn key_falls_back_when_the_digest_cache_is_unusable() {
    let lab = Lab::user();
    lab.image("vmlinux", "kernel");
    lab.image("root.ext4", "image");
    let key = || {
        let output = lab.helper(&["key", "pool", "vmlinux", "root.ext4", "2", "4096", BOOT]);
        assert!(output.status.success(), "{output:?}");
        text(&output)
    };
    let expected = key();
    let cache = lab.store().join(".snapshot-digests-v1");
    fs::write(&cache, b"invalid cache").unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(key(), expected);

    const OVERSIZED: u64 = 2 * 1024 * 1024;
    fs::OpenOptions::new()
        .write(true)
        .open(&cache)
        .unwrap()
        .set_len(OVERSIZED)
        .unwrap();
    assert_eq!(key(), expected);

    let target = lab.dir.join("outside-store");
    fs::write(&target, b"target bytes").unwrap();
    fs::remove_file(&cache).unwrap();
    std::os::unix::fs::symlink(&target, &cache).unwrap();
    assert_eq!(key(), expected);
    assert_eq!(fs::read(&target).unwrap(), b"target bytes");
}

const WORKSPACE: &str = "svc_0123456789abcdef0123456789abcdef";

/// Every command that hands a guest a kernel or a root file from the image folder, for these two.
fn boots(kernel: &str, root: &str) -> Vec<Vec<String>> {
    let net = r#"{"address":"10.0.0.2","dns":"10.0.0.1","ingress":[],"egress":[]}"#;
    let ws = WORKSPACE;
    let digest = "ab".repeat(32);
    [
        vec!["key", "acme", kernel, root, "2", "4096", BOOT],
        vec![
            "jail-boot",
            "acme",
            "acme-0-1",
            KEY,
            kernel,
            root,
            "10.217.0.0/24",
            "0",
            "0",
        ],
        vec![
            "workspace",
            "snapshot-key",
            kernel,
            root,
            &digest,
            "2",
            "4096",
            "quiet",
        ],
        vec!["workspace", "snapshot-boot", KEY, kernel, root],
        vec!["workspace", "boot", ws, kernel, root, net],
        vec!["workspace", "boot", ws, kernel, root, net, "local"],
        vec![
            "workspace",
            "boot-device",
            ws,
            kernel,
            root,
            "/dev/rbd0",
            net,
        ],
        vec!["workspace", "boot-imported", ws, kernel, net, "4096"],
    ]
    .map(|words| words.into_iter().map(String::from).collect())
    .to_vec()
}

#[test]
fn an_app_image_is_no_guests_kernel_or_root_file() {
    let lab = Lab::user();
    lab.image("vmlinux", "kernel");
    lab.image("root.ext4", "root");
    for extension in ["erofs", "squashfs"] {
        let app = format!("{}.v1.{extension}", "ab".repeat(32));
        let stored = lab.helper_with(&["publish-workload-image".into(), app.clone()], b"an app");
        assert!(stored.status.success(), "{stored:?}");
        assert_eq!(mode(&lab.dir.join("images").join(&app)), 0o444);
        for args in boots(&app, "root.ext4")
            .into_iter()
            .chain(boots("vmlinux", &app))
        {
            if !args.contains(&app) {
                continue;
            }
            let why = arca_fc_helper::Command::parse(&args).expect_err(&args.join(" "));
            assert!(why.contains(&app) && why.contains("app image"), "{why}");
        }
        let key = ["key", "acme", &app, "root.ext4", "2", "4096", BOOT];
        assert_eq!(lab.helper(&key).status.code(), Some(2));
    }
    for args in boots("vmlinux-6.18.65", "rootfs-ubuntu24-20261111-370.ext4") {
        arca_fc_helper::Command::parse(&args).expect("a shipped file's name");
    }
}

/// Whether `why` names `path` as one that is not root's alone, and says how to put that right.
fn says_how_to_fix(why: &str, path: &Path) -> bool {
    let path = path.display();
    why.contains(&format!("{path} must be root's"))
        && why.contains(&format!("sudo chown root:root {path}"))
        && why.contains(&format!("sudo chmod go-w {path}"))
}

/// Whether `why` names `folder` as a shared one, such as /tmp, which nobody should close to others.
fn says_to_move(why: &str, folder: &Path) -> bool {
    why.contains(&format!("{} is shared with others", folder.display())) && !why.contains("sudo")
}

/// What each start says of the file it cannot hand out, and that it leaves no jail.
#[test]
fn a_guest_is_given_only_files_that_nobody_else_may_write() {
    let lab = Lab::user();
    let kernel = lab.image("vmlinux", "kernel");
    let root = lab.image("root.ext4", "root");
    let scratch = lab.image("empty.ext4", "scratch");
    fs::write(
        lab.dir.join("jails/arca-fc-pool-ranges.json"),
        r#"{"acme":0}"#,
    )
    .unwrap();
    let created = lab.helper_with(
        &["workspace", "create", WORKSPACE, "local"].map(String::from),
        b"",
    );
    assert!(created.status.success(), "{created:?}");
    let run = |args: &[String]| {
        let output = lab.helper_with(args, b"");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let refused = |file: &Path, why: &str| says_how_to_fix(why, file);
    let boots = boots("vmlinux", "root.ext4");
    // The others need a block device or root before they reach the files; they share these ones' code.
    let started = [0, 1, 2, 5].map(|at: usize| &boots[at]);
    for file in [&kernel, &root] {
        for open in [0o464, 0o446] {
            fs::set_permissions(file, fs::Permissions::from_mode(open)).unwrap();
            for args in started {
                let why = run(args);
                assert!(refused(file, &why), "{args:?} with mode {open:o}: {why}");
                assert!(!lab.dir.join("jails/firecracker/acme-0-1").exists());
            }
        }
        fs::set_permissions(file, fs::Permissions::from_mode(0o444)).unwrap();
        for args in started {
            let why = run(args);
            assert!(!refused(file, &why), "{args:?}: {why}");
            let _ = fs::remove_dir_all(lab.dir.join("jails/firecracker/acme-0-1"));
        }
    }

    let app = format!("{}.v1.erofs", "ab".repeat(32));
    lab.helper_with(&["publish-workload-image".into(), app.clone()], b"an app");
    let jail = lab.jail("acme-0-2", "acme", &[]);
    fs::write(jail.join("arca-slot"), "0").unwrap();
    let attach = [
        "jail-image",
        "acme",
        "acme-0-2",
        &app,
        "scratch",
        "empty.ext4",
    ]
    .map(String::from);
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o446)).unwrap();
    let why = run(&attach);
    assert!(refused(&scratch, &why), "{why}");
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o444)).unwrap();
    assert!(!refused(&scratch, &run(&attach)));
}

/// An import asks this before it stops the old VM, so it must not promise a file that the boot refuses.
#[test]
fn a_file_exists_for_a_boot_only_if_the_boot_would_take_it() {
    let lab = Lab::user();
    let root = lab.image("root.ext4", "root");
    let ask = |name: &str| lab.helper(&["workspace", "rootfs-exists", name]);
    assert_eq!(text(&ask("root.ext4")), "true");
    let missing = ask("missing.ext4");
    assert!(missing.status.success());
    assert_eq!(text(&missing), "false");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o464)).unwrap();
    let refused = ask("root.ext4");
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let why = String::from_utf8_lossy(&refused.stderr);
    assert!(says_how_to_fix(&why, &root), "{why}");
}

/// Its root file is its own disk, so only the kernel comes from the image folder.
#[test]
fn an_imported_vm_boots_its_own_disk_with_a_shipped_kernel() {
    let lab = Lab::user();
    let imports = lab.store().join(".vm-imports");
    fs::create_dir(&imports).unwrap();
    fs::set_permissions(&imports, fs::Permissions::from_mode(0o700)).unwrap();
    let mut disk = vec![0; 4096];
    disk[1080..1082].copy_from_slice(&[0x53, 0xef]);
    fs::write(imports.join("linux.ext4"), &disk).unwrap();
    let adopted = lab.helper_with(
        &["workspace", "adopt-image", WORKSPACE, "linux.ext4", "4096"].map(String::from),
        b"",
    );
    assert!(adopted.status.success(), "{adopted:?}");
    let kernel = lab.image("vmlinux", "kernel");
    let boot = boots("vmlinux", "").pop().unwrap();
    let why = |output: Output| String::from_utf8_lossy(&output.stderr).into_owned();
    fs::set_permissions(&kernel, fs::Permissions::from_mode(0o446)).unwrap();
    let refused = why(lab.helper_with(&boot, b""));
    assert!(says_how_to_fix(&refused, &kernel), "{refused}");
    // With a proper one only the next step fails: a test's user cannot give the disk to the jail's.
    fs::set_permissions(&kernel, fs::Permissions::from_mode(0o444)).unwrap();
    let next = why(lab.helper_with(&boot, b""));
    // The second answer is that of a user namespace without the jail's user, such as a sandbox.
    assert!(
        next.contains("Operation not permitted") || next.contains("Invalid argument"),
        "{next}"
    );
    assert!(!next.contains("vmlinux"), "{next}");
}

/// A host's owner may name a kernel or a root file by a link, as long as it leads to a file that is as well kept.
#[test]
fn a_link_in_the_image_folder_counts_as_the_file_it_leads_to() {
    use std::os::unix::fs::symlink;
    let lab = Lab::user();
    lab.image("root.ext4", "root");
    let key = |kernel: &str| lab.helper(&["key", "acme", kernel, "root.ext4", "2", "4096", BOOT]);
    let link = lab.dir.join("images/vmlinux");
    let to = |target: &Path| {
        let _ = fs::remove_file(&link);
        symlink(target, &link).unwrap();
        key("vmlinux")
    };
    lab.image("vmlinux-6.18.65", "kernel");
    let named = to(Path::new("vmlinux-6.18.65"));
    assert!(named.status.success(), "{named:?}");
    assert_eq!(text(&named), text(&key("vmlinux-6.18.65")));

    let app = format!("{}.v1.erofs", "ab".repeat(32));
    lab.helper_with(&["publish-workload-image".into(), app.clone()], b"an app");
    assert!(!to(Path::new(&app)).status.success());
    assert!(!to(Path::new("missing")).status.success());
    let folder = to(&lab.store());
    assert!(
        String::from_utf8_lossy(&folder.stderr).contains("is not a file"),
        "{folder:?}"
    );

    // In a folder that others may write, the file can be replaced.
    let other = lab.dir.join("other");
    fs::create_dir(&other).unwrap();
    fs::copy(
        lab.dir.join("images/vmlinux-6.18.65"),
        other.join("vmlinux"),
    )
    .unwrap();
    for (mode, taken) in [(0o755, true), (0o777, false)] {
        fs::set_permissions(&other, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            to(&other.join("vmlinux")).status.success(),
            taken,
            "{mode:o}"
        );
    }

    // So can a link on the way, whether to the file itself or to its folder, though the file is well kept.
    let kept = lab.dir.join("kept");
    fs::create_dir(&kept).unwrap();
    fs::copy(lab.dir.join("images/vmlinux-6.18.65"), kept.join("vmlinux")).unwrap();
    fs::set_permissions(&kept, fs::Permissions::from_mode(0o755)).unwrap();
    symlink("../kept/vmlinux", other.join("file")).unwrap();
    symlink(&kept, other.join("folder")).unwrap();
    symlink("other/folder", lab.dir.join("way")).unwrap();
    for by in ["other/file", "other/folder/vmlinux", "way/vmlinux"] {
        for (mode, taken) in [(0o755, true), (0o775, false), (0o1777, false)] {
            fs::set_permissions(&other, fs::Permissions::from_mode(mode)).unwrap();
            let answer = to(&lab.dir.join(by));
            assert_eq!(answer.status.success(), taken, "{by} with mode {mode:o}");
            let why = String::from_utf8_lossy(&answer.stderr);
            let fix = if mode == 0o1777 {
                says_to_move(&why, &other)
            } else {
                says_how_to_fix(&why, &other)
            };
            assert!(taken || fix, "{by}: {why}");
        }
    }
    // Anyone may add a link to /tmp, though only its owner may replace it.
    // A sandbox's own /tmp may be private.
    if fs::metadata("/tmp").unwrap().mode() & 0o1002 == 0o1002 {
        let shared = PathBuf::from(format!("/tmp/afh-link-{}", std::process::id()));
        let _ = fs::remove_file(&shared);
        symlink(kept.join("vmlinux"), &shared).unwrap();
        let answer = to(&shared);
        fs::remove_file(&shared).unwrap();
        let why = String::from_utf8_lossy(&answer.stderr);
        assert!(says_to_move(&why, Path::new("/tmp")), "{why}");
    }
    to(Path::new("vmlinux"));
    assert!(!key("vmlinux").status.success(), "a link to itself ends");
}

#[test]
fn folders_another_user_may_write_are_refused() {
    let lab = Lab::user();
    assert!(lab.helper(&["list", "acme"]).status.success());
    for folder in ["jails", "store", "images", ""] {
        let path = lab.dir.join(folder);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).expect("open it");
        let output = lab.helper(&["list", "acme"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{folder:?} open to others is refused"
        );
        let why = String::from_utf8_lossy(&output.stderr);
        let path = Path::new(path.to_str().unwrap().trim_end_matches('/'));
        assert!(says_how_to_fix(&why, path), "{why}");
        // Only root's own shared folder may be above them.
        fs::set_permissions(path, fs::Permissions::from_mode(0o1777)).expect("share it");
        let output = lab.helper(&["list", "acme"]);
        let why = String::from_utf8_lossy(&output.stderr);
        assert!(says_to_move(&why, path), "{why}");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("close it");
    }
    assert!(lab.helper(&["list", "acme"]).status.success());
}

#[test]
fn a_jail_is_made_closed_to_others_whatever_the_umask() {
    let lab = Lab::new();
    let (root, _lock) = new_jail(&lab.settings(), "acme", "acme-0-7").expect("jail");
    assert_eq!(mode(&root), 0o750);
    assert_eq!(mode(root.parent().expect("jail")), 0o750);
    assert!(
        new_jail(&lab.settings(), "acme", "acme-0-7").is_err(),
        "never one that exists"
    );
    let link = lab.dir.join("jails/firecracker/acme-0-8");
    std::os::unix::fs::symlink(lab.dir.join("nowhere"), &link).expect("link");
    assert!(
        new_jail(&lab.settings(), "acme", "acme-0-8").is_err(),
        "never over a dangling link"
    );
}

#[test]
fn firecrackers_output_goes_to_no_file() {
    let lab = Lab::new();
    let jailer = lab.dir.join("bin/jailer");
    write_stub(
        &jailer,
        &format!(
            "#!/bin/sh\none=$(readlink /proc/$$/fd/1)\ntwo=$(readlink /proc/$$/fd/2)\necho \"$one\" > {out}/out1\necho \"$two\" > {out}/out2\n\
             head -c 1000000 /dev/zero\nhead -c 1000000 /dev/zero >&2\n",
            out = lab.dir.display()
        ),
    );
    fs::set_permissions(&jailer, fs::Permissions::from_mode(0o755)).expect("mode");
    let (root, _lock) = new_jail(&lab.settings(), "acme", "acme-0-9").expect("jail");
    run_jailer(jailer_command(&lab.settings(), "acme-0-9", 200_009).expect("command"))
        .expect("the fake jailer ran");
    assert_eq!(
        fs::read_to_string(lab.dir.join("out1"))
            .expect("out1")
            .trim(),
        "/dev/null"
    );
    let errors = fs::read_to_string(lab.dir.join("out2")).expect("out2");
    assert!(
        errors.starts_with("pipe:"),
        "the jailer's own errors go to the helper's capped read: {errors}"
    );
    let command = jailer_command(&lab.settings(), "acme-0-9", 200_009).expect("command");
    let args: Vec<String> = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    assert!(
        args.contains(&"--daemonize".to_string()),
        "Firecracker's own stdio is /dev/null: {args:?}"
    );
    let log = args
        .iter()
        .position(|arg| arg == "--log-path")
        .expect("a log path");
    assert_eq!(args[log + 1], format!("/{FIRECRACKER_LOG}"));
    assert!(
        root.join(FIRECRACKER_LOG).exists(),
        "the log FIFO is in the jail"
    );
    let jail = root.parent().expect("jail");
    let files: Vec<String> = fs::read_dir(jail)
        .expect("jail")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        files.len(),
        2,
        "the jail holds its root and its mark only: {files:?}"
    );
}

#[test]
fn the_pools_rules_drop_what_a_tap_was_not_given() {
    let subnet = Subnet::parse("10.217.0.0/24").expect("subnet");
    let rules = nft_rules("acme", &subnet);
    let tag = pool_tag("acme");
    assert!(rules.contains("hook prerouting priority -300"), "{rules}");
    assert!(rules.contains(&format!("iifname \"fc{tag}*\" meta nfproto ipv6 drop")));
    assert!(rules.contains(&format!(
        "iifname \"fc{tag}*\" ether saddr != {GUEST_MAC} drop"
    )));
    assert!(rules.contains(&format!("iifname \"fc{tag}*\" iifname . ip saddr != {{")));
    assert!(rules.contains(&format!("\"fc{tag}0000\" . 10.217.0.2,")));
    assert!(rules.contains(&format!("\"fc{tag}003f\" . 10.217.0.254 }}")));
    assert!(
        !rules.contains(&format!("\"fc{tag}0040\"")),
        "only the subnet's slots"
    );
    // Where an unprivileged network namespace is allowed, nftables itself checks the rules.
    let namespaces = std::process::Command::new("unshare")
        .args(["-rn", "true"])
        .status()
        .is_ok_and(|status| status.success());
    if namespaces {
        use std::io::Write as _;
        let mut nft = std::process::Command::new("unshare")
            .args(["-rn", "nft", "-c", "-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("nft");
        // Without nft this write may fail too. What stderr says tells why, so that is what the test reports.
        let written = nft.stdin.take().expect("stdin").write_all(rules.as_bytes());
        let output = nft.wait_with_output().expect("nft");
        assert!(
            output.status.success(),
            "nft -c: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        written.expect("rules");
    }
}

fn inputs() -> KeyInputs {
    KeyInputs {
        firecracker: "/usr/local/bin/firecracker:3600000:1".to_string(),
        kernel: "/srv/fc/images/vmlinux:27000000:2".to_string(),
        rootfs: "/srv/fc/images/root.ext4:77000000000:3".to_string(),
        cpus: 2,
        mib: 4096,
        host_kernel: "6.18.65-arca".to_string(),
        cpu: "vendor_id\t: AuthenticAMD\nflags\t: fpu vme".to_string(),
        boot: BOOT.to_string(),
    }
}

type Change = fn(&mut KeyInputs);

#[test]
fn a_change_to_any_key_input_makes_a_new_key() {
    let base = key_of(&inputs());
    assert_eq!(base.len(), 16);
    assert_eq!(base, key_of(&inputs()), "the same inputs, the same key");
    let changes: [(&str, Change); 8] = [
        ("firecracker", |inputs| inputs.firecracker.push('9')),
        ("kernel", |inputs| inputs.kernel.push('9')),
        ("rootfs", |inputs| inputs.rootfs.push('9')),
        ("cpus", |inputs| inputs.cpus = 4),
        ("mib", |inputs| inputs.mib = 8192),
        ("host kernel", |inputs| {
            inputs.host_kernel = "6.18.66-arca".to_string()
        }),
        ("cpu", |inputs| inputs.cpu.push_str(" avx512f")),
        ("boot", |inputs| {
            inputs.boot = "0000000000000000".to_string()
        }),
    ];
    for (what, change) in changes {
        let mut changed = inputs();
        change(&mut changed);
        assert_ne!(key_of(&changed), base, "a new {what} makes a new key");
    }
}

const CPUINFO: &str = "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 106\n\
model name\t: Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz\nstepping\t: 6\nmicrocode\t: 0xd0003e7\ncpu MHz\t\t: 3400.000\n\
flags\t\t: fpu vme de pse avx2\nbogomips\t: 6800.00\n\nprocessor\t: 1\nvendor_id\t: GenuineIntel\ncpu MHz\t\t: 2200.000\n\
flags\t\t: fpu vme de pse avx2\n";

#[test]
fn the_host_cpu_is_what_a_snapshot_depends_on_and_not_what_varies() {
    let cpu = host_cpu(CPUINFO);
    for line in [
        "vendor_id: GenuineIntel",
        "cpu family: 6",
        "model: 106",
        "model name: Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz",
        "stepping: 6",
        "microcode: 0xd0003e7",
        "flags: fpu vme de pse avx2",
    ] {
        assert!(cpu.contains(line), "{line:?} in {cpu:?}");
    }
    assert!(!cpu.contains("MHz") && !cpu.contains("bogomips") && !cpu.contains("processor"));
    assert_eq!(
        cpu,
        host_cpu(&CPUINFO.replace("3400.000", "1800.000")),
        "the clock does not count"
    );
}

#[test]
fn what_would_drop_forwarded_packets_is_named() {
    let chains = r#"{"nftables": [
        {"metainfo": {"version": "1.1.1"}},
        {"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "handle": 2, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
        {"chain": {"family": "ip", "table": "filter", "name": "DOCKER-USER", "handle": 9}},
        {"chain": {"family": "inet", "table": "firewalld", "name": "filter_FORWARD", "handle": 5, "type": "filter", "hook": "forward", "prio": 10, "policy": "accept"}},
        {"chain": {"family": "inet", "table": "arca_fc_1234567", "name": "forward", "type": "filter", "hook": "forward", "prio": -10, "policy": "drop"}},
        {"chain": {"family": "inet", "table": "open", "name": "forward", "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}
    ]}"#;
    let found = forward_blockers(chains, "arca_fc_1234567");
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(
        found[0].contains("ip filter") && found[0].contains("FORWARD") && found[0].contains("drop"),
        "{found:?}"
    );
    assert!(found[1].contains("firewalld"), "{found:?}");
    assert!(forward_blockers(r#"{"nftables": []}"#, "arca_fc_1234567").is_empty());
    assert!(forward_blockers("not json", "arca_fc_1234567").is_empty());
}

#[test]
fn no_two_jails_on_the_host_share_a_user_whatever_the_subnets() {
    let lab = Lab::new();
    let settings = lab.settings();
    let mut users = std::collections::BTreeSet::new();
    for index in [0, 1, 2, POOLS - 1] {
        for slot in (0..POOL_USERS).step_by(97).chain([POOL_USERS - 1]) {
            let uid = jail_uid(&settings, index, slot);
            assert!(uid >= settings.uid_base);
            assert!(
                uid < settings.uid_base + POOLS * POOL_USERS,
                "inside the range the docs give"
            );
            assert!(
                users.insert(uid),
                "pool {index} slot {slot} has a user of its own"
            );
        }
    }
    // The largest subnet's every slot fits a pool's range.
    assert_eq!(
        Subnet::parse("10.0.0.0/16").expect("subnet").slots(),
        POOL_USERS
    );
}

#[test]
fn the_jailers_own_errors_are_quoted_and_capped() {
    let lab = Lab::new();
    let jailer = lab.dir.join("bin/jailer");
    write_stub(
        &jailer,
        "#!/bin/sh\necho 'jailer: the cgroup arca-fc cannot be joined' >&2\nhead -c 1000000 /dev/zero | tr '\\0' x >&2\nexit 3\n",
    );
    fs::set_permissions(&jailer, fs::Permissions::from_mode(0o755)).expect("mode");
    new_jail(&lab.settings(), "acme", "acme-0-a").expect("jail");
    let error = run_jailer(jailer_command(&lab.settings(), "acme-0-a", 200_010).expect("command"))
        .expect_err("the jailer failed");
    assert!(
        error.contains("the cgroup arca-fc cannot be joined"),
        "{}",
        &error[..error.len().min(300)]
    );
    assert!(
        error.len() <= JAILER_ERRORS_MAX + 256,
        "capped: {} bytes",
        error.len()
    );
}

/// The marker of [`a_jailer_whose_error_reader_cannot_start_in_its_own_process`]: its parent's pid.
const READER_CHILD: &str = "ARCA_FC_HELPER_TEST_READER_CHILD";
/// What that test prints once its assertions passed.
const READER_CHILD_RAN: &str = "the reader child ran: the jailer was killed and the start failed";
/// That test's name.
const READER_CHILD_TEST: &str = "a_jailer_whose_error_reader_cannot_start_in_its_own_process";
/// Its whole argument list: that one test alone in its process, on one test thread.
const READER_CHILD_ARGS: [&str; 5] = [
    "--ignored",
    "--exact",
    READER_CHILD_TEST,
    "--test-threads=1",
    "--show-output",
];
/// Its thread stack (`RUST_MIN_STACK`), 256 MiB: the limit it sets leaves no room for it.
const READER_CHILD_STACK: &str = "268435456";

#[test]
fn a_jailer_whose_error_reader_cannot_start_is_killed_and_the_start_fails() {
    // The address-space limit is a child's alone: this test binary again, running its ignored child test only,
    // with a thread stack (`RUST_MIN_STACK`) the limit leaves no room for. This process is never limited.
    let output = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args(READER_CHILD_ARGS)
        .env(READER_CHILD, std::process::id().to_string())
        .env("RUST_MIN_STACK", READER_CHILD_STACK)
        .output()
        .expect("the child runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success()
            && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored")
            && stdout.contains(READER_CHILD_RAN),
        "{output:?}"
    );
}

/// The child of the test above: it acts only in the process that test starts, where it runs alone.
#[test]
#[ignore = "the child of a_jailer_whose_error_reader_cannot_start_is_killed_and_the_start_fails"]
fn a_jailer_whose_error_reader_cannot_start_in_its_own_process() {
    use rustix::process::{Resource, Rlimit, WaitOptions, getrlimit, setrlimit, wait};
    let parent = std::os::unix::process::parent_id().to_string();
    let refused = if std::env::var(READER_CHILD).ok() != Some(parent) {
        Some("the marker does not hold this process's parent pid")
    } else if !std::env::args_os().skip(1).eq(READER_CHILD_ARGS) {
        Some("this process's arguments are not exactly the child's own")
    } else if std::env::var("RUST_MIN_STACK").ok().as_deref() != Some(READER_CHILD_STACK) {
        Some("RUST_MIN_STACK is not the child's stack")
    } else {
        None
    };
    if let Some(why) = refused {
        println!("did nothing: {why}");
        return;
    }
    let lab = Lab::new();
    let jailer = lab.dir.join("bin/jailer");
    write_stub(&jailer, "#!/bin/sh\nexec sleep 30\n");
    fs::set_permissions(&jailer, fs::Permissions::from_mode(0o755)).expect("mode");
    new_jail(&lab.settings(), "acme", "acme-0-r").expect("jail");
    let command = jailer_command(&lab.settings(), "acme-0-r", 200_011).expect("command");
    // Room for the jailer's spawn, none for the reader's stack, and never more than the limit this process has.
    let status = fs::read_to_string("/proc/self/status").expect("status");
    let size: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .and_then(|kb| kb.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmSize");
    let inherited = getrlimit(Resource::As);
    let current = [
        Some((size << 10) + (32 << 20)),
        inherited.current,
        inherited.maximum,
    ]
    .into_iter()
    .flatten()
    .min();
    setrlimit(
        Resource::As,
        Rlimit {
            current,
            maximum: inherited.maximum,
        },
    )
    .expect("limit");
    let started = run_jailer(command);
    // The jailer is collected before any assertion: reaped by the helper already, or this process's one child.
    let first = wait(WaitOptions::empty());
    let second = matches!(first, Ok(Some(_))).then(|| wait(WaitOptions::empty()));
    let error = started.expect_err("the reader cannot start");
    assert!(
        error.starts_with("the jailer's error reader: "),
        "{error} (the address-space limit inherited: {inherited:?})"
    );
    // The jailer was killed: gone already, or ended by SIGKILL and then no child is left.
    match first {
        Err(rustix::io::Errno::CHILD) => {}
        Ok(Some((_, status))) => {
            assert_eq!(status.terminating_signal(), Some(9), "{status:?}");
            assert_eq!(
                second.and_then(|second| second.err()),
                Some(rustix::io::Errno::CHILD)
            );
        }
        other => panic!("{other:?}"),
    }
    println!("{READER_CHILD_RAN}");
}

#[test]
fn the_reader_child_does_nothing_in_a_process_started_with_other_arguments() {
    // The marker and the stack are its parent's, the arguments are not: ignored tests included, the name a filter.
    let begun = std::time::Instant::now();
    let output = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--include-ignored",
            "--test-threads=1",
            "--show-output",
            READER_CHILD_TEST,
        ])
        .env(READER_CHILD, std::process::id().to_string())
        .env("RUST_MIN_STACK", READER_CHILD_STACK)
        .output()
        .expect("the child runs");
    let took = begun.elapsed();
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Within the jailer's 10 s start timeout: it waited on no jailer.
    assert!(
        output.status.success()
            && took < std::time::Duration::from_secs(10)
            && stdout.contains("did nothing: ")
            && !stdout.contains(READER_CHILD_RAN),
        "{took:?} {output:?}"
    );
}

#[test]
fn a_jail_has_its_firecracker_log_as_a_fifo_closed_to_others() {
    use std::os::unix::fs::FileTypeExt as _;
    let lab = Lab::new();
    let (root, _lock) = new_jail(&lab.settings(), "acme", "acme-0-b").expect("jail");
    let log = fs::symlink_metadata(root.join(FIRECRACKER_LOG)).expect("the log");
    assert!(log.file_type().is_fifo(), "a FIFO, never a file that grows");
    assert_eq!(log.mode() & 0o7777, 0o640);
}

#[test]
fn the_jails_folder_itself_is_never_a_shared_sticky_one_nor_open_below() {
    let lab = Lab::user();
    let mut settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&lab.settings).expect("settings")).expect("json");
    // As /tmp is; a sandbox's own /tmp may be private.
    let shared = lab.dir.join("shared");
    fs::create_dir(&shared).expect("the shared folder");
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).expect("mode");
    settings["jails"] = serde_json::json!(shared);
    fs::write(&lab.settings, settings.to_string()).expect("settings");
    let output = lab.helper(&["list", "acme"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "a sticky folder is no jails folder"
    );
    // The real one is root's, which is enough on the way to a folder, but not for the folder itself.
    let tmp = fs::metadata("/tmp").expect("/tmp");
    if tmp.uid() == 0 && tmp.mode() & 0o1002 == 0o1002 {
        settings["jails"] = serde_json::json!("/tmp");
        fs::write(&lab.settings, settings.to_string()).expect("settings");
        let output = lab.helper(&["list", "acme"]);
        assert_eq!(output.status.code(), Some(2), "/tmp is no jails folder");
    }
    settings["jails"] = serde_json::json!(lab.dir.join("jails"));
    fs::write(&lab.settings, settings.to_string()).expect("settings");
    assert!(lab.helper(&["list", "acme"]).status.success());
    let exec = lab.dir.join("jails/firecracker");
    fs::set_permissions(&exec, fs::Permissions::from_mode(0o777)).expect("open it");
    assert_eq!(
        lab.helper(&["list", "acme"]).status.code(),
        Some(2),
        "the jailer's own folder is checked"
    );
    fs::set_permissions(&exec, fs::Permissions::from_mode(0o755)).expect("close it");
}

/// A process whose command line carries `--id <id>`, as a jailer's Firecracker's does; killed when dropped.
struct Daemon(std::process::Child);

impl Daemon {
    fn new(id: &str) -> Self {
        // It holds none of the test's output, and lives only until its stdin, a pipe whose one write end the test
        // binary holds, reads end of file: the kernel closes that end when the test binary exits, so a panicking or
        // red run, whose threads never drop it, cannot leave it behind.
        let daemon = Self(
            std::process::Command::new("sh")
                .args(["-c", "while read -r _; do :; done", "sh", "--id", id])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("a process"),
        );
        // A spawn can answer before the kernel has put the new command line in place: wait until it shows.
        let cmdline = format!("/proc/{}/cmdline", daemon.pid());
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !fs::read(&cmdline)
            .unwrap_or_default()
            .split(|byte| *byte == 0)
            .any(|word| word == id.as_bytes())
        {
            assert!(std::time::Instant::now() < until, "the process started");
            std::thread::yield_now();
        }
        daemon
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }

    fn running(&mut self) -> bool {
        self.0.try_wait().expect("wait").is_none()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Lab {
    /// A cgroup v2 hierarchy of the lab's own whose parent cgroup lists `pids` directly, as the jailer of an earlier
    /// release left a jail's Firecracker; its root. The root has its `cgroup.controllers`, as a mounted tree has.
    fn cgroups(&self, pids: &[u32]) -> PathBuf {
        let cgroups = self.dir.join("cgroup");
        fs::create_dir_all(cgroups.join(PARENT_CGROUP)).expect("cgroup");
        fs::write(cgroups.join("cgroup.controllers"), "cpu memory pids\n").expect("controllers");
        let procs: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
        fs::write(cgroups.join(PARENT_CGROUP).join("cgroup.procs"), procs).expect("procs");
        cgroups
    }
}

#[test]
fn each_jail_is_put_in_a_cgroup_of_its_own() {
    let lab = Lab::new();
    let command = jailer_command(&lab.settings(), "acme-0-9", 200_009).expect("command");
    let args: Vec<String> = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    // jailer v1.18 with cgroup v2 and no `--cgroup` writes its pid into `<parent-cgroup>/cgroup.procs` itself: the
    // parent named is the jail's own cgroup, never `arca-fc`, where every jail would share one.
    let parent = args
        .iter()
        .position(|arg| arg == "--parent-cgroup")
        .expect("a parent cgroup");
    assert_eq!(args[parent + 1], format!("{PARENT_CGROUP}/acme-0-9"));
    assert!(!args.contains(&"--cgroup".to_string()), "{args:?}");
}

/// The offset of the digit in `cgroup.events`' first line, `populated 1`.
const POPULATED_DIGIT: u64 = 10;

/// A jail's cgroup in the lab's cgroup tree, as the kernel shows one: `cgroup.procs`, `cgroup.events` and
/// `cgroup.kill` (left out when `kill` is false). In the lab the test is the kernel: see [`FakeGroup::empties`].
struct FakeGroup {
    path: PathBuf,
    events: fs::File,
    daemons: Vec<Daemon>,
}

impl FakeGroup {
    /// `arca-fc/<name>` under `cgroups`, populated by `daemons` (none in its `cgroup.procs`: what is left of a cgroup
    /// whose processes are exiting keeps it populated, and `cgroup.procs` may read empty meanwhile).
    fn new(cgroups: &Path, name: &str, daemons: Vec<Daemon>, kill: bool) -> Self {
        let path = cgroups.join(PARENT_CGROUP).join(name);
        fs::create_dir_all(&path).expect("cgroup");
        fs::write(path.join("cgroup.procs"), "").expect("procs");
        fs::write(path.join("cgroup.events"), "populated 1\nfrozen 0\n").expect("events");
        if kill {
            fs::write(path.join("cgroup.kill"), "").expect("kill");
        }
        let events = fs::OpenOptions::new()
            .write(true)
            .open(path.join("cgroup.events"))
            .expect("events");
        Self {
            path,
            events,
            daemons,
        }
    }

    /// A thread of the test plays the kernel: once `cgroup.kill` reads `1` it kills the daemons, waits `teardown` (the
    /// cgroup stays populated meanwhile), takes the interface files away so the folder can be removed as an empty
    /// cgroup's can, and only then turns `cgroup.events`, which the helper holds open, to `populated 0`. It answers
    /// whether `cgroup.kill` was written.
    fn empties(self, teardown: std::time::Duration) -> std::thread::JoinHandle<bool> {
        use std::os::unix::fs::FileExt as _;
        std::thread::spawn(move || {
            let kill = self.path.join("cgroup.kill");
            let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while fs::read_to_string(&kill).unwrap_or_default() != "1" {
                if std::time::Instant::now() > until {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            drop(self.daemons);
            std::thread::sleep(teardown);
            for file in ["cgroup.kill", "cgroup.procs", "cgroup.events"] {
                // A test's jailer may have made `cgroup.procs` a folder, so that it cannot be read.
                let file = self.path.join(file);
                if file.is_dir() {
                    fs::remove_dir(file).expect("an interface file");
                } else {
                    fs::remove_file(file).expect("an interface file");
                }
            }
            self.events
                .write_at(b"0", POPULATED_DIGIT)
                .expect("populated 0");
            true
        })
    }
}

#[test]
fn end_kills_the_jails_cgroup_and_removes_it_once_it_reads_populated_0() {
    let lab = Lab::new();
    let jail = lab.jail("acme-0-1", "acme", &["rootfs.ext4"]);
    let cgroups = lab.cgroups(&[]);
    let group = cgroups.join(PARENT_CGROUP).join("acme-0-1");
    let kernel = FakeGroup::new(&cgroups, "acme-0-1", vec![Daemon::new("acme-0-1")], true)
        .empties(std::time::Duration::from_millis(200));
    end_jail(
        &lab.settings(),
        &cgroups,
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-0-1",
    )
    .expect("ended");
    assert!(
        kernel.join().expect("the kernel"),
        "cgroup.kill was written"
    );
    assert!(!group.exists(), "the jail's cgroup is removed");
    assert!(!jail.exists(), "and then the jail");
}

#[test]
fn end_counts_a_missing_cgroup_as_ended_only_on_a_cgroup_tree_that_is_there() {
    let lab = Lab::new();
    // No tree at the cgroup root, then a bare folder where none is mounted: no `cgroup.controllers` either way.
    let bare = lab.dir.join("unmounted");
    fs::create_dir_all(bare.join(PARENT_CGROUP)).expect("a bare folder");
    for cgroups in [lab.dir.join("no-cgroup"), bare] {
        let jail = lab.jail("acme-3-1", "acme", &["rootfs.ext4"]);
        fs::write(jail.join("arca-slot"), "5").expect("slot mark");
        let error = end_jail(
            &lab.settings(),
            &cgroups,
            &lab.net(),
            &lab.ip(),
            "acme",
            "acme-3-1",
        )
        .expect_err("never success");
        assert!(
            error.contains(&cgroups.display().to_string()),
            "the cgroup root is named: {error}"
        );
        assert_eq!(
            fs::read_to_string(jail.join("arca-slot")).expect("the slot mark stays"),
            "5"
        );
        assert!(jail.join("root/rootfs.ext4").is_file(), "the jail stays");
        assert!(
            !lab.dir.join("ip.calls").exists(),
            "the tap is not touched before the cgroup is"
        );
    }
    // On a tree that is there, a jail with no cgroup of its own is already ended.
    end_jail(
        &lab.settings(),
        &lab.cgroups(&[]),
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-3-1",
    )
    .expect("ended");
    assert!(!lab.dir.join("jails/firecracker/acme-3-1").exists());
}

#[test]
fn end_fails_closed_naming_the_cgroup_that_does_not_empty() {
    let lab = Lab::new();
    let jail = lab.jail("acme-0-2", "acme", &["rootfs.ext4"]);
    let cgroups = lab.cgroups(&[]);
    // Nothing plays the kernel: the cgroup stays populated.
    let group = FakeGroup::new(&cgroups, "acme-0-2", vec![Daemon::new("acme-0-2")], true);
    let error = end_jail(
        &lab.settings(),
        &cgroups,
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-0-2",
    )
    .expect_err("never success");
    let events = group.path.join("cgroup.events");
    assert!(
        error.contains(&events.display().to_string()),
        "the path is named: {error}"
    );
    assert_eq!(
        fs::read_to_string(group.path.join("cgroup.kill")).expect("kill"),
        "1"
    );
    assert!(group.path.is_dir(), "the cgroup stays");
    assert!(
        jail.join("root/rootfs.ext4").is_file(),
        "the jail stays for the next end"
    );
}

#[test]
fn end_fails_closed_naming_a_cgroup_interface_file_that_is_missing() {
    let lab = Lab::new();
    let cgroups = lab.cgroups(&[]);
    // Even a cgroup that reads empty is killed first: one with no `cgroup.kill` cannot be.
    let jail = lab.jail("acme-0-3", "acme", &["rootfs.ext4"]);
    let group = FakeGroup::new(&cgroups, "acme-0-3", Vec::new(), false);
    fs::write(group.path.join("cgroup.events"), "populated 0\nfrozen 0\n").expect("events");
    let error = end_jail(
        &lab.settings(),
        &cgroups,
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-0-3",
    )
    .expect_err("never success");
    let kill = group.path.join("cgroup.kill");
    assert!(
        error.contains(&kill.display().to_string()),
        "the path is named: {error}"
    );
    assert!(!kill.exists(), "the helper makes no cgroup.kill of its own");
    assert!(jail.join("root/rootfs.ext4").is_file(), "the jail stays");
    // No `cgroup.events` to read.
    let jail = lab.jail("acme-0-4", "acme", &["rootfs.ext4"]);
    let group = FakeGroup::new(&cgroups, "acme-0-4", Vec::new(), true);
    fs::remove_file(group.path.join("cgroup.events")).expect("events");
    let error = end_jail(
        &lab.settings(),
        &cgroups,
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-0-4",
    )
    .expect_err("never success");
    let events = group.path.join("cgroup.events");
    assert!(
        error.contains(&events.display().to_string()),
        "the path is named: {error}"
    );
    assert!(jail.join("root/rootfs.ext4").is_file(), "the jail stays");
}

#[test]
fn end_waits_for_the_jails_lock_that_its_start_holds() {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    let lab = Lab::new();
    let jail = lab.jail("acme-0-6", "acme", &["rootfs.ext4"]);
    let cgroups = lab.cgroups(&[]);
    // A start of the same jail holds the jail folder's lock until its placement is verified.
    let held = rustix::fs::open(
        &jail,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("the jail");
    rustix::fs::flock(&held, FlockOperation::LockExclusive).expect("the lock");
    let (settings, net, ip) = (lab.settings(), lab.net(), lab.ip());
    let ender =
        std::thread::spawn(move || end_jail(&settings, &cgroups, &net, &ip, "acme", "acme-0-6"));
    // The end has run to its end or waits for the jail's lock: never a guess at how long it takes.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !ender.is_finished() && !waited_for(&jail) {
        assert!(std::time::Instant::now() < until, "the end ran or waited");
        std::thread::yield_now();
    }
    assert!(!ender.is_finished(), "end waits for the start");
    assert!(
        jail.join("root/rootfs.ext4").is_file(),
        "and touches nothing meanwhile"
    );
    rustix::fs::flock(&held, FlockOperation::Unlock).expect("unlocked");
    ender
        .join()
        .expect("end")
        .expect("ended once the start let go");
    assert!(!jail.exists(), "the jail is ended");
}

#[test]
fn a_start_whose_jailer_never_joins_the_jails_cgroup_ends_what_it_made() {
    let lab = Lab::new();
    let jailer = lab.dir.join("bin/jailer");
    let settings = lab.settings();
    let (root, _lock) = new_jail(&settings, "acme", "acme-0-7").expect("jail");
    // A jailer that exits as if it had started Firecracker, and put nothing in the jail's cgroup; its daemon wrote
    // the pid of what it started in the root, as jailer v1.18 does (`save_exec_file_pid`, env.rs).
    write_stub(
        &jailer,
        &format!(
            "#!/bin/sh\nprintf 4242 > {}\nexit 0\n",
            root.join("firecracker.pid").display()
        ),
    );
    fs::set_permissions(&jailer, fs::Permissions::from_mode(0o755)).expect("mode");
    let jail = root.parent().expect("jail").to_path_buf();
    let cgroups = lab.cgroups(&[]);
    let group = cgroups.join(PARENT_CGROUP).join("acme-0-7");
    let kernel =
        FakeGroup::new(&cgroups, "acme-0-7", Vec::new(), true).empties(std::time::Duration::ZERO);
    let error = start_jail(
        &settings,
        &cgroups,
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-0-7",
        200_007,
    )
    .expect_err("a start whose placement fails");
    assert!(
        error.contains(&group.join("cgroup.procs").display().to_string()),
        "the cgroup is named: {error}"
    );
    assert!(
        error.contains("4242"),
        "the pid the jailer wrote is in the error, for the caller's log: {error}"
    );
    assert!(
        error.contains(
            "cgroup, tap and folder are removed, not a process the jailer placed outside"
        ),
        "what was removed, and what is not covered: {error}"
    );
    assert!(
        kernel.join().expect("the kernel"),
        "the jail's cgroup was killed"
    );
    assert!(!group.exists(), "and removed");
    assert!(!jail.exists(), "and so is the jail");
}

/// Starts the lab's jail `name` with the stub jailer `script`, in which `{root}` is the jail's root and `{procs}` its
/// cgroup's `cgroup.procs`; a test thread plays the kernel when the cgroup has a `cgroup.kill` (`kill`). Answers the
/// start's error, the jail's folder, its cgroup's, and whether the cgroup was killed.
fn start_that_fails(
    lab: &Lab,
    name: &str,
    script: &str,
    kill: bool,
) -> (String, PathBuf, PathBuf, bool) {
    let settings = lab.settings();
    let (root, _lock) = new_jail(&settings, "acme", name).expect("jail");
    let jail = root.parent().expect("jail").to_path_buf();
    let cgroups = lab.cgroups(&[]);
    let fake = FakeGroup::new(&cgroups, name, Vec::new(), kill);
    let group = fake.path.clone();
    let jailer = lab.dir.join("bin/jailer");
    write_stub(
        &jailer,
        &script
            .replace("{root}", &root.display().to_string())
            .replace("{procs}", &group.join("cgroup.procs").display().to_string()),
    );
    fs::set_permissions(&jailer, fs::Permissions::from_mode(0o755)).expect("mode");
    let kernel = kill.then(|| fake.empties(std::time::Duration::ZERO));
    let error = start_jail(
        &settings,
        &cgroups,
        &lab.net(),
        &lab.ip(),
        "acme",
        name,
        200_100,
    )
    .expect_err("the start fails");
    let killed = kernel.is_some_and(|kernel| kernel.join().expect("the kernel"));
    (error, jail, group, killed)
}

#[test]
fn a_start_whose_placement_cannot_be_read_ends_what_it_made() {
    let lab = Lab::new();
    // The jailer joins, then its cgroup's `cgroup.procs` cannot be read (a folder in the lab).
    let (error, jail, group, killed) = start_that_fails(
        &lab,
        "acme-1-1",
        "#!/bin/sh\necho $$ >> {procs}\nrm {procs}\nmkdir {procs}\n",
        true,
    );
    assert!(
        error.contains(&group.join("cgroup.procs").display().to_string()),
        "the failed read is named: {error}"
    );
    assert!(killed, "the jail's cgroup was killed");
    assert!(!group.exists(), "and removed");
    assert!(!jail.exists(), "and so is the jail");
}

#[test]
fn a_start_whose_root_cannot_be_opened_ends_what_it_made() {
    let lab = Lab::new();
    // The jailer joins, and the jail's root is a link when the helper opens it.
    let (error, jail, group, killed) = start_that_fails(
        &lab,
        "acme-1-2",
        "#!/bin/sh\necho $$ >> {procs}\nmv {root} {root}.moved\nln -s {root}.moved {root}\n",
        true,
    );
    assert!(
        error.contains(&jail.join("root").display().to_string()),
        "the root is named: {error}"
    );
    assert!(killed, "the jail's cgroup was killed");
    assert!(!group.exists(), "and removed");
    assert!(!jail.exists(), "and so is the jail");
}

#[test]
fn a_start_whose_jailer_fails_ends_what_it_made() {
    let lab = Lab::new();
    let (error, jail, group, killed) = start_that_fails(
        &lab,
        "acme-1-3",
        "#!/bin/sh\necho $$ >> {procs}\necho 'jailer: failed' >&2\nexit 3\n",
        true,
    );
    assert!(
        error.contains("jailer: failed"),
        "the jailer's error: {error}"
    );
    assert!(killed, "the jail's cgroup was killed");
    assert!(!group.exists(), "and removed");
    assert!(!jail.exists(), "and so is the jail");
}

#[test]
fn a_start_ends_what_it_made_without_reading_its_pool_mark_again() {
    let lab = Lab::new();
    // The jailer joins, its jail's pool mark can no longer be read (a folder in the lab), and it fails: the start knows
    // its pool already, so its rollback kills the cgroup all the same.
    let (error, jail, group, killed) = start_that_fails(
        &lab,
        "acme-1-7",
        "#!/bin/sh\necho $$ >> {procs}\nrm {root}/../arca-pool\nmkdir {root}/../arca-pool\nexit 3\n",
        true,
    );
    assert!(error.contains("exited"), "the jailer's failure: {error}");
    assert!(killed, "the jail's cgroup was killed");
    assert!(!group.exists(), "and removed");
    assert!(!jail.exists(), "and so is the jail");
}

#[test]
fn a_start_whose_end_fails_too_names_both_failures() {
    let lab = Lab::new();
    // The placement cannot be read, and the cgroup has no `cgroup.kill` to end it by.
    let (error, jail, group, _) = start_that_fails(
        &lab,
        "acme-1-4",
        "#!/bin/sh\necho $$ >> {procs}\nrm {procs}\nmkdir {procs}\n",
        false,
    );
    assert!(
        error.contains(&group.join("cgroup.procs").display().to_string())
            && error.contains(&group.join("cgroup.kill").display().to_string()),
        "the first failure and the end's: {error}"
    );
    assert!(
        jail.join("root").is_dir(),
        "the jail stays for the next end"
    );
}

#[test]
fn a_started_jails_root_is_open_to_the_jails_group_again() {
    let lab = Lab::new();
    let settings = lab.settings();
    let (root, _lock) = new_jail(&settings, "acme", "acme-0-8").expect("jail");
    let cgroups = lab.cgroups(&[]);
    let group = FakeGroup::new(&cgroups, "acme-0-8", Vec::new(), true);
    // As jailer v1.18 leaves it (env.rs: `setup_jailed_folder` on "/" inside the chroot, mode 0700, then
    // `--daemonize`), and placed in the jail's cgroup.
    let jailer = lab.dir.join("bin/jailer");
    write_stub(
        &jailer,
        &format!(
            "#!/bin/sh\nchmod 0700 {root}\necho $$ >> {procs}\n",
            root = root.display(),
            procs = group.path.join("cgroup.procs").display()
        ),
    );
    fs::set_permissions(&jailer, fs::Permissions::from_mode(0o755)).expect("mode");
    start_jail(
        &settings,
        &cgroups,
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-0-8",
        200_008,
    )
    .expect("started");
    // The launcher, in the jails' group, reaches the API socket, the vsock socket and the log through it.
    assert_eq!(mode(&root), 0o750, "the jail's root");
}

#[test]
fn list_names_the_pools_jail_folders_only_whatever_the_parent_cgroup_holds() {
    let lab = Lab::new();
    lab.jail("acme-0-1", "acme", &[]);
    lab.jail("other-empty", "", &[]);
    lab.jail("other-invalid", "Not a pool", &[]);
    let unreadable = lab.jail("other-unreadable", "other", &[]).join("arca-pool");
    fs::write(unreadable, [0xff]).expect("mark with invalid UTF-8");
    fs::write(lab.dir.join("jails/firecracker/stray-file"), "").expect("stray file");
    // A process directly in `arca-fc` with a machine's `--id` and no folder: only a helper from before each jail had a
    // cgroup of its own left one there, and the helper does not look for it (docs/RUNNERS.md).
    let mut stray = Daemon::new("acme-0-5");
    lab.cgroups(&[stray.pid()]);
    let answer = list_jails(&lab.settings(), "acme").expect("list");
    assert!(stray.running(), "list ends nothing");
    assert_eq!(
        answer, r#"["acme-0-1"]"#,
        "the folders marked with the pool, nothing else"
    );
}

/// Whether a thread of this process, or any, waits for a `flock` on the folder `path`: `/proc/locks` lists each waiter
/// under the lock it waits for, `<n>: -> FLOCK ... <major>:<minor>:<inode> ...`.
fn waited_for(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let id = format!(
        "{:02x}:{:02x}:{}",
        rustix::fs::major(meta.dev()),
        rustix::fs::minor(meta.dev()),
        meta.ino()
    );
    fs::read_to_string("/proc/locks")
        .expect("/proc/locks")
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .any(|words| {
            words.get(1..3) == Some(&["->", "FLOCK"]) && words.get(6) == Some(&id.as_str())
        })
}

#[test]
fn a_start_holds_the_lock_of_the_jail_it_made_never_of_a_replacement() {
    use std::sync::mpsc;
    let lab = Lab::new();
    let settings = lab.settings();
    let cgroups = lab.cgroups(&[]);
    let starting = lab.dir.join("jails").join(START_LOCK);
    let jail = lab.dir.join("jails/firecracker/acme-0-c");
    let (made, made_seen) = mpsc::channel();
    let (mut ended, mut other) = (None, None);
    // Start A has made its folder and holds no lock of it yet: an end of the name runs, then start B of the same name.
    let started = new_jail_then(&settings, "acme", "acme-0-c", || {
        made.send(fs::symlink_metadata(&jail).expect("A's folder").ino())
            .expect("sent");
        ended = Some(end_jail(
            &settings,
            &cgroups,
            &lab.net(),
            &lab.ip(),
            "acme",
            "acme-0-c",
        ));
        let settings = settings.clone();
        let start = std::thread::spawn(move || {
            new_jail(&settings, "acme", "acme-0-c")
                .map(|(_, lock)| rustix::fs::fstat(&lock).expect("B's lock").st_ino)
        });
        // Start B waits for the start lock A holds: never a guess at how long it takes to get there.
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !start.is_finished() && !waited_for(&starting) {
            assert!(std::time::Instant::now() < until, "start B waits");
            std::thread::yield_now();
        }
        assert!(
            !start.is_finished(),
            "start B waits for the start lock A holds"
        );
        other = Some(start);
    });
    let made = made_seen.recv().expect("A made its folder");
    // The schedule is fixed, and so are its three outcomes.
    let early = ended
        .expect("the end ran")
        .expect_err("the early end is refused");
    assert!(
        early.contains("is not pool acme's"),
        "it finds no mark and ends nothing: {early}"
    );
    let (_, lock) = started.expect("start A succeeds");
    assert_eq!(
        rustix::fs::fstat(&lock).expect("A's lock").st_ino,
        made,
        "A holds the lock of the folder it made"
    );
    drop(lock);
    let refused = other
        .expect("start B")
        .join()
        .expect("start B ended")
        .expect_err("start B fails");
    assert!(
        refused.contains("exists already"),
        "B finds the name made: {refused}"
    );
}

#[test]
fn end_keeps_the_jail_and_its_slot_mark_while_its_tap_is_there() {
    let lab = Lab::new();
    let jail = lab.jail("acme-0-d", "acme", &["rootfs.ext4"]);
    fs::write(jail.join("arca-slot"), "3").expect("slot mark");
    let cgroups = lab.cgroups(&[]);
    // The tap is there and the delete fails: the lab's `ip` deletes nothing.
    let tap = tap_name("acme", 3);
    fs::create_dir_all(lab.net().join(&tap)).expect("the tap");
    let error = end_jail(
        &lab.settings(),
        &cgroups,
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-0-d",
    )
    .expect_err("never success");
    assert!(error.contains(&tap), "the tap is named: {error}");
    assert_eq!(
        fs::read_to_string(lab.dir.join("ip.calls")).unwrap_or_default(),
        format!("link del {tap}\n"),
        "the delete went to the lab's stub, never to the host's ip"
    );
    assert_eq!(
        fs::read_to_string(jail.join("arca-slot")).expect("the slot mark stays"),
        "3"
    );
    assert!(
        jail.join("root/rootfs.ext4").is_file(),
        "the jail stays for the next end"
    );
    // Once the host has no such tap, the next end ends the jail.
    fs::remove_dir(lab.net().join(&tap)).expect("the tap goes");
    end_jail(
        &lab.settings(),
        &cgroups,
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-0-d",
    )
    .expect("ended");
    assert!(!jail.exists());
}

#[test]
fn end_fails_naming_a_jail_folder_it_cannot_examine() {
    // As a user: a folder closed to search is closed to it, never to root.
    let lab = Lab::user();
    let jail = lab.jail("acme-0-g", "acme", &["rootfs.ext4"]);
    fs::write(jail.join("arca-slot"), "3").expect("slot mark");
    let cgroups = lab.cgroups(&[]);
    // The tap's delete succeeds and leaves the jails' folder closed to search: the jail is there and cannot be examined.
    let parent = jail.parent().expect("jails").to_path_buf();
    // The folder's mode comes back on every exit, a panic too, so the lab can be removed.
    struct Reopen(PathBuf, u32);
    impl Drop for Reopen {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
        }
    }
    let reopen = Reopen(parent.clone(), mode(&parent));
    let ip = lab.dir.join("bin/ip-closes");
    write_stub(&ip, &format!("#!/bin/sh\nchmod 0 {}\n", parent.display()));
    fs::set_permissions(&ip, fs::Permissions::from_mode(0o755)).expect("mode");
    let ended = end_jail(
        &lab.settings(),
        &cgroups,
        &lab.net(),
        &ip.display().to_string(),
        "acme",
        "acme-0-g",
    );
    drop(reopen);
    let error = ended.expect_err("never success");
    assert!(
        error.contains(&jail.display().to_string()),
        "the jail is named: {error}"
    );
    assert!(jail.join("root/rootfs.ext4").is_file(), "the jail stays");
}

#[test]
fn end_fails_naming_a_slot_mark_it_cannot_read() {
    let lab = Lab::new();
    let cgroups = lab.cgroups(&[]);
    let malformed = lab.jail("acme-0-e", "acme", &["rootfs.ext4"]);
    fs::write(malformed.join("arca-slot"), "three").expect("slot mark");
    let unreadable = lab.jail("acme-0-f", "acme", &["rootfs.ext4"]);
    fs::create_dir(unreadable.join("arca-slot")).expect("slot mark");
    // A slot no subnet a pool may have holds: a `/16`, the largest, holds `POOL_USERS`.
    let impossible = lab.jail("acme-3-2", "acme", &["rootfs.ext4"]);
    fs::write(impossible.join("arca-slot"), POOL_USERS.to_string()).expect("slot mark");
    // A start writes digits only: a sign is no slot of its.
    let signed = lab.jail("acme-3-3", "acme", &["rootfs.ext4"]);
    fs::write(signed.join("arca-slot"), "+5").expect("slot mark");
    for (name, jail) in [
        ("acme-0-e", malformed),
        ("acme-0-f", unreadable),
        ("acme-3-2", impossible),
        ("acme-3-3", signed),
    ] {
        let error = end_jail(
            &lab.settings(),
            &cgroups,
            &lab.net(),
            &lab.ip(),
            "acme",
            name,
        )
        .expect_err("never success");
        assert!(
            error.contains(&jail.join("arca-slot").display().to_string()),
            "the mark is named: {error}"
        );
        assert!(jail.join("root/rootfs.ext4").is_file(), "the jail stays");
    }
    assert!(
        !lab.dir.join("ip.calls").exists(),
        "no tap is deleted by a mark that is refused"
    );
}

#[test]
fn a_copy_is_readable_by_the_jails_user_whether_reflinked_or_copied_in_full() {
    let lab = Lab::new();
    // A root-owned kernel image closed to others: the jail's user must still read the copy in its jail.
    let image = lab.dir.join("images/vmlinux");
    fs::write(&image, "kernel").expect("image");
    fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).expect("mode");
    let copy = lab.dir.join("copy");
    let reflink = clone_file(&image, &copy, 0o644).expect("copied");
    assert_eq!(
        mode(&copy),
        0o644,
        "reflink {reflink}: the copy's mode is the helper's"
    );
    assert_eq!(fs::read_to_string(&copy).expect("copy"), "kernel");
    // A job's disk is its caller's 0600, never wider at any time.
    let disk = lab.dir.join("disk");
    clone_file(&image, &disk, 0o600).expect("copied");
    assert_eq!(mode(&disk), 0o600, "the mode its caller asked");
    assert_eq!(fs::read_to_string(&disk).expect("disk"), "kernel");
}

#[test]
fn a_copy_is_roots_alone_until_it_is_complete() {
    use std::io::Write as _;
    let lab = Lab::new();
    // A source still being written (a FIFO in the lab, which no file system reflinks): the copy fills while the test
    // holds the writer.
    let source = lab.dir.join("images/slow");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &source,
        rustix::fs::Mode::from_raw_mode(0o600),
    )
    .expect("fifo");
    let copy = lab.dir.join("copy");
    let (from, to) = (source.clone(), copy.clone());
    let cloning = std::thread::spawn(move || clone_file(&from, &to, 0o644));
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .open(&source)
        .expect("the writer");
    writer.write_all(b"half").expect("half");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while fs::metadata(&copy).map(|meta| meta.len()).unwrap_or(0) < 4 {
        assert!(std::time::Instant::now() < until, "the copy has the half");
        std::thread::yield_now();
    }
    assert_eq!(
        mode(&copy),
        0o600,
        "nobody but its owner may open a copy before it is complete"
    );
    writer.write_all(b" and the rest").expect("the rest");
    drop(writer);
    assert!(
        !cloning.join().expect("the copy").expect("copied"),
        "copied in full"
    );
    assert_eq!(mode(&copy), 0o644, "its mode once complete");
    assert_eq!(
        fs::read_to_string(&copy).expect("copy"),
        "half and the rest"
    );
}

#[test]
fn a_failed_copy_leaves_no_partial_file() {
    let lab = Lab::new();
    // A source that opens and then cannot be read (a folder): the copy fails and leaves no partial file.
    let failed = lab.dir.join("failed");
    clone_file(&lab.dir.join("images"), &failed, 0o644).expect_err("a folder is not copied");
    assert!(
        fs::symlink_metadata(&failed).is_err(),
        "no partial copy is left"
    );
}

#[test]
fn end_refuses_a_cgroup_path_that_is_not_a_folder() {
    let lab = Lab::new();
    let cgroups = lab.cgroups(&[]);
    // Another cgroup, which a link at the jail's cgroup would lead the kill to.
    let victim = FakeGroup::new(&cgroups, "victim", Vec::new(), true);
    let link = cgroups.join(PARENT_CGROUP).join("acme-1-5");
    std::os::unix::fs::symlink(&victim.path, &link).expect("link");
    let file = cgroups.join(PARENT_CGROUP).join("acme-1-6");
    fs::write(&file, "").expect("file");
    for (name, group) in [("acme-1-5", &link), ("acme-1-6", &file)] {
        let jail = lab.jail(name, "acme", &["rootfs.ext4"]);
        let error = end_jail(
            &lab.settings(),
            &cgroups,
            &lab.net(),
            &lab.ip(),
            "acme",
            name,
        )
        .expect_err("never success");
        assert!(
            error.contains(&group.display().to_string()),
            "the path is named: {error}"
        );
        assert!(jail.join("root/rootfs.ext4").is_file(), "the jail stays");
    }
    assert_eq!(
        fs::read_to_string(victim.path.join("cgroup.kill")).expect("kill"),
        "",
        "nothing written through the link"
    );
}

#[test]
fn a_start_that_fails_while_making_its_jail_removes_the_folder_it_made() {
    let lab = Lab::new();
    let settings = lab.settings();
    let exec = lab.dir.join("jails/firecracker");
    // Something is in the way of what the start makes next, as a full disk or an I/O error would fail it: the jail's
    // root, then its pool mark.
    for (name, planted) in [("acme-2-1", "root"), ("acme-2-2", "arca-pool")] {
        let jail = exec.join(name);
        let error = new_jail_then(&settings, "acme", name, || {
            fs::create_dir(jail.join(planted))
                .and_then(|()| fs::write(jail.join(planted).join("x"), ""))
                .expect("in the way");
        })
        .expect_err("the start fails");
        assert!(error.contains(planted), "the failure is named: {error}");
        assert!(
            fs::symlink_metadata(&jail).is_err(),
            "the folder it made is gone: {error}"
        );
        new_jail(&settings, "acme", name).expect("the name can be started again");
    }
}

#[test]
fn list_recovers_a_jail_interrupted_before_its_pool_mark() {
    let lab = Lab::new();
    let settings = lab.settings();
    let name = "acme-2-4";
    lab.jail("acme-2-5", "acme", &[]);
    let interrupted = std::panic::catch_unwind(|| {
        let _ = new_jail_then(&settings, "acme", name, || {
            panic!("interrupted during mkdir")
        });
    });
    assert!(interrupted.is_err());
    assert!(settings.jail(name).is_dir());
    assert!(!settings.jail(name).join("arca-pool").exists());
    assert_eq!(list_jails(&settings, "acme").unwrap(), r#"["acme-2-5"]"#);
    assert!(!settings.jail(name).exists());
    new_jail(&settings, "acme", name).expect("the recovered name can be started again");
}

#[test]
fn list_keeps_a_workspace_jail_named_by_a_stale_pool_marker() {
    let lab = Lab::new();
    let settings = lab.settings();
    let marker = lab.dir.join("jails/arca-fc-starting-jail");
    fs::write(&marker, "ws-x").unwrap();
    let jail = lab.jail("ws-x", "workspace/", &["rootfs.ext4"]);

    assert_eq!(list_jails(&settings, "ws").unwrap(), "[]");
    assert!(jail.join("root/rootfs.ext4").is_file());
    assert!(!marker.exists());
}

#[test]
fn list_recovers_a_partial_start_marker_write() {
    let lab = Lab::new();
    let settings = lab.settings();
    let temp = lab.dir.join("jails/arca-fc-starting-jail.tmp");
    fs::write(&temp, "partial").unwrap();

    assert_eq!(list_jails(&settings, "acme").unwrap(), "[]");
    assert!(!temp.exists());
    new_jail(&settings, "acme", "acme-2-6").expect("start after recovery");
}

#[test]
fn a_slot_mark_that_cannot_be_written_is_not_left_empty() {
    let lab = Lab::new();
    let jail = lab.jail("acme-2-3", "acme", &[]);
    // A write that fails once the mark is there (a full disk in the lab: the mark's name leads to /dev/full).
    let mark = jail.join("arca-slot");
    std::os::unix::fs::symlink("/dev/full", &mark).expect("a full disk");
    let error = mark_slot(&jail, 3).expect_err("the write fails");
    assert!(
        error.contains(&mark.display().to_string()),
        "the mark is named: {error}"
    );
    assert!(
        fs::symlink_metadata(&mark).is_err(),
        "no mark is left, so an end reads none and deletes no tap: {error}"
    );
    end_jail(
        &lab.settings(),
        &lab.cgroups(&[]),
        &lab.net(),
        &lab.ip(),
        "acme",
        "acme-2-3",
    )
    .expect("the next end ends the jail");
    assert!(!jail.exists());
}

#[test]
fn slot_mark_refuses_an_existing_temp_file() {
    let lab = Lab::new();
    let jail = lab.jail("acme-2-3", "acme", &[]);
    let temp = jail.join("arca-slot.tmp");
    fs::write(&temp, "existing").unwrap();

    assert!(mark_slot(&jail, 3).is_err());
    assert_eq!(fs::read_to_string(temp).unwrap(), "existing");
    assert!(!jail.join("arca-slot").exists());
}

#[test]
fn end_keeps_the_jail_when_the_device_list_itself_is_not_there() {
    let lab = Lab::new();
    let cgroups = lab.cgroups(&[]);
    // The delete fails, and the list that would say the tap is gone is missing, or is no folder: that is no answer.
    let missing = lab.dir.join("no-net");
    let file = lab.dir.join("net-file");
    fs::write(&file, "").expect("a file");
    for (name, net) in [("acme-2-4", &missing), ("acme-2-5", &file)] {
        let jail = lab.jail(name, "acme", &["rootfs.ext4"]);
        fs::write(jail.join("arca-slot"), "4").expect("slot mark");
        let error = end_jail(&lab.settings(), &cgroups, net, &lab.ip(), "acme", name)
            .expect_err("never success");
        assert!(
            error.contains(&net.display().to_string()),
            "the device list is named: {error}"
        );
        assert!(
            jail.join("arca-slot").is_file() && jail.join("root/rootfs.ext4").is_file(),
            "the jail and its mark stay"
        );
    }
}

#[test]
fn a_start_locks_a_file_only_its_owner_opens_never_the_jailers_open_folder() {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    let lab = Lab::new();
    let settings = lab.settings();
    let exec = lab.dir.join("jails/firecracker");
    // Any local user may open the jailer's 0755 folder and hold a lock on it: a start never waits for that.
    let held = rustix::fs::open(
        &exec,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("the jailer's folder");
    rustix::fs::flock(&held, FlockOperation::LockExclusive).expect("held");
    let start = std::thread::spawn(move || new_jail(&settings, "acme", "acme-2-6").map(|_| ()));
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !start.is_finished() && !waited_for(&exec) {
        assert!(std::time::Instant::now() < until, "the start ran or waited");
        std::thread::yield_now();
    }
    let waited = waited_for(&exec);
    rustix::fs::flock(&held, FlockOperation::Unlock).expect("unlocked");
    start.join().expect("the start").expect("started");
    assert!(!waited, "the start did not wait for the jailer's folder");
    let lock = lab.dir.join("jails").join(START_LOCK);
    assert_eq!(
        mode(&lock),
        0o600,
        "the start's lock file is its owner's alone"
    );
    assert_eq!(
        fs::metadata(&lock).expect("the lock file").uid(),
        rustix::process::geteuid().as_raw(),
        "made by the helper (root on a host)"
    );
}
