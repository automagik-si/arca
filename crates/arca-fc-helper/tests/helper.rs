//! The root helper itself: its pure parts (the pool's nftables rules, the snapshot key, the host CPU, what would drop
//! forwarded packets, the jail users) and the real `execute()` through the binary, on temp folders named by
//! `ARCA_FC_HELPER_SETTINGS`, for every command that runs without root: the argument refusal, `list`, `end`, `keep`,
//! `prune` and `key`, the pool mark refusals, a link planted in a jail, folders another user may write. The commands
//! that need root (a tap, nftables, the jailer under its chroot) are the lab's.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};

use arca_fc_helper::{
    FIRECRACKER_LOG, GUEST_MAC, JAILER_ERRORS_MAX, KeyInputs, POOL_USERS, POOLS, Settings, Subnet,
    forward_blockers, host_cpu, jail_uid, jailer_command, key_of, new_jail, nft_rules, pool_tag,
    run_jailer,
};

static SCRATCH: AtomicU64 = AtomicU64::new(0);
const KEY: &str = "0123456789abcdef";
const BOOT: &str = "fedcba9876543210";

/// A lab of the helper's folders under `/tmp`, closed to others, with its settings file.
struct Lab {
    dir: PathBuf,
    settings: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let dir = PathBuf::from("/tmp").join(format!(
            "afh-{}-{}",
            std::process::id(),
            SCRATCH.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        for folder in ["bin", "jails/firecracker", "store", "images"] {
            fs::create_dir_all(dir.join(folder)).expect("folder");
        }
        for folder in ["", "bin", "jails", "jails/firecracker", "store", "images"] {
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
        Self { dir, settings }
    }

    fn settings(&self) -> Settings {
        Settings::read(&self.settings).expect("settings")
    }

    fn helper(&self, args: &[&str]) -> Output {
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

    fn store(&self) -> PathBuf {
        self.dir.join("store")
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).expect("metadata").mode() & 0o7777
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
fn arguments_outside_the_command_set_are_refused_before_anything() {
    let lab = Lab::new();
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
    let lab = Lab::new();
    lab.jail("acme-0-2", "acme", &[]);
    lab.jail("acme-0-1", "acme", &[]);
    lab.jail("acme-0-3", "acme-two", &[]);
    let output = lab.helper(&["list", "acme"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(text(&output), r#"["acme-0-1","acme-0-2"]"#);
}

#[test]
fn end_refuses_a_jail_of_another_pool_and_ends_its_own() {
    let lab = Lab::new();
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
    let lab = Lab::new();
    let jail = lab.jail(
        "acme-s-1",
        "acme",
        &["rootfs.ext4", "snap.state", "snap.mem"],
    );
    let output = lab.helper(&["keep", "acme", "acme-s-1", KEY]);
    assert!(output.status.success(), "{output:?}");
    let class = lab.store().join("acme").join(KEY);
    let owner = fs::metadata(lab.store()).expect("store").uid();
    for file in ["rootfs.ext4", "snap.state", "snap.mem"] {
        let kept = class.join(file);
        assert_eq!(
            fs::read_to_string(&kept).expect("kept"),
            format!("{file} of acme-s-1")
        );
        assert_eq!(mode(&kept), 0o444, "{file}");
        assert_eq!(fs::metadata(&kept).expect("kept").uid(), owner, "{file}");
        assert!(!jail.join("root").join(file).exists());
    }
}

#[test]
fn keep_refuses_a_link_planted_in_the_jail() {
    let lab = Lab::new();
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
    let lab = Lab::new();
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
    let lab = Lab::new();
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
    let lab = Lab::new();
    fs::write(lab.dir.join("images/vmlinux"), "kernel").expect("kernel");
    fs::write(lab.dir.join("images/root.ext4"), "root").expect("root");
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
    for file in ["rootfs.ext4", "snap.state", "snap.mem"] {
        fs::write(class.join(file), file).expect("file");
    }
    assert_eq!(ask(BOOT)["present"], true);
    assert_ne!(
        ask("0000000000000000")["key"],
        key.as_str(),
        "other boot settings, another key"
    );
}

#[test]
fn folders_another_user_may_write_are_refused() {
    let lab = Lab::new();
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
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("close it");
    }
    assert!(lab.helper(&["list", "acme"]).status.success());
}

#[test]
fn a_jail_is_made_closed_to_others_whatever_the_umask() {
    let lab = Lab::new();
    let root = new_jail(&lab.settings(), "acme", "acme-0-7").expect("jail");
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
    fs::write(
        &jailer,
        format!(
            "#!/bin/sh\none=$(readlink /proc/$$/fd/1)\ntwo=$(readlink /proc/$$/fd/2)\necho \"$one\" > {out}/out1\necho \"$two\" > {out}/out2\n\
             head -c 1000000 /dev/zero\nhead -c 1000000 /dev/zero >&2\n",
            out = lab.dir.display()
        ),
    )
    .expect("jailer");
    fs::set_permissions(&jailer, fs::Permissions::from_mode(0o755)).expect("mode");
    let root = new_jail(&lab.settings(), "acme", "acme-0-9").expect("jail");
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
        nft.stdin
            .take()
            .expect("stdin")
            .write_all(rules.as_bytes())
            .expect("rules");
        let output = nft.wait_with_output().expect("nft");
        assert!(
            output.status.success(),
            "nft -c: {}",
            String::from_utf8_lossy(&output.stderr)
        );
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
    fs::write(
        &jailer,
        "#!/bin/sh\necho 'jailer: the cgroup arca-fc cannot be joined' >&2\nhead -c 1000000 /dev/zero | tr '\\0' x >&2\nexit 3\n",
    )
    .expect("jailer");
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

#[test]
fn a_jail_has_its_firecracker_log_as_a_fifo_closed_to_others() {
    use std::os::unix::fs::FileTypeExt as _;
    let lab = Lab::new();
    let root = new_jail(&lab.settings(), "acme", "acme-0-b").expect("jail");
    let log = fs::symlink_metadata(root.join(FIRECRACKER_LOG)).expect("the log");
    assert!(log.file_type().is_fifo(), "a FIFO, never a file that grows");
    assert_eq!(log.mode() & 0o7777, 0o640);
}

#[test]
fn the_jails_folder_itself_is_never_a_shared_sticky_one_nor_open_below() {
    let lab = Lab::new();
    let mut settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&lab.settings).expect("settings")).expect("json");
    settings["jails"] = serde_json::json!("/tmp");
    fs::write(&lab.settings, settings.to_string()).expect("settings");
    let output = lab.helper(&["list", "acme"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "a sticky /tmp is no jails folder"
    );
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

#[test]
fn pools_names_every_pool_a_jail_is_marked_with() {
    let lab = Lab::new();
    lab.jail("acme-0-1", "acme", &[]);
    lab.jail("acme-0-2", "acme", &[]);
    lab.jail("old-0-1", "old", &[]);
    lab.jail("odd-0-1", "../odd", &[]);
    fs::create_dir_all(lab.dir.join("jails/firecracker/unmarked/root")).expect("unmarked");
    let output = lab.helper(&["pools"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        text(&output),
        r#"["acme","old"]"#,
        "each pool once, a mark that is no pool's name left out"
    );
    assert_eq!(
        lab.helper(&["pools", "acme"]).status.code(),
        Some(2),
        "pools takes no argument"
    );
}

#[test]
fn an_inventory_that_cannot_be_read_whole_is_an_error_never_a_shorter_list() {
    let lab = Lab::new();
    // First use: no jail was ever made, so there is no jailer's folder yet.
    fs::remove_dir_all(lab.dir.join("jails/firecracker")).expect("no jailer's folder");
    for args in [vec!["list", "acme"], vec!["pools"]] {
        let output = lab.helper(&args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert_eq!(text(&output), "[]", "{args:?}: nothing to list");
    }
    let jail = lab.jail("acme-0-1", "acme", &[]);
    lab.jail("old-0-1", "old", &[]);
    let exec = lab.dir.join("jails/firecracker");
    fs::set_permissions(&exec, fs::Permissions::from_mode(0o755)).expect("made again");
    let mark = jail.join("arca-pool");
    fs::set_permissions(&mark, fs::Permissions::from_mode(0o000)).expect("close the mark");
    // Root reads any mode: a mark it cannot read is an I/O error, which this stands in for.
    if fs::read(&mark).is_err() {
        for args in [vec!["list", "acme"], vec!["list", "old"], vec!["pools"]] {
            let output = lab.helper(&args);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("acme-0-1"),
                "{args:?} names what it could not read: {output:?}"
            );
        }
    }
    fs::set_permissions(&mark, fs::Permissions::from_mode(0o644)).expect("open the mark");
    fs::set_permissions(&exec, fs::Permissions::from_mode(0o311)).expect("close the folder");
    if fs::read_dir(&exec).is_err() {
        for args in [vec!["list", "acme"], vec!["pools"]] {
            let output = lab.helper(&args);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("jails/firecracker"),
                "{args:?} names the folder it could not read: {output:?}"
            );
        }
    }
    fs::set_permissions(&exec, fs::Permissions::from_mode(0o755)).expect("open the folder");
    assert_eq!(text(&lab.helper(&["pools"])), r#"["acme","old"]"#);
}

#[test]
fn a_jail_made_under_another_firecracker_name_is_still_listed_and_ended() {
    let lab = Lab::new();
    // The run before had Firecracker under a versioned name: its jailer's folder carries that name.
    let old = lab.dir.join("jails/firecracker-v1.17.0");
    fs::create_dir_all(old.join("acme-0-1/root")).expect("an older jail");
    fs::write(old.join("acme-0-1/arca-pool"), "acme").expect("its mark");
    fs::create_dir_all(old.join("gone-0-1/root")).expect("an older jail");
    fs::write(old.join("gone-0-1/arca-pool"), "gone").expect("its mark");
    for folder in [&old, &old.join("acme-0-1"), &old.join("gone-0-1")] {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).expect("mode");
    }
    lab.jail("acme-0-2", "acme", &[]);
    fs::set_permissions(
        lab.dir.join("jails/firecracker"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("mode");
    assert_eq!(text(&lab.helper(&["pools"])), r#"["acme","gone"]"#);
    assert_eq!(
        text(&lab.helper(&["list", "acme"])),
        r#"["acme-0-1","acme-0-2"]"#
    );
    assert_eq!(text(&lab.helper(&["list", "gone"])), r#"["gone-0-1"]"#);
    let ended = lab.helper(&["end", "gone", "gone-0-1"]);
    assert!(ended.status.success(), "{ended:?}");
    assert!(!old.join("gone-0-1").exists(), "the older jail is ended");
    assert_eq!(text(&lab.helper(&["pools"])), r#"["acme"]"#);
}

#[test]
fn net_down_fails_while_the_table_stays_and_the_pool_stays_named_for_its_retry() {
    let lab = Lab::new();
    // nftables stood in for: what a delete answers and which tables a listing shows are the test's.
    let stub = lab.dir.join("nft-stub");
    fs::create_dir_all(&stub).expect("stub folder");
    fs::write(
        stub.join("nft"),
        format!(
            "#!/bin/sh\nd={}\ncase \"$*\" in\n\
             \"delete table inet \"*) cat \"$d/says\" >&2; exit \"$(cat \"$d/exit\")\" ;;\n\
             \"-j list tables\") cat \"$d/tables\" ;;\n\
             \"-f -\") cat >/dev/null ;;\n\
             \"-j list chains\") echo '{{\"nftables\": []}}' ;;\n\
             *) exit 64 ;;\nesac\n",
            stub.display()
        ),
    )
    .expect("stub");
    fs::set_permissions(stub.join("nft"), fs::Permissions::from_mode(0o755)).expect("mode");
    let nft = |exit: u8, says: &str, listed: bool| {
        let table = format!("arca_fc_{}", pool_tag("gone"));
        let tables = if listed {
            format!(
                r#"{{"nftables": [{{"metainfo": {{"json_schema_version": 1}}}}, {{"table": {{"family": "inet", "name": "{table}", "handle": 7}}}}]}}"#
            )
        } else {
            r#"{"nftables": [{"metainfo": {"json_schema_version": 1}}]}"#.to_string()
        };
        fs::write(stub.join("exit"), exit.to_string()).expect("exit");
        fs::write(stub.join("says"), says).expect("says");
        fs::write(stub.join("tables"), tables).expect("tables");
    };
    let run = |args: &[&str]| {
        let path = std::env::var("PATH").unwrap_or_default();
        std::process::Command::new(env!("CARGO_BIN_EXE_arca-fc-helper"))
            .env("ARCA_FC_HELPER_SETTINGS", &lab.settings)
            .env("PATH", format!("{}:{path}", stub.display()))
            .args(args)
            .output()
            .expect("the helper runs")
    };
    // A delete that fails while the table is still there is a failure, never a success.
    nft(
        19,
        "Error: Could not process rule: Device or resource busy",
        true,
    );
    let down = run(&["net-down", "gone"]);
    assert_eq!(down.status.code(), Some(1), "{down:?}");
    assert!(
        String::from_utf8_lossy(&down.stderr).contains("resource busy"),
        "{down:?}"
    );
    // net-up names the pool before any rule (without root it stops at IPv4 forwarding), so a pool with no jail
    // left is still named for its net-down.
    let _ = run(&["net-up", "gone", "10.217.0.0/24"]);
    assert_eq!(text(&lab.helper(&["pools"])), r#"["gone"]"#);
    assert_eq!(run(&["net-down", "gone"]).status.code(), Some(1));
    assert_eq!(
        text(&lab.helper(&["pools"])),
        r#"["gone"]"#,
        "a net-down that failed leaves the pool named, for the next start to try again"
    );
    // A table that is gone already is deleted: the pool is no longer named.
    nft(
        1,
        "Error: Could not process rule: No such file or directory",
        false,
    );
    let down = run(&["net-down", "gone"]);
    assert!(down.status.success(), "{down:?}");
    assert_eq!(text(&lab.helper(&["pools"])), "[]");
    // And a delete that works forgets the pool too.
    let _ = run(&["net-up", "gone", "10.217.0.0/24"]);
    nft(0, "", true);
    assert!(run(&["net-down", "gone"]).status.success());
    assert_eq!(text(&lab.helper(&["pools"])), "[]");
}
