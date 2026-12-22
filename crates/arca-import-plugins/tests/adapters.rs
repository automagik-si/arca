use arca_import::{self as wire, staging};
use arca_import_plugins::{Active, Adapter, Block, Exit, Runner, Ssh, System};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("arca-source-{tag}-{}", std::process::id()));
        staging::private_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
const BASE: &str = include_str!("fixtures/base.mountinfo");
const DOCKER: &str = include_str!("fixtures/docker.mountinfo");
const SNAP: &str = include_str!("fixtures/snap.mountinfo");
const SECOND_DISK: &str = include_str!("fixtures/second-disk.mountinfo");

fn probe(mounts: &str) -> String {
    machine(&format!("{BASE}{mounts}"), "")
}
fn machine(mounts: &str, pools: &str) -> String {
    format!(
        "fixture-machine\nx86_64\n2\n4096\nDebian 13\nARCA_MOUNTS\n{}\nARCA_POOLS\n{pools}ARCA_UNITS\napp.service enabled enabled\n",
        mounts.trim_end()
    )
}
/// Inspect a machine that answers with exactly this probe output.
struct Reply(String);
impl Runner for Reply {
    fn run(&self, _: &str, _: &[String]) -> io::Result<Vec<u8>> {
        Ok(self.0.clone().into_bytes())
    }
}
fn refusal(reply: String) -> String {
    let ssh: Ssh = serde_json::from_value(ssh_source()).unwrap();
    ssh.inspect(&Reply(reply)).unwrap_err().to_string()
}
fn ssh_source() -> Value {
    json!({"name":"linux","host":"fixture","identity_file":"/keys/identity","known_hosts":"/keys/hosts","expected_bytes":16<<20})
}
#[derive(Default)]
struct Mock {
    calls: RefCell<Vec<(String, Vec<String>)>>,
    mounts: String,
    /// The exit codes of the rsync passes, 0 when there are no more.
    rsync: RefCell<Vec<i32>>,
}
impl Runner for Mock {
    fn run(&self, program: &str, args: &[String]) -> io::Result<Vec<u8>> {
        self.calls
            .borrow_mut()
            .push((program.into(), args.to_vec()));
        match program {
            "ssh" => Ok(probe(&self.mounts).into_bytes()),
            "debugfs" => arca_import_plugins::System.run(program, args),
            "rsync" if !self.rsync.borrow().is_empty() => match self.rsync.borrow_mut().remove(0) {
                0 => Ok(vec![]),
                code => Err(io::Error::other(Exit(code))),
            },
            "rsync" | "mkfs.ext4" => Ok(vec![]),
            "rbd" if args[0] == "info" => Ok(br#"{"size":8388608,"id":"fixture"}"#.to_vec()),
            "rbd" if args[0] == "snap" => Ok(br#"[{"name":"fenced","id":7}]"#.to_vec()),
            "qemu-img" | "rbd" => {
                File::create(args.last().unwrap())?.set_len(8 << 20)?;
                Ok(vec![])
            }
            _ => panic!("unexpected program"),
        }
    }
}
#[test]
fn ssh_probes_then_copies_twice_and_reuses_the_snapshot() {
    let dir = Scratch::new("ssh");
    let runner = Mock::default();
    let ssh: Ssh = serde_json::from_value(ssh_source()).unwrap();
    let i = ssh.inspect(&runner).unwrap();
    assert_eq!(i.os, "Debian 13");
    assert_eq!(i.services, ["app.service"]);
    assert_eq!(i.mounts[..2], ["/", "/proc"]);
    assert_eq!(i.warnings.len(), 2);
    let first = ssh.materialize(&runner, &dir.0, false).unwrap();
    assert_eq!(first, ssh.materialize(&runner, &dir.0, false).unwrap());
    assert_eq!(fs::metadata(first).unwrap().len(), 16 << 20);
    let calls = runner.calls.borrow();
    assert_eq!(
        calls.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        ["ssh", "rsync", "rsync", "mkfs.ext4"]
    );
    assert_eq!(calls[1], calls[2]);
    let args = &calls[1].1;
    for flag in [
        "-aHAXSx",
        "--numeric-ids",
        "--exclude=/proc/***",
        "--exclude=/sys/***",
        "--exclude=/dev/***",
        "--exclude=/run/***",
        "--exclude=/tmp/***",
    ] {
        assert!(args.iter().any(|a| a == flag));
    }
    assert!(
        calls[0]
            .1
            .iter()
            .any(|a| a == "-oStrictHostKeyChecking=yes")
    );
}
fn inspect(mounts: &str) -> io::Result<arca_import::Inventory> {
    let ssh: Ssh = serde_json::from_value(ssh_source()).unwrap();
    ssh.inspect(&Mock {
        mounts: mounts.into(),
        ..Mock::default()
    })
}
#[test]
fn ssh_accepts_docker_and_snap_mounts_whose_data_the_root_copy_has() {
    for mounts in [DOCKER, SNAP, &format!("{DOCKER}{SNAP}")] {
        let i = inspect(mounts).unwrap();
        assert_eq!(i.mounts.len(), format!("{BASE}{mounts}").lines().count());
    }
}
#[test]
fn ssh_names_every_filesystem_the_root_copy_would_miss() {
    // Each line adds one mount to a machine that runs Docker and has snaps.
    for (line, named) in [
        (SECOND_DISK.trim_end(), "/srv/my data (ext4)"),
        ("61 22 253:2 / /home rw - xfs /dev/vda2 rw", "/home (xfs)"),
        (
            "61 22 253:16 /www /var/www rw - ext4 /dev/vdb1 rw",
            "/var/www (ext4)",
        ),
        (
            "61 22 0:60 / /mnt/share rw - nfs4 storage:/share rw,vers=4.2",
            "/mnt/share (nfs4)",
        ),
        (
            "61 22 0:61 / /mnt/bucket rw - fuse.s3fs s3fs rw",
            "/mnt/bucket (fuse.s3fs)",
        ),
        (
            "61 22 253:16 / /var/lib/docker rw - ext4 /dev/vdb1 rw",
            "/var/lib/docker (ext4)",
        ),
        (
            "61 22 253:16 / /var/lib/docker/volumes/db/_data rw - ext4 /dev/vdb1 rw",
            "/var/lib/docker/volumes/db/_data (ext4)",
        ),
        (
            "61 22 0:72 / /srv/ram rw - ramfs none rw",
            "/srv/ram (ramfs)",
        ),
        // A read-only data image, on a disk of its own or in a file.
        (
            "61 22 253:16 / /srv/archive ro - squashfs /dev/vdb1 ro",
            "/srv/archive (squashfs)",
        ),
        (
            "61 22 7:9 / /srv/image ro - squashfs /dev/loop9 ro",
            "/srv/image (squashfs)",
        ),
        (
            "61 22 7:9 / /snapshots ro - squashfs /dev/loop9 ro",
            "/snapshots (squashfs)",
        ),
        (
            "61 22 253:16 / /snap/archive/1 ro - squashfs /dev/vdb1 ro",
            "/snap/archive/1 (squashfs)",
        ),
        // Overlays that write, or read, where the copy does not look.
        (
            "61 22 0:62 / /srv/app rw - overlay overlay rw,lowerdir=/usr/share/app,upperdir=/run/disk/up,workdir=/run/disk/work",
            "/srv/app (overlay)",
        ),
        (
            "61 22 0:62 / /srv/app rw - overlay overlay rw,lowerdir=/tmp/app,upperdir=/srv/up,workdir=/srv/work",
            "/srv/app (overlay)",
        ),
        (
            "61 22 0:62 / /srv/app rw - overlay overlay rw,lowerdir=low,upperdir=up,workdir=work",
            "/srv/app (overlay)",
        ),
        (
            "61 22 0:62 / /srv/app rw - overlay overlay rw,lowerdir=low,upperdir=/srv/app-data/fs,workdir=/srv/work",
            "/srv/app (overlay)",
        ),
        (
            "61 22 0:62 / /srv/app rw - overlay overlay rw,lowerdir=/srv/low,upperdir=/srv/../run/up,workdir=/srv/work",
            "/srv/app (overlay)",
        ),
    ] {
        let err = inspect(&format!("{DOCKER}{SNAP}{line}\n")).unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains(&format!("not copy: {named}")),
            "{line}: {text}"
        );
    }
    // Docker's folder is on the second disk: the disk is named before the container layers.
    let on_disk = DOCKER.replace("/var/lib/docker", "/srv/my\\040data/docker");
    let text = inspect(&format!("{SECOND_DISK}{on_disk}"))
        .unwrap_err()
        .to_string();
    assert!(text.contains("not copy: /srv/my data (ext4)"), "{text}");
}
#[test]
fn ssh_refuses_a_btrfs_root_whose_nested_subvolumes_no_mount_shows() {
    // Docker's btrfs driver makes a subvolume per layer. rsync -x skips each one.
    let text = refusal(machine(
        "22 1 0:30 /@ / rw - btrfs /dev/vda1 rw,subvol=/@\n23 22 0:30 /@home /home rw - btrfs /dev/vda1 rw,subvol=/@home",
        "",
    ));
    assert!(text.contains("not copy: / (btrfs"), "{text}");
    assert!(text.contains("/home (btrfs)"), "{text}");
}
#[test]
fn ssh_refuses_a_probe_without_a_root() {
    let text = refusal(machine("23 22 0:21 / /proc rw - proc proc rw", ""));
    assert_eq!(text, "SSH source lists no root filesystem");
}
#[test]
fn ssh_judges_mounts_in_the_folders_the_copy_leaves_out() {
    for line in [
        "61 28 0:70 / /run/user/1000 rw - tmpfs tmpfs rw",
        "61 28 0:71 / /run/user/1000/gvfs rw - fuse.gvfsd-fuse gvfsd-fuse rw",
        "61 28 0:72 / /run/credentials/x ro - ramfs none ro",
        "61 28 0:73 / /run/rpc_pipefs rw - rpc_pipefs sunrpc rw",
        "61 26 0:74 / /dev/hugepages rw - hugetlbfs hugetlbfs rw",
        "61 26 0:75 / /dev/mqueue rw - mqueue mqueue rw",
        "61 22 253:16 / /tmp rw - ext4 /dev/vdb1 rw",
        "61 22 253:16 / /boot rw - ext4 /dev/vda16 rw",
        "61 23 0:76 / /proc/cpuinfo rw - fuse.lxcfs lxcfs rw",
        "61 28 0:77 / /run/containerd/io.containerd.runtime.v2.task/k8s.io/a/rootfs rw - overlay overlay rw,lowerdir=/var/lib/containerd/s/1/fs,upperdir=/var/lib/containerd/s/2/fs,workdir=/var/lib/containerd/s/2/work",
    ] {
        inspect(line).unwrap_or_else(|e| panic!("{line}: {e}"));
    }
    for (line, named) in [
        (
            "61 28 253:16 / /run/media/data rw - ext4 /dev/vdb1 rw",
            "/run/media/data (ext4)",
        ),
        (
            "61 28 0:60 / /run/share rw - nfs4 storage:/share rw",
            "/run/share (nfs4)",
        ),
        (
            "61 28 0:61 / /run/bucket rw - fuse.s3fs s3fs rw",
            "/run/bucket (fuse.s3fs)",
        ),
        (
            "61 28 253:16 / /run/user/1000/usb rw - fuseblk /dev/vdb1 rw",
            "/run/user/1000/usb (fuseblk)",
        ),
        (
            "61 22 253:16 / /tmp/data rw - xfs /dev/vdb1 rw",
            "/tmp/data (xfs)",
        ),
        (
            "61 26 253:16 / /dev/data rw - ext4 /dev/vdb1 rw",
            "/dev/data (ext4)",
        ),
        (
            "61 22 253:16 / /boot/data rw - ext4 /dev/vdb1 rw",
            "/boot/data (ext4)",
        ),
        // A root folder shown as /run is left out all the same.
        (
            "61 22 253:1 /srv/run /run rw - ext4 /dev/vda1 rw",
            "/run (ext4)",
        ),
    ] {
        let text = inspect(line).unwrap_err().to_string();
        assert!(
            text.contains(&format!("not copy: {named}")),
            "{line}: {text}"
        );
    }
}
#[test]
fn ssh_refuses_snaps_that_keep_mounts_in_a_namespace_of_their_own() {
    for (line, named) in [
        (
            "61 22 0:80 / /var/snap/lxd/common/ns rw - tmpfs tmpfs rw,size=1024k",
            "/var/snap/lxd/common/ns (",
        ),
        (
            "61 28 0:4 mnt:[4026532202] /run/snapd/ns/docker.mnt rw - nsfs nsfs rw",
            "/run/snapd/ns/docker.mnt (",
        ),
    ] {
        let text = inspect(&format!("{SNAP}{line}")).unwrap_err().to_string();
        assert!(
            text.contains(&format!("not copy: {named}")),
            "{line}: {text}"
        );
    }
    // Its pools are known by their folders, also when LXD does not run.
    let text = refusal(machine(&format!("{BASE}{SNAP}"), "default\nfast\n"));
    for pool in ["default", "fast"] {
        assert!(
            text.contains(&format!(
                "/var/snap/lxd/common/lxd/storage-pools/{pool} (LXD pool)"
            )),
            "{text}"
        );
    }
}
#[test]
fn ssh_plan_changes_with_the_data_mounts_and_not_with_container_mounts() {
    let print = |mounts: &str| inspect(mounts).unwrap().source_fingerprint;
    let running = print(&format!("{DOCKER}{SNAP}"));
    // The owner plans while Docker runs, stops it, and applies the same plan.
    assert_eq!(running, print(SNAP));
    assert_eq!(running, print(""));
    let tmp = print("61 22 253:16 / /tmp rw - ext4 /dev/vdb1 rw");
    assert_ne!(running, tmp);
    assert_ne!(tmp, print("61 22 253:16 / /boot rw - ext4 /dev/vdb1 rw"));
}
#[test]
fn ssh_follows_overlay_folders_and_binds_through_other_mounts() {
    let overlay =
        |options: &str| format!("70 22 0:90 / /srv/app rw - overlay overlay rw,{options}\n");
    let separate = "lowerdir+=/srv/low,datadir+=/srv/data,upperdir=/srv/up,workdir=/srv/work";
    inspect(&overlay(separate)).unwrap();
    inspect(&overlay("lowerdir=/srv/one:/srv/two")).unwrap();
    // A bind of a root folder is read through, so its folders count as copied.
    let bind = "61 22 253:1 /real /srv rw - ext4 /dev/vda1 rw\n";
    inspect(&format!("{bind}{}", overlay(separate))).unwrap();
    for (mounts, named) in [
        // One layer in a place that is left out.
        (overlay(&separate.replace("/srv/low", "/run/low")), "/srv/app (overlay)"),
        (overlay(&separate.replace("/srv/data", "/run/data")), "/srv/app (overlay)"),
        (overlay("upperdir=/srv/up,workdir=/srv/work"), "/srv/app (overlay)"),
        // tmpfs hides the root folder that the options name.
        (
            format!("61 22 0:91 / /srv/up rw - tmpfs tmpfs rw\n{}", overlay(separate)),
            "/srv/app (overlay)",
        ),
        // The later of two mounts on one folder is the visible one.
        (
            format!("{bind}62 61 0:91 / /srv rw - tmpfs tmpfs rw\n{}", overlay(separate)),
            "/srv/app (overlay)",
        ),
        // rsync -x does not enter the tmpfs, so it does not reach a root bind below it.
        (
            "61 22 0:91 / /mnt rw - tmpfs tmpfs rw\n62 61 253:1 /real /mnt/real rw - ext4 /dev/vda1 rw\n".into(),
            "/mnt/real (ext4)",
        ),
    ] {
        let text = inspect(&mounts).unwrap_err().to_string();
        assert!(text.contains(named), "{mounts}: {text}");
    }
}
fn ssh() -> Ssh {
    serde_json::from_value(ssh_source()).unwrap()
}
fn script(path: &Path, text: &str) {
    fs::write(path, format!("#!/bin/sh\n{text}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
/// More signs of progress than a copy of an empty folder gives by itself.
const ENOUGH: u32 = 20;
/// Runs the plugin's own rsync command against a folder on this machine.
struct Local {
    source: PathBuf,
    shell: PathBuf,
    passes: RefCell<Vec<Vec<String>>>,
    /// This pass ends as if the connection was lost.
    lost: usize,
    beats: Cell<u32>,
}
impl Local {
    /// Programs in `bin` replace those of the source.
    fn new(scratch: &Scratch, lost: usize) -> Self {
        let shell = scratch.0.join("ssh");
        let bin = scratch.0.join("bin");
        // Like ssh, it hands one line of text to a shell. The name matters: what runs below ssh
        // is the source, and none of its work is seen from here.
        script(
            &shell,
            &format!(
                "shift\nPATH='{}':$PATH sh -c \"$*\"\nexit $?",
                bin.display()
            ),
        );
        Self {
            source: scratch.0.join("source"),
            shell,
            passes: RefCell::default(),
            lost,
            beats: Cell::new(0),
        }
    }
}
impl Runner for Local {
    fn run(&self, program: &str, args: &[String]) -> io::Result<Vec<u8>> {
        match program {
            "ssh" => Ok(probe("").into_bytes()),
            "rsync" => {
                self.passes.borrow_mut().push(args.to_vec());
                if self.passes.borrow().len() == self.lost {
                    return Err(io::Error::other(Exit(12)));
                }
                let mut args = args.to_vec();
                for arg in &mut args {
                    if arg.starts_with("ssh ") {
                        *arg = self.shell.display().to_string();
                    } else if arg == "fixture:/" {
                        *arg = format!("fixture:{}/", self.source.display());
                    }
                }
                Active::new(Duration::from_millis(100), || {
                    self.beats.set(self.beats.get() + 1);
                    if self.beats.get() == ENOUGH {
                        File::create(self.shell.with_file_name("enough")).unwrap();
                    }
                })
                .run(program, &args)
            }
            _ => System.run(program, args),
        }
    }
}
#[test]
fn ssh_brings_the_files_of_a_lost_copy_up_to_date() {
    let scratch = Scratch::new("kept");
    let source = scratch.0.join("source");
    let work = scratch.0.join("work");
    fs::create_dir_all(source.join("folder")).unwrap();
    fs::create_dir(source.join("run")).unwrap();
    fs::create_dir(&work).unwrap();
    for (name, text) in [
        ("deleted", "old"),
        ("same-size", "old"),
        ("file", "old"),
        ("folder/inner", "old"),
        ("unchanged", "good"),
    ] {
        fs::write(source.join(name), text).unwrap();
    }
    let first = Local::new(&scratch, 2);
    ssh().materialize(&first, &work, false).unwrap_err();
    let tree = work.join("tree");
    assert_eq!(fs::read_to_string(tree.join("same-size")).unwrap(), "old");
    assert!(tree.join("deleted").exists() && !work.join("linux.ext4").exists());

    fs::remove_file(source.join("deleted")).unwrap();
    let time = fs::metadata(source.join("same-size"))
        .unwrap()
        .modified()
        .unwrap();
    fs::write(source.join("same-size"), "new").unwrap();
    File::options()
        .write(true)
        .open(source.join("same-size"))
        .unwrap()
        .set_modified(time)
        .unwrap();
    fs::remove_file(source.join("file")).unwrap();
    fs::create_dir(source.join("file")).unwrap();
    fs::write(source.join("file/inner"), "new").unwrap();
    fs::remove_dir_all(source.join("folder")).unwrap();
    fs::write(source.join("folder"), "new").unwrap();
    // What a killed rsync leaves behind.
    fs::write(tree.join(".unchanged.Ab12Cd"), "part").unwrap();

    let second = Local::new(&scratch, 0);
    let image = ssh().materialize(&second, &work, false).unwrap();
    let ls = |folder: &str| {
        let out = System
            .run(
                "debugfs",
                &[
                    "-R".into(),
                    format!("ls -p {folder}"),
                    image.display().to_string(),
                ],
            )
            .unwrap();
        let out = String::from_utf8(out).unwrap();
        let mut names: Vec<_> = out
            .lines()
            .filter_map(|line| line.split('/').nth(5))
            .filter(|name| ![".", "..", "lost+found"].contains(name))
            .map(str::to_owned)
            .collect();
        names.sort();
        names.join(" ")
    };
    assert_eq!(
        ls("/"),
        "dev file folder proc run same-size sys tmp unchanged"
    );
    assert_eq!(ls("/file"), "inner");
    for (name, text) in [
        ("same-size", "new"),
        ("file/inner", "new"),
        ("folder", "new"),
        ("unchanged", "good"),
    ] {
        let cat = System
            .run(
                "debugfs",
                &[
                    "-R".into(),
                    format!("cat /{name}"),
                    image.display().to_string(),
                ],
            )
            .unwrap();
        assert_eq!(String::from_utf8(cat).unwrap(), text, "{name}");
    }
    // Only a copy that starts from older files pays for reading everything again.
    let checksum = |runner: &Local| {
        let passes = runner.passes.borrow();
        passes
            .iter()
            .map(|args| args.iter().any(|a| a == "--checksum"))
            .collect::<Vec<_>>()
    };
    assert_eq!(checksum(&first), [false, false]);
    assert_eq!(checksum(&second), [false, true]);
}
#[test]
fn ssh_drops_old_files_that_a_new_mount_hides() {
    // rsync -x sends the directory below a mount as empty and keeps what the receiver has in it.
    let mount = "61 22 0:91 / /srv/cache rw - tmpfs tmpfs rw";
    for (mounts, old, stays) in [
        (mount, "srv/cache/old", false),
        (mount, "srv/other/old", true),
        ("", "srv/cache/old", true),
        // The copy enters this one, so rsync --delete handles it.
        (
            "61 22 253:1 /real /srv/cache rw - ext4 /dev/vda1 rw",
            "srv/cache/old",
            true,
        ),
    ] {
        let work = Scratch::new("hidden");
        let old = work.0.join("tree").join(old);
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        fs::write(&old, "old").unwrap();
        let runner = Mock {
            mounts: mounts.into(),
            ..Mock::default()
        };
        ssh().materialize(&runner, &work.0, false).unwrap();
        assert_eq!(old.exists(), stays, "{mounts}");
    }
    // A link of the guest is not followed to a folder of this machine.
    let work = Scratch::new("link");
    let outside = work.0.join("outside");
    fs::create_dir_all(outside.join("cache")).unwrap();
    fs::write(outside.join("cache/mine"), "mine").unwrap();
    fs::create_dir(work.0.join("tree")).unwrap();
    std::os::unix::fs::symlink(&outside, work.0.join("tree/srv")).unwrap();
    let runner = Mock {
        mounts: mount.into(),
        ..Mock::default()
    };
    ssh().materialize(&runner, &work.0, false).unwrap();
    assert!(outside.join("cache/mine").exists() && work.0.join("tree/srv").is_symlink());
}
#[test]
fn ssh_accepts_vanished_files_in_a_rehearsal_only() {
    for (codes, rehearsal, accepted, warned) in [
        (vec![24, 0], true, true, false),
        (vec![0, 24], true, true, true),
        (vec![24, 24], true, true, true),
        (vec![24, 0], false, false, false),
        (vec![0, 24], false, false, false),
        (vec![0, 23], true, false, false),
        (vec![23, 0], true, false, false),
    ] {
        let work = Scratch::new("vanished");
        let runner = Mock {
            rsync: RefCell::new(codes.clone()),
            ..Mock::default()
        };
        let result = ssh().materialize(&runner, &work.0, rehearsal);
        assert_eq!(result.is_ok(), accepted, "{codes:?} {rehearsal}");
        assert_eq!(work.0.join("linux.ext4").exists(), accepted);
        assert_eq!(work.0.join(wire::VANISHED).exists(), warned, "{codes:?}");
        if let Err(e) = result
            && !rehearsal
        {
            let text = e.to_string();
            assert!(
                text.contains("still writes") && text.contains("stop it"),
                "{text}"
            );
        }
    }
}
#[test]
fn ssh_does_not_share_its_files_with_a_copy_that_still_runs() {
    let work = Scratch::new("locked");
    let tree = work.0.join("tree");
    fs::create_dir(&tree).unwrap();
    // The image that the other copy finishes meanwhile is not taken either.
    fs::write(work.0.join("linux.ext4"), "old").unwrap();
    let lock = File::open(&tree).unwrap();
    lock.try_lock().unwrap();
    // A child that outlives its command keeps the lock.
    Active::new(Duration::from_secs(30), || {})
        .run_locked(
            &lock,
            "sh",
            &["-c".into(), "exec 3<&0; sleep 15 <&3 >/dev/null &".into()],
        )
        .unwrap();
    drop(lock);
    let err = ssh()
        .materialize(&Mock::default(), &work.0, false)
        .unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("earlier copy") && text.contains("5 minutes") && text.contains("again"),
        "{text}"
    );
}
#[test]
fn ssh_waits_for_an_earlier_copy_that_ends_soon() {
    let work = Scratch::new("ends");
    let tree = work.0.join("tree");
    fs::create_dir(&tree).unwrap();
    let lock = File::open(&tree).unwrap();
    lock.try_lock().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_secs(4));
            drop(lock);
        });
        ssh().materialize(&Mock::default(), &work.0, false).unwrap();
    });
}
/// The command that the plugin gives to a shell of the source, in a process group of its own as
/// OpenSSH's server starts it. `before` runs in the same shell first.
fn on_source(scratch: &Scratch, shell: &str, before: &str, rsync: &str) -> Command {
    let work = scratch.0.join("work");
    let bin = scratch.0.join("bin");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&bin).unwrap();
    let mock = Mock::default();
    ssh().materialize(&mock, &work, false).unwrap();
    let calls = mock.calls.borrow();
    let path = calls
        .iter()
        .flat_map(|(_, args)| args)
        .find_map(|arg| arg.strip_prefix("--rsync-path="))
        .unwrap();
    std::os::unix::fs::symlink(shell, bin.join("sh")).unwrap();
    script(&bin.join("rsync"), rsync);
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(format!("{before}{path} --server 'a b' '$x'"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}
/// dash, bash and busybox, as far as this machine has them.
fn shells() -> Vec<&'static str> {
    let mut shells = vec!["/bin/sh", "/bin/dash", "/bin/bash", "/bin/busybox"];
    shells.retain(|shell| Path::new(shell).exists());
    shells
}
#[test]
fn the_source_passes_on_data_and_exit_code_and_ends_with_rsync() {
    for shell in shells() {
        for code in [0, 23, 255] {
            let scratch = Scratch::new("exit");
            let rsync = format!("printf '[%s]' \"$@\"\ncat\nexit {code}");
            let started = Instant::now();
            let mut source = on_source(&scratch, shell, "", &rsync).spawn().unwrap();
            source.stdin.take().unwrap().write_all(b"data").unwrap();
            // Like ssh, this waits until nothing holds the output any more.
            let output = source.wait_with_output().unwrap();
            assert_eq!(output.status.code(), Some(code), "{shell}");
            assert_eq!(output.stdout, b"[--server][a b][$x]data", "{shell}");
            assert!(started.elapsed() < Duration::from_secs(9), "{shell}");
        }
    }
}
#[test]
fn rsync_on_the_source_ends_with_the_connection_and_nothing_else_does() {
    // Alone in its group, or in the group of another process.
    for (before, ends) in [("", true), ("sleep 60 & echo $! >other; true | ", false)] {
        for shell in shells() {
            let scratch = Scratch::new("cut");
            // It reads for 90 seconds or more and never writes, so it does not notice a lost
            // connection by itself.
            let rsync = "echo $$ >pid\ni=0; while [ $i -lt 900 ]; do read -r x </etc/os-release; /bin/sleep 0.1; i=$((i+1)); done";
            let mut command = on_source(&scratch, shell, before, rsync);
            script(
                &scratch.0.join("bin/sleep"),
                "[ $1 = 1 ] && set 0.05\nexec /bin/sleep $1",
            );
            let mut source = command.current_dir(&scratch.0).spawn().unwrap();
            let pid = |file: &str| {
                let text = fs::read_to_string(scratch.0.join(file)).unwrap_or_default();
                text.trim().parse::<u32>().ok()
            };
            let alive = |pid: u32| {
                fs::read_to_string(format!("/proc/{pid}/stat"))
                    .is_ok_and(|stat| !stat.contains(") Z "))
            };
            let within = |limit, done: &dyn Fn() -> bool| {
                let started = Instant::now();
                while !done() && started.elapsed() < Duration::from_secs(limit) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                done()
            };
            assert!(within(60, &|| pid("pid").is_some()), "{shell}");
            let rsync = pid("pid").unwrap();
            drop((
                source.stdin.take(),
                source.stdout.take(),
                source.stderr.take(),
            ));
            assert_eq!(
                within(if ends { 60 } else { 3 }, &|| !alive(rsync)),
                ends,
                "{shell}"
            );
            if !ends {
                assert!(alive(pid("other").unwrap()), "{shell}");
            }
            // The first shell is not collected yet, so its group is still this test's own.
            let group = rustix::process::Pid::from_child(&source);
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            source.wait().unwrap();
        }
    }
}
#[test]
fn a_source_that_reads_without_sending_is_progress() {
    // With --checksum the source reads up to 1,900 files before it sends anything about them.
    let beats = |silent: &str| {
        let scratch = Scratch::new("reads");
        let (work, bin) = (scratch.0.join("work"), scratch.0.join("bin"));
        for dir in [&scratch.0.join("source"), &work, &bin] {
            fs::create_dir(dir).unwrap();
        }
        script(
            &bin.join("rsync"),
            &format!(
                "PATH=${{PATH#*:}}\nenough='{}'\n{silent}\nexec rsync \"$@\"",
                scratch.0.join("enough").display()
            ),
        );
        // The source reports every few seconds. The test has no time for that.
        script(&bin.join("sleep"), "exec /bin/sleep 0.01");
        let runner = Local::new(&scratch, 0);
        ssh().materialize(&runner, &work, false).unwrap();
        runner.beats.get()
    };
    assert!(beats("/bin/sleep 2") < ENOUGH);
    // It reads until the reports have arrived, for at least 20 seconds on a busy machine.
    let reads = "i=0; while [ ! -e \"$enough\" ] && [ $i -lt 200 ]; do read -r x </etc/os-release; /bin/sleep 0.1; i=$((i+1)); done";
    assert!(beats(reads) >= ENOUGH);
}
#[test]
fn ssh_separates_files_that_an_earlier_copy_had_as_one() {
    let scratch = Scratch::new("links");
    let source = scratch.0.join("source");
    let work = scratch.0.join("work");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&work).unwrap();
    for (name, twin) in [("one", "two"), ("left", "right")] {
        fs::write(source.join(name), "same").unwrap();
        fs::hard_link(source.join(name), source.join(twin)).unwrap();
    }
    ssh()
        .materialize(&Local::new(&scratch, 2), &work, false)
        .unwrap_err();
    // The same content, size and time as before, in a file of its own.
    let time = fs::metadata(source.join("two"))
        .unwrap()
        .modified()
        .unwrap();
    fs::remove_file(source.join("two")).unwrap();
    fs::write(source.join("two"), "same").unwrap();
    let two = File::options()
        .write(true)
        .open(source.join("two"))
        .unwrap();
    two.set_modified(time).unwrap();
    two.set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    fs::set_permissions(source.join("one"), fs::Permissions::from_mode(0o644)).unwrap();
    ssh()
        .materialize(&Local::new(&scratch, 0), &work, false)
        .unwrap();
    let at = |name: &str| fs::metadata(work.join("tree").join(name)).unwrap();
    assert_ne!(at("one").ino(), at("two").ino());
    assert_eq!(at("one").mode() & 0o777, 0o644);
    assert_eq!(at("two").mode() & 0o777, 0o600);
    assert_eq!(at("left").ino(), at("right").ino());
}
#[test]
fn nothing_keeps_the_files_locked_when_the_host_is_gone() {
    let scratch = Scratch::new("orphans");
    let source = scratch.0.join("source.json");
    fs::write(&source, ssh_source().to_string()).unwrap();
    fs::write(scratch.0.join("probe"), probe("")).unwrap();
    script(&scratch.0.join("ssh"), "exec cat probe");
    // Like rsync, whose receiver is a child that waits for the network.
    script(
        &scratch.0.join("rsync"),
        "exec 3<&0\nsleep 15 <&3 >/dev/null 2>&1 &\n: >started\nwait",
    );
    // The host starts the plugin in a process group of its own and is then killed.
    let mut host = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "exec 3<&0; setsid '{}' <&3 & wait",
            env!("CARGO_BIN_EXE_arca-import-ssh-linux")
        ))
        .current_dir(&scratch.0)
        .env("PATH", format!("{}:/usr/bin:/bin", scratch.0.display()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = host.stdin.take().unwrap();
    let mut output = BufReader::new(host.stdout.take().unwrap());
    let mut ask = |method: &str, params: Value| {
        let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        writeln!(input, "{request}").unwrap();
    };
    let mut answer = || {
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()["result"].take()
    };
    ask("inspect", json!({"sourceRef":source}));
    let inventory = answer();
    ask(
        "plan",
        json!({"inventory":inventory,"options":{"rehearsal":true}}),
    );
    let plan: wire::ImportPlan = serde_json::from_value(answer()).unwrap();
    ask(
        "extract",
        json!({"planDigest":plan.digest().unwrap(),"artifactId":"root-disk","cursor":0}),
    );
    let within = |limit, done: &dyn Fn() -> bool| {
        let started = Instant::now();
        while !done() && started.elapsed() < Duration::from_secs(limit) {
            std::thread::sleep(Duration::from_millis(20));
        }
        done()
    };
    assert!(within(10, &|| scratch.0.join("started").exists()));
    let free = || {
        File::open(scratch.0.join("snapshot/tree"))
            .unwrap()
            .try_lock()
            .is_ok()
    };
    assert!(!free());
    host.kill().unwrap();
    host.wait().unwrap();
    assert!(within(5, &free), "a process of the killed copy goes on");
}
#[test]
fn a_long_command_beats_only_while_data_moves() {
    let scratch = Scratch::new("beat");
    let beats = |program: &str, script: &str| {
        let count = RefCell::new(0);
        Active::new(Duration::from_millis(100), || *count.borrow_mut() += 1)
            .run(program, &["-c".into(), script.into()])
            .unwrap();
        count.into_inner()
    };
    let busy = "i=0; while [ $i -lt 10 ]; do echo x; sleep 0.2; i=$((i+1)); done >/dev/null";
    // In a child, as rsync's receiver is one.
    assert!(beats("sh", &format!("({busy}); true")) >= 4);
    // Starting the program is the only thing that moves here.
    assert!(beats("sh", "sleep 2") <= 2);
    // Keepalive traffic of ssh is no progress.
    let ssh = scratch.0.join("ssh");
    fs::copy(fs::canonicalize("/bin/sh").unwrap(), &ssh).unwrap();
    let ssh = format!(
        "'{}' -c 'n=0; while [ $n -lt 300000 ]; do echo x; n=$((n+1)); done' >/dev/null; true",
        ssh.display()
    );
    assert!(beats("sh", &ssh) <= 2);
}
#[test]
fn ssh_plugin_sends_the_refused_mounts_and_nothing_else() {
    let scratch = Scratch::new("refusal");
    let source = scratch.0.join("source.json");
    fs::write(&source, ssh_source().to_string()).unwrap();
    fs::write(scratch.0.join("probe"), probe(SECOND_DISK)).unwrap();
    let ssh = scratch.0.join("ssh");
    fs::write(&ssh, "#!/bin/sh\nexec /bin/cat probe\n").unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    let mut plugin = Command::new(env!("CARGO_BIN_EXE_arca-import-ssh-linux"))
        .current_dir(&scratch.0)
        .env("PATH", &scratch.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        plugin.stdin.take().unwrap(),
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"inspect","params":{"sourceRef":source}})
    )
    .unwrap();
    let output = plugin.wait_with_output().unwrap();
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        reply["error"],
        json!({"code":-32000,"message":"source operation failed","data":{"uncopied_mounts":["/srv/my data (ext4)"]}})
    );
}
#[test]
fn explicit_backing_chain_and_immutable_rbd_snapshot_use_fixed_commands() {
    let scratch = Scratch::new("block");
    let runner = Mock::default();
    let base = scratch.0.join("base.raw");
    File::create(&base).unwrap().set_len(8 << 20).unwrap();
    let top = scratch.0.join("top.qcow2");
    let mut header = [0; 104];
    header[..4].copy_from_slice(b"QFI\xfb");
    header[7] = 3;
    header[15] = 104;
    header[24..32].copy_from_slice(&(8u64 << 20).to_be_bytes());
    fs::write(&top, header).unwrap();
    for (source, tool) in [
        (
            json!({"kind":"qcow2","path":top,"backing":[base]}),
            "qemu-img",
        ),
        (json!({"kind":"rbd","snapshot":"pool/disk@fenced"}), "rbd"),
    ] {
        let b: Block =
            serde_json::from_value(json!({"name":"linux","vcpu":2,"mem_mib":1024,"source":source}))
                .unwrap();
        assert_eq!(b.inspect(&runner).unwrap().disks[0].expected_bytes, 8 << 20);
        let work = scratch.0.join(tool);
        staging::private_dir(&work).unwrap();
        b.materialize(&runner, &work, false).unwrap();
        assert_eq!(runner.calls.borrow().last().unwrap().0, tool);
    }
    assert!(arca_import_normalize::disk::block_graph(&[top]).is_err());
}
#[test]
fn raw_gpt_ext4_and_both_external_manifests() {
    let scratch = Scratch::new("gpt");
    for (name, path) in [
        (
            "arca-import-kvm-block",
            env!("CARGO_BIN_EXE_arca-import-kvm-block"),
        ),
        (
            "arca-import-ssh-linux",
            env!("CARGO_BIN_EXE_arca-import-ssh-linux"),
        ),
    ] {
        let output = Command::new(path).arg("--manifest").output().unwrap();
        assert!(output.status.success());
        let m: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(m["executable"], name);
        assert_eq!(
            m["sha256"],
            wire::hash_reader(File::open(path).unwrap()).unwrap()
        );
    }
    let ext4 = scratch.0.join("root.ext4");
    File::create(&ext4).unwrap().set_len(8 << 20).unwrap();
    assert!(
        Command::new("mkfs.ext4")
            .arg("-q")
            .arg(&ext4)
            .status()
            .unwrap()
            .success()
    );
    let image = scratch.0.join("disk.raw");
    File::create(&image).unwrap().set_len(16 << 20).unwrap();
    let mut partition = Command::new("sfdisk")
        .arg("--quiet")
        .arg(&image)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    partition
        .stdin
        .take()
        .unwrap()
        .write_all(b"label: gpt\nstart=2048,size=16384,type=L\n")
        .unwrap();
    assert!(partition.wait().unwrap().success());
    let mut out = File::options().write(true).open(&image).unwrap();
    out.seek(SeekFrom::Start(1 << 20)).unwrap();
    io::copy(&mut File::open(ext4).unwrap(), &mut out).unwrap();
    let b: Block = serde_json::from_value(
        json!({"name":"guest","vcpu":2,"mem_mib":512,"source":{"kind":"raw","path":image}}),
    )
    .unwrap();
    let runner = Mock::default();
    assert_eq!(
        b.inspect(&runner).unwrap().disks[0].expected_bytes,
        16 << 20
    );
    assert_eq!(
        arca_import_normalize::disk::ranges(&b.materialize(&runner, &scratch.0, false).unwrap())
            .unwrap(),
        [(1 << 20, 8 << 20)]
    );
    let mut source = File::open(&image).unwrap();
    source.seek(SeekFrom::Start((1 << 20) + 1080)).unwrap();
    let mut magic = [0; 2];
    source.read_exact(&mut magic).unwrap();
    assert_eq!(magic, [0x53, 0xef]);
}
