use arca_import::{self as wire, staging};
use arca_import_plugins::{Adapter, Block, Runner, Ssh};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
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
}
impl Runner for Mock {
    fn run(&self, program: &str, args: &[String]) -> io::Result<Vec<u8>> {
        self.calls
            .borrow_mut()
            .push((program.into(), args.to_vec()));
        match program {
            "ssh" => Ok(probe(&self.mounts).into_bytes()),
            "debugfs" => arca_import_plugins::System.run(program, args),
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
    let first = ssh.materialize(&runner, &dir.0).unwrap();
    assert_eq!(first, ssh.materialize(&runner, &dir.0).unwrap());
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
        b.materialize(&runner, &work).unwrap();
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
        arca_import_normalize::disk::ranges(&b.materialize(&runner, &scratch.0).unwrap()).unwrap(),
        [(1 << 20, 8 << 20)]
    );
    let mut source = File::open(&image).unwrap();
    source.seek(SeekFrom::Start((1 << 20) + 1080)).unwrap();
    let mut magic = [0; 2];
    source.read_exact(&mut magic).unwrap();
    assert_eq!(magic, [0x53, 0xef]);
}
