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
    format!(
        "fixture-machine\nx86_64\n2\n4096\nDebian 13\nARCA_MOUNTS\n{BASE}{}\nARCA_UNITS\napp.service enabled enabled\n",
        mounts.trim_end()
    )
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
        // A read-only data image, on a disk of its own or in a file.
        (
            "61 22 253:16 / /srv/archive ro - squashfs /dev/vdb1 ro",
            "/srv/archive (squashfs)",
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
fn ssh_refuses_a_btrfs_subvolume_that_shares_the_root_device_number() {
    // mountinfo gives both the same number. stat does not, so rsync -x skips /home.
    let text = "22 1 0:30 /@ / rw - btrfs /dev/vda1 rw,subvol=/@\n23 22 0:30 /@home /home rw - btrfs /dev/vda1 rw,subvol=/@home";
    let ssh: Ssh = serde_json::from_value(ssh_source()).unwrap();
    struct Btrfs(String);
    impl Runner for Btrfs {
        fn run(&self, _: &str, _: &[String]) -> io::Result<Vec<u8>> {
            Ok(self.0.clone().into_bytes())
        }
    }
    let err = ssh
        .inspect(&Btrfs(probe("").replace(BASE.trim_end(), text)))
        .unwrap_err();
    assert!(err.to_string().contains("/home (btrfs)"), "{err}");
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
