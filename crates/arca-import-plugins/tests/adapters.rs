use arca_import::{self as wire, staging};
use arca_import_plugins::{Adapter, Block, Runner, Ssh};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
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
#[derive(Default)]
struct Mock(RefCell<Vec<(String, Vec<String>)>>);
impl Runner for Mock {
    fn run(&self, program: &str, args: &[String]) -> io::Result<Vec<u8>> {
        self.0.borrow_mut().push((program.into(), args.to_vec()));
        match program {
            "ssh" => Ok(concat!(
                "fixture-machine\nx86_64\n2\n4096\nDebian 13\n",
                "ARCA_MOUNTS\n/\n/proc\nARCA_UNITS\napp.service enabled enabled\n"
            )
            .as_bytes()
            .to_vec()),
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
    let ssh:Ssh=serde_json::from_value(json!({"name":"linux","host":"fixture","identity_file":"/keys/identity","known_hosts":"/keys/hosts","expected_bytes":16<<20})).unwrap();
    let i = ssh.inspect(&runner).unwrap();
    assert_eq!(i.os, "Debian 13");
    assert_eq!(i.services, ["app.service"]);
    assert_eq!(i.mounts, ["/", "/proc"]);
    assert_eq!(i.warnings.len(), 2);
    let first = ssh.materialize(&runner, &dir.0).unwrap();
    assert_eq!(first, ssh.materialize(&runner, &dir.0).unwrap());
    assert_eq!(fs::metadata(first).unwrap().len(), 16 << 20);
    let calls = runner.0.borrow();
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
        assert_eq!(runner.0.borrow().last().unwrap().0, tool);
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
