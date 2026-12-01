//! The names the commands take, the kernel strings the helper reads, and the real `rbd` adapter against a stub `rbd`,
//! fake sysfs and proc trees and a fake metadata seam. Nothing here opens or maps a real device.

use std::fs;
use std::os::fd::AsFd as _;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use arca_fc_helper::Command;
use arca_fc_helper::ws_claim::{
    ImageInfo, LOCK_WAIT, RbdTool, TOKEN_OPTION, Volumes as _, block_of, image_ok, in_family,
    map_tokens, parse_uevent, scan_processes, target_ok,
};

use crate::lab::{
    Scratch, TENANT, UNRELATED, base32, fifo, image, image_of, incarnation, other_id, svc_id,
};

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(ToString::to_string).collect()
}

#[test]
fn a_command_takes_its_own_workspace_volume_by_its_canonical_name_only() {
    let svc = svc_id();
    let token = "5a".repeat(16);
    let mine = image(&svc);
    assert_eq!(
        mine.len() - "custom_arcak-t-".len() - TENANT.len() - "_".len() - ".block".len(),
        62
    );
    let map = Command::WsMap {
        svc: svc.clone(),
        generation: 3,
        pool: "incus".into(),
        image: mine.clone(),
    };
    assert_eq!(
        Command::parse(&args(&["ws-map", &svc, "3", "incus", &mine])),
        Ok(map.clone())
    );
    for command in [
        map,
        Command::WsUnmap { svc: svc.clone() },
        Command::WsSweep,
        Command::WsRelease {
            svc: svc.clone(),
            generation: 3,
            token: token.clone(),
        },
        Command::WsState {
            svc: svc.clone(),
            pool: "incus".into(),
            image: mine.clone(),
        },
        Command::WsForget {
            svc: svc.clone(),
            token: token.clone(),
        },
    ] {
        assert_eq!(Command::parse(&command.args()), Ok(command));
    }
    // Not this workspace's volume, not canonical, or not the pool.
    let inc = incarnation(1);
    let padded = format!("{inc}======");
    let last_bit = {
        let mut text = inc.clone();
        text.pop();
        text.push('b');
        text
    };
    for foreign in [
        image(&other_id()),
        UNRELATED.to_string(),
        format!("custom_arcak-t-{TENANT}_ws-{svc}.block"),
        format!("custom_arcak-t-ABCDEFGH_ws-{svc}-{inc}.block"),
        format!(
            "custom_arcak-t-{TENANT}_ws-{svc}-{}.block",
            inc.to_uppercase()
        ),
        format!("custom_arcak-t-{TENANT}_ws-{svc}-{padded}.block"),
        format!("custom_arcak-t-{TENANT}_ws-{svc}-{last_bit}.block"),
        format!("custom_arcak-t-{TENANT}_ws-{svc}-{inc}a.block"),
        format!("custom_arcak-t-{TENANT}_ws-{svc}-{}.block", &inc[..25]),
        format!(
            "custom_arcak-t-{TENANT}_ws-{}-{inc}.block",
            svc.to_uppercase()
        ),
        format!("custom_arcak-t-{TENANT}_ws-{svc}-{inc}.block@snap"),
        format!("incus/custom_arcak-t-{TENANT}_ws-{svc}-{inc}.block"),
        format!("custom_arcak-scratch-t-{TENANT}_ws-{svc}-{inc}.block"),
        format!("custom_arcak-t-{TENANT}_ws-{svc}-{inc}"),
    ] {
        assert!(image_ok(&svc, &foreign).is_err(), "{foreign}");
        assert!(
            Command::parse(&args(&["ws-map", &svc, "3", "incus", &foreign])).is_err(),
            "{foreign}"
        );
        assert!(
            Command::parse(&args(&["ws-state", &svc, "incus", &foreign])).is_err(),
            "{foreign}"
        );
    }
    for pool in ["rbd", "incus/ns", ""] {
        assert!(target_ok(&svc, pool, &mine).is_err(), "{pool}");
        assert!(
            Command::parse(&args(&["ws-state", &svc, pool, &mine])).is_err(),
            "{pool}"
        );
    }
    // Every canonical incarnation is taken: one per last character the encoding allows.
    for n in 0..=u8::MAX {
        let name = image_of(&svc, n);
        assert_eq!(
            target_ok(&svc, "incus", &name).map(|target| target.image),
            Ok(name)
        );
    }
    for refused in [
        args(&["ws-unmap", &format!("../{}", &svc[..29])]),
        args(&["ws-release", &svc, "3", "0123"]),
        args(&["ws-release", &svc, "3", &token.to_uppercase()]),
        args(&["ws-forget", &svc]),
        args(&["ws-state", &svc]),
        args(&["ws-state", &svc, &mine]),
        args(&["ws-map", &svc, "3", &mine]),
        args(&["ws-map", &svc, "-1", "incus", &mine]),
    ] {
        assert!(Command::parse(&refused).is_err(), "{refused:?}");
    }
}

#[test]
fn the_family_is_every_name_of_the_workspace_and_no_other() {
    let svc = svc_id();
    for name in [
        image(&svc),
        image_of(&svc, 9),
        format!("custom_arcak-t-zyxwvuts_ws-{svc}-{}.block", incarnation(4)),
        format!("custom_arcak-t-{TENANT}_ws-{svc}.block"),
        format!("custom_other-project_ws-{svc}-anything.block"),
    ] {
        assert!(in_family(&svc, &name), "{name}");
    }
    for name in [
        image(&other_id()),
        UNRELATED.to_string(),
        format!("custom__ws-{svc}.block"),
        format!("custom_arcak-t-{TENANT}_ws-{svc}x.block"),
        format!("custom_arcak-t-{TENANT}_ws-{svc}-{}", incarnation(1)),
        format!("arcak-t-{TENANT}_ws-{svc}.block"),
    ] {
        assert!(!in_family(&svc, &name), "{name}");
    }
    // The test's own encoder agrees with the helper's decoder on every byte value.
    for n in 0..=u8::MAX {
        let mut bytes = [0u8; 16];
        bytes[15] = n;
        bytes[0] = n.wrapping_mul(7);
        let name = format!("custom_arcak-t-{TENANT}_ws-{svc}-{}.block", base32(&bytes));
        assert!(image_ok(&svc, &name).is_ok(), "{name}");
    }
}

#[test]
fn a_map_token_is_an_exact_option_field() {
    let token = "5a".repeat(16);
    let config = format!(
        "192.0.2.1:6789 name=incus,key=client.incus,lock_timeout=100,{TOKEN_OPTION}{token} incus \
         custom_arcak-t-abcdefgh_ws-x.block -"
    );
    assert_eq!(map_tokens(&config), [token.as_str()]);
    for other in [
        "192.0.2.1:6789 name=incus,xcrush_location=arcaws:abc incus img -".to_string(),
        "192.0.2.1:6789 name=incus incus img -".to_string(),
        format!("192.0.2.1:6789 name=incus incus {TOKEN_OPTION}{token} -"),
        String::new(),
    ] {
        assert_eq!(map_tokens(&other), Vec::<String>::new(), "{other}");
    }
}

#[test]
fn only_a_block_disk_rbd_remove_is_an_event() {
    let event = |fields: &[&str]| {
        let mut bytes = b"remove@/devices/virtual/block/rbd3".to_vec();
        for field in fields {
            bytes.push(0);
            bytes.extend_from_slice(field.as_bytes());
        }
        bytes
    };
    let disk = [
        "ACTION=remove",
        "SUBSYSTEM=block",
        "DEVTYPE=disk",
        "DEVNAME=rbd3",
        "DISKSEQ=91",
    ];
    assert_eq!(parse_uevent(&event(&disk)), Some((3, Some(91))));
    assert_eq!(parse_uevent(&event(&disk[..4])), Some((3, None)));
    for (index, other) in [
        "ACTION=add",
        "SUBSYSTEM=bdi",
        "DEVTYPE=partition",
        "DEVNAME=rbd3p1",
    ]
    .iter()
    .enumerate()
    {
        let mut fields = disk;
        fields[index] = other;
        assert_eq!(parse_uevent(&event(&fields)), None, "{other}");
    }
    let mut loop_disk = disk;
    loop_disk[3] = "DEVNAME=loop3";
    assert_eq!(parse_uevent(&event(&loop_disk)), None);
}

/// Writes an executable stub.
fn write_stub(path: &Path, script: &str) {
    let status = std::process::Command::new("sh")
        .args([
            "-c",
            "rm -f \"$2\" && printf %s \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
            script,
        ])
        .arg(path)
        .status()
        .expect("sh");
    assert!(status.success());
}

fn tool(dir: &Path, block_of: arca_fc_helper::ws_claim::BlockOf) -> RbdTool {
    RbdTool {
        program: dir.join("rbd"),
        devices: dir.join("devices"),
        blocks: dir.join("blocks"),
        dev: dir.join("dev"),
        proc: dir.join("proc"),
        remove: dir.join("remove"),
        block_of,
    }
}

#[test]
fn the_rbd_tool_maps_with_a_token_keeping_the_host_lock_and_removes_by_number_alone() {
    let dir = Scratch::new();
    let calls = dir.0.join("calls");
    let id = format!("{:012x}", 0xc0ffee_u64);
    write_stub(
        &dir.0.join("rbd"),
        &format!(
            "#!/bin/sh\ninput=$(readlink /proc/$$/fd/0); output=$(readlink /proc/$$/fd/1)\n\
             printf '%s\\n' \"$*\" \"$input\" \"$output\" >> {calls}\n\
             case \"$3\" in\n\
             info) echo '{{\"name\":\"x\",\"id\":\"{id}\",\"features\":[\"layering\"],\"size\":1}}' ;;\n\
             device) echo /dev/rbd7 ;;\nfeature) echo 'no such image' >&2; exit 3 ;;\nesac\n",
            calls = calls.display()
        ),
    );
    let remove = dir.0.join("remove");
    fs::write(&remove, "").expect("remove");
    let tool = tool(&dir.0, block_of);
    let image = image(&svc_id());
    assert_eq!(
        tool.info(&image),
        Ok(ImageInfo {
            id: id.clone(),
            features: vec!["layering".into()]
        })
    );
    let refused = tool.enable_exclusive_lock(&image).expect_err("refused");
    assert!(refused.contains("no such image"), "{refused}");
    let lock_path = dir.0.join("ws.lock");
    let lock = fs::File::create(&lock_path).expect("lock");
    let token = "5a".repeat(16);
    assert_eq!(tool.map(&image, &token, lock.as_fd()), Ok(()));
    let lines: Vec<String> = fs::read_to_string(&calls)
        .expect("calls")
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines[..2],
        [
            format!("--id incus info --format json incus/{image}"),
            "/dev/null".to_string()
        ]
    );
    assert_eq!(
        lines[3..5],
        [
            format!("--id incus feature enable incus/{image} exclusive-lock"),
            "/dev/null".to_string()
        ]
    );
    assert_eq!(
        lines[6..8],
        [
            format!(
                "--id incus device map --exclusive -o lock_timeout={LOCK_WAIT},crush_location=arcaws:{token} incus/{image}"
            ),
            lock_path.display().to_string(),
        ]
    );
    // Every output goes to a memory file, the map's too: the device it prints is not read.
    for line in [&lines[2], &lines[5], &lines[8]] {
        assert!(line.starts_with("/memfd:rbd"), "{line}");
    }
    assert_eq!(tool.remove(7), Ok(()));
    assert_eq!(fs::read_to_string(&remove).expect("remove"), "7");
    // The pin opens only a block device, never through a link.
    fs::create_dir_all(dir.0.join("dev")).expect("dev");
    fs::create_dir_all(dir.0.join("devices/5")).expect("devices");
    fs::write(dir.0.join("devices/5/major"), "251\n").expect("major");
    fs::write(dir.0.join("devices/5/minor"), "80\n").expect("minor");
    fs::write(dir.0.join("dev/rbd5"), "").expect("file");
    assert!(
        tool.pin(5)
            .is_err_and(|why| why.contains("not the block device"))
    );
    symlink("/dev/null", dir.0.join("dev/rbd6")).expect("link");
    assert!(tool.pin(6).is_err());
}

#[test]
fn the_pin_never_waits_on_a_pipe_at_the_device_path() {
    let dir = Scratch::new();
    fs::create_dir_all(dir.0.join("dev")).expect("dev");
    fs::create_dir_all(dir.0.join("devices/8")).expect("devices");
    fs::write(dir.0.join("devices/8/major"), "251\n").expect("major");
    fs::write(dir.0.join("devices/8/minor"), "128\n").expect("minor");
    fifo(&dir.0.join("dev/rbd8"));
    let tool = tool(&dir.0, block_of);
    let (done, answer) = mpsc::channel();
    // Not scoped: an open that waits for a writer would never end.
    std::thread::spawn(move || {
        let _ = done.send(tool.pin(8).map(drop));
    });
    let pinned = answer.recv_timeout(Duration::from_secs(10));
    assert!(
        pinned.as_ref().is_ok_and(|pinned| pinned
            .as_ref()
            .is_err_and(|why| why.contains("not the block device"))),
        "{pinned:?}"
    );
}

/// The device number the fake metadata seam gives every file named `held-*`.
const HELD: u64 = (251 << 8) | 80;

/// The fake metadata seam: a file whose name starts with `held-` is the block device [`HELD`]; anything else is not a
/// block device; a missing file is gone.
fn fake_block_of(path: &Path) -> std::io::Result<Option<u64>> {
    let target = fs::read_link(path).unwrap_or_else(|_| path.to_path_buf());
    fs::metadata(&target)?;
    let held = target
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("held-"));
    Ok(held.then_some(HELD))
}

/// A proc tree: each `(pid, fd, target)` a link at `<pid>/fd/<fd>`.
fn proc_tree(dir: &Path, links: &[(&str, &str, PathBuf)]) {
    for (pid, fd, target) in links {
        let fds = dir.join("proc").join(pid).join("fd");
        fs::create_dir_all(&fds).expect("fds");
        symlink(target, fds.join(fd)).expect("fd");
    }
}

#[test]
fn a_busy_report_names_the_holders_it_finds() {
    let dir = Scratch::new();
    let mapping = dir.0.join("devices/5");
    fs::create_dir_all(&mapping).expect("mapping");
    fs::write(mapping.join("major"), "251\n").expect("major");
    fs::write(mapping.join("minor"), "80\n").expect("minor");
    let (held, other) = (dir.0.join("held-disk"), dir.0.join("plain"));
    fs::write(&held, "").expect("held");
    fs::write(&other, "").expect("other");
    fs::create_dir_all(dir.0.join("blocks/rbd5/holders/dm-0")).expect("holders");
    let me = std::process::id().to_string();
    proc_tree(
        &dir.0,
        &[
            ("111", "3", held.clone()),
            ("111", "4", held.clone()),
            ("222", "0", other.clone()),
            ("333", "5", dir.0.join("gone")),
            (me.as_str(), "9", held.clone()),
        ],
    );
    fs::create_dir_all(dir.0.join("proc/444")).expect("a process without fds");
    fs::create_dir_all(dir.0.join("proc/self")).expect("not a process");
    fs::write(
        dir.0.join("proc/self/mountinfo"),
        "36 35 251:80 / /srv/ws rw - ext4 /dev/rbd5 rw\n37 35 8:1 / / rw - ext4 /dev/sda1 rw\n",
    )
    .expect("mountinfo");
    assert_eq!(
        scan_processes(&dir.0.join("proc"), HELD, fake_block_of),
        Ok(vec![111])
    );
    let tool = tool(&dir.0, fake_block_of);
    assert_eq!(tool.holders(5), Ok(vec![111]));
    let report = tool.busy_report(5);
    for part in [
        "pids [111]",
        "devices [\"dm-0\"]",
        "mounted at [\"/srv/ws\"]",
        "may be incomplete",
    ] {
        assert!(report.contains(part), "{part}: {report}");
    }
}

#[test]
fn a_busy_report_says_when_it_cannot_look() {
    let dir = Scratch::new();
    fs::create_dir_all(dir.0.join("devices/5")).expect("mapping");
    fs::write(dir.0.join("devices/5/major"), "251\n").expect("major");
    fs::write(dir.0.join("devices/5/minor"), "80\n").expect("minor");
    // No proc tree at all, and a proc tree whose fd folder cannot be read as one.
    let tool = tool(&dir.0, fake_block_of);
    assert!(tool.holders(5).is_err());
    let report = tool.busy_report(5);
    assert!(
        report.contains("the process scan failed") && report.contains("may be incomplete"),
        "{report}"
    );
    fs::create_dir_all(dir.0.join("proc/111")).expect("proc");
    fs::write(dir.0.join("proc/111/fd"), "").expect("not a folder");
    assert!(scan_processes(&dir.0.join("proc"), HELD, fake_block_of).is_err());
}

/// On a host with a block device node in `/dev`: the real metadata names its holder. Run by hand (`--ignored`); it
/// fails, never passes, where there is no block device node.
#[test]
#[ignore = "needs a block device node in /dev"]
fn a_busy_report_names_a_holder_of_a_real_block_device_node() {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let node = fs::read_dir("/dev")
        .expect("/dev")
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_block_device())
        })
        .expect("no block device node in /dev: this probe needs one");
    let rdev = fs::metadata(&node).expect("node").rdev();
    let dir = Scratch::new();
    proc_tree(&dir.0, &[("111", "3", node.clone())]);
    assert_eq!(
        scan_processes(&dir.0.join("proc"), rdev, block_of),
        Ok(vec![111])
    );
}
