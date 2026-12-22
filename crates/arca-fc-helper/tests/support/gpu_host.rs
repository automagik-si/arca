//! A synthetic NVIDIA host: a folder with two cards, their device nodes as text files (`c <major>:<minor>`), the
//! driver's files, a CDI spec as `nvidia-ctk` 1.20.1 writes one, and the two programs a start needs.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

pub const CDI: &str = include_str!("../fixtures/nvidia-cdi.json");

pub fn put(root: &Path, path: &str, text: &str, mode: u32) {
    let at = root.join(path.trim_start_matches('/'));
    fs::create_dir_all(at.parent().expect("a folder")).expect("folder");
    let _ = fs::remove_file(&at);
    fs::write(&at, text).expect("file");
    fs::set_permissions(&at, fs::Permissions::from_mode(mode)).expect("mode");
}

pub fn make(root: &Path) {
    fs::create_dir_all(root.join("usr/lib")).expect("usr");
    symlink("usr/lib", root.join("lib")).expect("lib");
    for card in 0..2 {
        put(
            root,
            &format!("/dev/nvidia{card}"),
            &format!("c 195:{card}\n"),
            0o666,
        );
        put(
            root,
            &format!(
                "/proc/driver/nvidia/gpus/0000:0{}:00.0/information",
                card + 1
            ),
            &format!(
                "Model: \t\t NVIDIA GeForce RTX 4060 Ti\nGPU UUID: \t GPU-0000000{card}-0000-0000-0000-000000000000\n\
                 Device Minor: \t {card}\n"
            ),
            0o444,
        );
    }
    put(root, "/dev/nvidiactl", "c 195:255\n", 0o666);
    put(root, "/dev/nvidia-uvm", "c 508:0\n", 0o666);
    put(root, "/dev/nvidia-uvm-tools", "c 508:1\n", 0o666);
    put(
        root,
        "/proc/devices",
        "Character devices:\n  1 mem\n195 nvidia\n195 nvidiactl\n508 nvidia-uvm\n\nBlock devices:\n  7 loop\n259 nvidia-not\n",
        0o444,
    );
    for file in [
        "/usr/lib/x86_64-linux-gnu/libcuda.so.999.88.77",
        "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.999.88.77",
        "/usr/lib/firmware/nvidia/999.88.77/gsp_ga10x.bin",
    ] {
        put(root, file, "driver", 0o644);
    }
    put(root, "/usr/bin/nvidia-smi", "#!/bin/sh\n", 0o755);
    put(root, "/usr/bin/nvidia-cdi-hook", "#!/bin/sh\n", 0o755);
    put(
        root,
        "/usr/bin/crun",
        "#!/bin/sh\necho crun version 1.32\n",
        0o755,
    );
    put(root, "/run/cdi/nvidia.json", CDI, 0o644);
    put(root, "/free", "1099511627776\n", 0o644);
}
