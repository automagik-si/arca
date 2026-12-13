use arca_import_normalize::{Identity, Image, OfflineImage, normalize};
use std::{
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn hash(path: &Path) -> Vec<u8> {
    let result = Command::new("sha256sum").arg(path).output().unwrap();
    assert!(result.status.success());
    result.stdout[..64].to_vec()
}
#[test]
fn both_ext4_fixtures_preserve_the_source_and_second_run_is_byte_identical() {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("arca-ext4-fixtures-{}", std::process::id())));
    fs::create_dir(&scratch.0).unwrap();
    for (os, agent) in [
        ("Ubuntu 26.04", "cloud-init-local.service"),
        ("Debian 13", "one-context.service"),
    ] {
        let dir = scratch.0.join(os);
        let tree = dir.join("tree");
        let units = tree.join("usr/lib/systemd/system");
        fs::create_dir_all(&units).unwrap();
        fs::set_permissions(&tree, fs::Permissions::from_mode(0o755)).unwrap();
        for u in [
            "multi-user.target",
            "systemd-networkd.service",
            agent,
            "guest-first-boot.service",
            "tailscaled.service",
        ] {
            fs::write(units.join(u), b"[Unit]\n").unwrap();
        }
        let mut elf = [0u8; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[18] = 62;
        let systemd = units.parent().unwrap().join("systemd");
        fs::write(&systemd, elf).unwrap();
        fs::set_permissions(systemd, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir(tree.join("etc")).unwrap();
        fs::write(
            tree.join("etc/os-release"),
            format!("PRETTY_NAME=\"{os}\"\n"),
        )
        .unwrap();
        fs::write(tree.join("etc/fstab"),b"UUID=root / ext4 defaults 0 1\nLABEL=BOOT /boot ext4 defaults 0 2\nLABEL=UEFI /boot/efi vfat defaults 0 2\n").unwrap();
        fs::create_dir_all(tree.join("var/lib/tailscale")).unwrap();
        fs::write(
            tree.join("var/lib/tailscale/tailscaled.state"),
            b"private-fixture",
        )
        .unwrap();
        let disk = dir.join("source.ext4");
        File::create(&disk).unwrap().set_len(8 << 20).unwrap();
        assert!(
            Command::new("mkfs.ext4")
                .args(["-q", "-E", "root_owner=0:0", "-d"])
                .arg(tree)
                .arg(&disk)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("debugfs")
                .args(["-w", "-R", "feature needs_recovery"])
                .arg(&disk)
                .output()
                .unwrap()
                .status
                .success()
        );
        let original = hash(&disk);
        for (folder, mode) in [
            ("stage", Identity::Rehearsal),
            ("live", Identity::FencedCutover),
        ] {
            let out = dir.join(folder);
            fs::create_dir(&out).unwrap();
            let mut image = OfflineImage::new(&disk, &out).unwrap();
            let first = normalize(&mut image, mode).unwrap();
            assert_eq!(first.len(), 7);
            assert!(
                first
                    .iter()
                    .any(|r| r.pass == "filesystem.ext4" && r.changed)
            );
            assert!(image.masked(agent).unwrap());
            assert!(image.masked("guest-first-boot.service").unwrap());
            assert_eq!(
                image.masked("tailscaled.service").unwrap(),
                mode == Identity::Rehearsal
            );
            assert_eq!(
                image
                    .read("/var/lib/tailscale/tailscaled.state")
                    .unwrap()
                    .unwrap(),
                b"private-fixture"
            );
            let normalized = hash(&image.artifact());
            assert!(
                normalize(&mut image, mode)
                    .unwrap()
                    .iter()
                    .all(|r| r.validated && !r.changed)
            );
            assert_eq!(normalized, hash(&image.artifact()));
            image
                .write(
                    "/etc/systemd/network/01-other.network",
                    b"[Match]\nName=lo\n",
                )
                .unwrap();
            assert!(image.network_enabled().unwrap());
            image
                .write(
                    "/etc/systemd/network/01-other.network",
                    b"[Match]\nName=eth*\n",
                )
                .unwrap();
            assert!(image.network_enabled().is_err());
            image
                .write(
                    "/etc/systemd/network/01-other.network",
                    b"[Match]\nName=lo\n",
                )
                .unwrap();
            image.mask("systemd-networkd.service").unwrap();
            assert!(image.network_enabled().is_err());
        }
        assert_eq!(original, hash(&disk));
    }
}
