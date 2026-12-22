"""A small ext4 root file system that the normalizer accepts."""
import subprocess


def make_disk(tree, disk):
    units = tree / "usr/lib/systemd/system"
    units.mkdir(parents=True, exist_ok=True)
    for unit in ("multi-user.target", "systemd-networkd.service", "cloud-init.service", "tailscaled.service"):
        (units / unit).touch()
    # The architecture check reads the ELF machine ID inside the guest.
    (units.parent / "systemd").write_bytes(b"\x7fELF\x02\x01" + bytes(12) + bytes((62,0)))
    (tree / "etc").mkdir(exist_ok=True)
    (tree / "etc/fstab").write_text("LABEL=source / ext4 defaults 0 1\nLABEL=UEFI /boot/efi vfat defaults 0 0\n")
    with disk.open("wb") as stream:
        stream.truncate(8 << 20)
    subprocess.run(["mkfs.ext4","-q","-F","-E","root_owner=0:0","-d",tree,disk],check=True)
    subprocess.run(["debugfs","-w","-R","feature needs_recovery",disk],check=True,capture_output=True)
