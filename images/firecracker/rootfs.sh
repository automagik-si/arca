#!/bin/bash
# rootfs.sh: turns the runner image's root disk into the ext4 root of a Firecracker job machine.
#
#   rootfs.sh SOURCE OUT.ext4 AGENT
#
# SOURCE is the runner image's root file system: its root partition (a block device, or a file that holds the ext4
# partition alone) or a folder where it is mounted. OUT.ext4 is the file this writes: one ext4 file system, no partition
# table, no firmware, no boot loader, the kernel outside it. AGENT is the static `arca-fc-agent` binary
# (crates/arca-fc-agent), installed with its systemd unit.
#
# The toolset is the image's, byte for byte (the same `ubuntu-latest` programs and caches): only what a microVM boots
# without is left out (/boot, the firmware, the kernel's modules) and what would fight Firecracker is turned off
# (cloud-init, netplan's DHCP, systemd-resolved's stub, the timers that would run apt in a job). The agent sets the
# address, the DNS servers, the hostname, the machine-id and the clock of each job machine after its restore.
#
# With OUT.ext4 already there, only the last step (the agent and the settings) runs again: `ARCA_ROOTFS_REDO=1` makes
# the file again from SOURCE.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 SOURCE OUT.ext4 AGENT" >&2
  exit 2
fi
SOURCE=$1 OUT=$2 AGENT=$3
[ -x "$AGENT" ] || { echo "rootfs: $AGENT is not an executable" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "rootfs: run it as root (it mounts file systems)" >&2; exit 2; }

work=$(mktemp -d /tmp/arca-rootfs.XXXXXX)
src=$work/src dst=$work/dst
mkdir -p "$src" "$dst"
cleanup() {
  mountpoint -q "$dst" && umount "$dst"
  mountpoint -q "$src" && [ ! -d "$SOURCE" ] && umount "$src"
  rmdir "$dst" "$src" "$work" 2>/dev/null || true
}
trap cleanup EXIT

if [ ! -s "$OUT" ] || [ "${ARCA_ROOTFS_REDO:-0}" = 1 ]; then
  if [ -d "$SOURCE" ]; then
    src=$SOURCE
  else
    # noload: a read-only mount that replays no journal, so the source is never written.
    mount -o ro,noload "$SOURCE" "$src"
  fi
  used_mib=$(du -sxm "$src" | cut -f1)
  # The toolset plus a quarter, and 4 GiB for a job's own writes; a class's diskGiB grows it per job.
  size_mib=$(( (used_mib * 5 / 4 + 4096 + 1023) / 1024 * 1024 ))
  rm -f "$OUT.part"
  truncate -s "${size_mib}M" "$OUT.part"
  mkfs.ext4 -q -F -L arca-root -m 0 "$OUT.part"
  mount -o loop "$OUT.part" "$dst"
  rsync -aHAXS --numeric-ids \
    --exclude='/boot/*' --exclude='/lost+found' \
    --exclude='/usr/lib/firmware/*' --exclude='/usr/lib/modules/*' \
    --exclude='/tmp/*' --exclude='/var/tmp/*' --exclude='/var/cache/apt/archives/*.deb' \
    --exclude='/var/log/journal/*' --exclude='/var/lib/cloud/instances/*' \
    "$src/" "$dst/"
  umount "$dst"
  [ -d "$SOURCE" ] || umount "$src"
  mv -f "$OUT.part" "$OUT"
fi

mount -o loop "$OUT" "$dst"
r=$dst

# One root file system on the first virtio disk; no EFI partition, no swap.
printf 'LABEL=arca-root / ext4 defaults 0 1\n' >"$r/etc/fstab"

# cloud-init looks for a data source no microVM has; netplan would ask DHCP for an address the agent sets.
mkdir -p "$r/etc/cloud"
touch "$r/etc/cloud/cloud-init.disabled"
rm -f "$r"/etc/netplan/*.yaml

# A plain resolv.conf the agent rewrites per job: Docker then gives containers the same servers.
rm -f "$r/etc/resolv.conf"
printf 'nameserver 1.1.1.1\n' >"$r/etc/resolv.conf"
printf 'arca-job\n' >"$r/etc/hostname"
# Empty: systemd makes one at the class's boot, and the agent gives each job its own.
: >"$r/etc/machine-id"

mask() {
  for unit in "$@"; do ln -sfn /dev/null "$r/etc/systemd/system/$unit"; done
}
# arca-runner.service waits for a configuration handed over another way; the agent starts arca-job itself.
mask arca-runner.service systemd-resolved.service systemd-networkd-wait-online.service \
  apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service motd-news.timer \
  fwupd-refresh.timer snapd.service snapd.socket snapd.seeded.service incus-agent.service

install -D -m 0755 "$AGENT" "$r/usr/local/sbin/arca-fc-agent"
cat >"$r/etc/systemd/system/arca-fc-agent.service" <<'UNIT'
[Unit]
Description=Arca job agent: answers the host on vsock port 52
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target

[Service]
ExecStart=/usr/local/sbin/arca-fc-agent
Restart=always
RestartSec=100ms

[Install]
WantedBy=sysinit.target
UNIT
mkdir -p "$r/etc/systemd/system/sysinit.target.wants"
ln -sfn ../arca-fc-agent.service "$r/etc/systemd/system/sysinit.target.wants/arca-fc-agent.service"

umount "$dst"
echo "rootfs: $OUT ($(du -h --apparent-size "$OUT" | cut -f1) apparent, $(du -h "$OUT" | cut -f1) used)"
