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
# The toolset starts from the image's (`ubuntu-latest` programs and caches) with the pre-baked CI packages, Chromium
# runtime libraries, and pinned `cargo-nextest` added: only what a microVM boots without is left out (/boot, the
# firmware, the kernel's modules) and what would fight Firecracker is turned off (cloud-init, netplan's DHCP,
# systemd-resolved's stub, the timers that would run apt in a job). The agent sets the address, the DNS servers, the
# hostname, the machine-id and the clock of each job machine after its restore.
#
# With OUT.ext4 already there, only the last step (the pre-baked CI packages/tools, the agent and the settings) runs
# again: `ARCA_ROOTFS_REDO=1` makes the file again from SOURCE.
set -euo pipefail

# Keep pinned in lockstep with scripts/ci-setup.sh (x86_64 Firecracker job image).
NEXTEST_VERSION="0.9.152"
NEXTEST_SHA256="d039b43c3e0958441b6ad0a39c8884d018b3d2e8fb9928f209074b1100b5e17a"
NEXTEST_URL="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/cargo-nextest-${NEXTEST_VERSION}-x86_64-unknown-linux-gnu.tar.gz"

# Static CI build/test tools (scripts/ci-setup.sh) and Playwright Chromium Ubuntu 24.04+ runtime libraries,
# pre-baked into the rootfs so Firecracker jobs avoid per-run apt-get overhead.
CI_PACKAGES=(
  gcc
  libc6-dev
  attr
  busybox-static
  libasound2t64
  libatk-bridge2.0-0t64
  libatk1.0-0t64
  libatspi2.0-0t64
  libcairo2
  libcups2t64
  libdbus-1-3
  libdrm2
  libgbm1
  libglib2.0-0t64
  libnspr4
  libnss3
  libnss-systemd
  libpango-1.0-0
  libx11-6
  libxcb1
  libxcomposite1
  libxdamage1
  libxext6
  libxfixes3
  libxkbcommon0
  libxrandr2
  libfontconfig1
  libfreetype6
  fonts-liberation
)

if [ $# -ne 3 ]; then
  echo "usage: $0 SOURCE OUT.ext4 AGENT" >&2
  exit 2
fi
SOURCE=$1 OUT=$2 AGENT=$3
[ -x "$AGENT" ] || { echo "rootfs: $AGENT is not an executable" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "rootfs: run it as root (it mounts file systems)" >&2; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/arca-rootfs.XXXXXX")
src=$work/src dst=$work/dst
mkdir -p "$src" "$dst"
unmount_chroot_fs() {
  local mp
  for mp in dev/pts dev sys proc; do
    mountpoint -q "$dst/$mp" && umount "$dst/$mp" || true
  done
}
cleanup() {
  unmount_chroot_fs
  mountpoint -q "$dst" && umount "$dst" || true
  mountpoint -q "$src" && [ ! -d "$SOURCE" ] && umount "$src" || true
  rm -f "$work/cargo-nextest.tar.gz" "$work/cargo-nextest"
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
if [ "${ARCA_WORKLOAD_ROOTFS:-0}" = 1 ]; then
  printf 'LABEL=arca-root / ext4 ro 0 0\n' >"$r/etc/fstab"
else
  printf 'LABEL=arca-root / ext4 defaults 0 1\n' >"$r/etc/fstab"
fi

# cloud-init looks for a data source no microVM has; netplan would ask DHCP for an address the agent sets.
mkdir -p "$r/etc/cloud"
touch "$r/etc/cloud/cloud-init.disabled"
rm -f "$r"/etc/netplan/*.yaml

# Pre-bake missing CI system packages and Chromium runtime libraries inside the image.
missing_pkgs=()
for pkg in "${CI_PACKAGES[@]}"; do
  # shellcheck disable=SC2016
  if ! chroot "$r" dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -qx 'install ok installed'; then
    missing_pkgs+=("$pkg")
  fi
done
if [ "${#missing_pkgs[@]}" -gt 0 ]; then
  rm -f "$r/etc/resolv.conf"
  if [ -r /etc/resolv.conf ]; then
    cp -L /etc/resolv.conf "$r/etc/resolv.conf"
  else
    printf 'nameserver 1.1.1.1\n' >"$r/etc/resolv.conf"
  fi
  mount --bind /proc "$r/proc" && mount --make-rslave "$r/proc"
  mount --bind /sys "$r/sys" && mount --make-rslave "$r/sys"
  mount --bind /dev "$r/dev" && mount --make-rslave "$r/dev"
  mount --bind /dev/pts "$r/dev/pts" && mount --make-rslave "$r/dev/pts"
  chroot "$r" env DEBIAN_FRONTEND=noninteractive apt-get update -q
  chroot "$r" env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${missing_pkgs[@]}"
  chroot "$r" apt-get clean
  rm -rf "$r/var/lib/apt/lists/"*
  unmount_chroot_fs
fi

# App and function units use transient accounts from systemd's user database.
systemd_version=$(chroot "$r" dpkg-query -W -f='${Version}' systemd)
if ! dpkg --compare-versions "$systemd_version" ge 254; then
  echo "rootfs: workload supervisor requires systemd >= 254" >&2
  exit 1
fi
for database in passwd group; do
  if ! grep -Eq "^$database:[[:space:]]+([^#]*[[:space:]])?systemd([[:space:]]|$)" "$r/etc/nsswitch.conf"; then
    sed -i "/^$database:/s/$/ systemd/" "$r/etc/nsswitch.conf"
  fi
  if ! awk -v key="$database:" '$1 == key { for (i = 2; i <= NF; i++) if ($i == "systemd") found = 1 } END { exit !found }' "$r/etc/nsswitch.conf"; then
    echo "rootfs: missing systemd NSS source for $database" >&2
    exit 1
  fi
done
if grep -Eq '^arca-[ug][^:]*:' "$r/etc/passwd" "$r/etc/group"; then
  echo "rootfs: arca-u* and arca-g* are reserved for transient workload accounts" >&2
  exit 1
fi

# Pre-bake pinned cargo-nextest (verified by SHA-256) into /usr/local/bin/cargo-nextest on x86_64.
if [ "$(uname -m)" = "x86_64" ] && { [ ! -x "$r/usr/local/bin/cargo-nextest" ] ||
  [ "$(chroot "$r" /usr/local/bin/cargo-nextest --version 2>/dev/null | awk 'NR == 1 { print $2 }')" != "$NEXTEST_VERSION" ]; }; then
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$work/cargo-nextest.tar.gz" "$NEXTEST_URL"
  printf '%s  %s\n' "$NEXTEST_SHA256" "$work/cargo-nextest.tar.gz" | sha256sum -c - >/dev/null
  tar -xzf "$work/cargo-nextest.tar.gz" -C "$work" cargo-nextest
  install -D -m 0755 "$work/cargo-nextest" "$r/usr/local/bin/cargo-nextest"
  rm -f "$work/cargo-nextest.tar.gz" "$work/cargo-nextest"
fi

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

if [ "${ARCA_WORKLOAD_ROOTFS:-0}" = 1 ]; then
  mask docker.service docker.socket containerd.service
  mkdir -p "$r/etc/sysctl.d"
  # Workloads have an empty capability bounding set in their own guest.
  printf 'net.ipv4.ip_unprivileged_port_start = 0\n' >"$r/etc/sysctl.d/60-arca-workload.conf"
fi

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
