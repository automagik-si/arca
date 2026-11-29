#!/bin/bash
# kernel.sh: builds the guest kernel of Arca's Firecracker job machines, the same bytes from the same inputs.
#
#   kernel.sh OUT_DIR
#
# Inputs, each pinned by its SHA-256: the kernel.org source of the longterm 6.18 line (Firecracker supports 6.18 guests
# from its 1.16.1, to 2028-06) and Firecracker's own guest config for it at the pinned Firecracker release, with
# docker.config (beside this script) merged on top. Writes OUT_DIR/vmlinux-<version> (the uncompressed ELF Firecracker
# boots on x86_64) and OUT_DIR/vmlinux-<version>.config, and fails when any line of docker.config did not hold.
# Reproducible: the build's time stamp, user and host are fixed, so two builds on the same toolchain give the same file.
set -euo pipefail

KERNEL_VERSION=6.18.65
KERNEL_SHA256=c92606f956f09dc50b5a0e2af9e86763fce27ada1647de97f8d1ac8cfc95801d
FIRECRACKER_VERSION=v1.18.0
FC_CONFIG_SHA256=ba22401a0c7292a4c024ebcd10a562d4a1f1bfd2faed671406d3b159c0cf5215

[ $# -eq 1 ] || { echo "usage: $0 OUT_DIR" >&2; exit 2; }
out=$(realpath -m "$1")
here=$(cd "$(dirname "$0")" && pwd)
work=${ARCA_KERNEL_WORK:-$(mktemp -d /tmp/arca-kernel.XXXXXX)}
mkdir -p "$out" "$work"
cd "$work"

fetch() { # url file sha256
  if [ ! -f "$2" ] || ! echo "$3  $2" | sha256sum -c --quiet - 2>/dev/null; then
    curl -fsSL --retry 3 -o "$2.part" "$1"
    mv -f "$2.part" "$2"
  fi
  echo "$3  $2" | sha256sum -c --quiet -
}
fetch "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$KERNEL_VERSION.tar.xz" "linux-$KERNEL_VERSION.tar.xz" "$KERNEL_SHA256"
fetch "https://raw.githubusercontent.com/firecracker-microvm/firecracker/$FIRECRACKER_VERSION/resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config" \
  fc.config "$FC_CONFIG_SHA256"

rm -rf "linux-$KERNEL_VERSION"
tar -xf "linux-$KERNEL_VERSION.tar.xz"
cd "linux-$KERNEL_VERSION"
cp ../fc.config .config
grep -v '^#' "$here/docker.config" | grep . >../docker.fragment
./scripts/kconfig/merge_config.sh -m .config ../docker.fragment >/dev/null
make olddefconfig >/dev/null

missing=0
while IFS= read -r line; do
  grep -qx "$line" .config || { echo "kernel: $line did not hold" >&2; missing=1; }
done <../docker.fragment
[ "$missing" = 0 ] || exit 1

export KBUILD_BUILD_TIMESTAMP="2026-11-09 00:00:00 UTC" KBUILD_BUILD_USER=arca KBUILD_BUILD_HOST=arca KBUILD_BUILD_VERSION=1
make -j"$(nproc)" vmlinux >/dev/null
cp vmlinux "$out/vmlinux-$KERNEL_VERSION"
cp .config "$out/vmlinux-$KERNEL_VERSION.config"
sha256sum "$out/vmlinux-$KERNEL_VERSION"
