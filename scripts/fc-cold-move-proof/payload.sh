#!/bin/sh
# payload.sh WORK: build WORK/payload.img, all that the two machines need, from
#   ARCA, HELPER                  the daemon and the static helper to prove
#   FIRECRACKER, KERNEL, BUSYBOX  a Firecracker release folder, a guest kernel and a static busybox
#   OLD_ARCA, OLD_HELPER          the daemon and helper of a release before the first move, for the cases under older/;
#                                 without them those cases are not run
# The host needs mke2fs, nft and sha256sum. Only the machines run any of it.
set -eu
here=$(cd "$(dirname "$0")" && pwd); work=$1
p=$(mktemp -d "$work/payload.XXXXXX"); trap 'rm -rf "$p"' EXIT
mkdir -p "$p/bin" "$p/lib" "$p/guests"
install -m 0755 "$HELPER" "$p/arca-fc-helper"
install -m 0755 "$FIRECRACKER/firecracker" "$FIRECRACKER/jailer" "$p/"
install -m 0644 "$KERNEL" "$p/vmlinux"
cp -r "$here/node" "$p/node"
# This host's libraries and loader go along: nft always needs them, and the daemon does if it was linked against
# /payload/lib, as README.md says. The machine's own may be older.
libraries() { ldd "$1" | grep -o '/[^ ]*' | grep -v '^/payload' | while read -r lib; do cp -L "$lib" "$p/lib/"; done; }
install -m 0755 "$ARCA" "$p/bin/arca"; libraries "$ARCA"
if [ -n "${OLD_ARCA:-}" ]; then
  mkdir "$p/old"
  install -m 0755 "$OLD_ARCA" "$p/old/arca"; libraries "$OLD_ARCA"
  install -m 0755 "$OLD_HELPER" "$p/old/arca-fc-helper"
fi
nft=$(readlink -f "$(command -v nft)")
install -m 0755 "$nft" "$p/lib/nft.bin"; libraries "$nft"
printf '#!/bin/sh\nexec /payload/lib/ld-linux-x86-64.so.2 --library-path /payload/lib /payload/lib/nft.bin "$@"\n' > "$p/bin/nft"
chmod 0755 "$p/bin/nft"
# An app never starts here, but the daemon's settings name its images.
for image in workload empty; do mke2fs -q -t ext4 "$p/$image.ext4" 4M; done

guest() { # KIND SIZE
  root=$p/root; rm -rf "$root"
  mkdir -p "$root/bin" "$root/dev" "$root/etc" "$root/proc" "$root/run" "$root/sbin" "$root/sys"
  install -m 0755 "$BUSYBOX" "$root/bin/busybox"; ln -s busybox "$root/bin/sh"
  install -m 0755 "$here/guest-init" "$root/sbin/init"
  echo "$1" > "$root/etc/kind"; : > "$root/records"
  head -c 12M /dev/urandom > "$root/fill"
  sha256sum < "$root/fill" > "$root/etc/fill.sha256"
  # Data far apart, with holes in the file and in the disk around it.
  if [ "$1" = holes ]; then
    truncate -s 300M "$root/sparse"
    for at in 0 100 299; do head -c 1M /dev/urandom | dd of="$root/sparse" bs=1M seek=$at conv=notrunc status=none; done
  fi
  mke2fs -q -t ext4 -E root_owner=0:0 -d "$root" "$p/guests/$1.ext4" "$2"
  rm -rf "$root"
}
for kind in plain fixed slow late silent deaf dies stubborn; do guest $kind 64M; done
guest holes 512M
size=$(du -sm "$p" | cut -f1)
rm -f "$work/payload.img"
mke2fs -q -t ext4 -d "$p" "$work/payload.img" $((size + size / 8 + 64))M
