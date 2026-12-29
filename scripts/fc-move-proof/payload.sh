#!/bin/sh
# payload.sh WORK: build WORK/payload from the static binaries in TARGET, a
# Firecracker release directory, a guest kernel, a static busybox and nft.
set -eu
here=$(cd "$(dirname "$0")" && pwd); p=$1/payload
mkdir -p "$p/bin" "$p/lib"
install -m 0755 "$TARGET/arca-fc-helper" "$TARGET/examples/move_rig" "$FIRECRACKER/firecracker" "$FIRECRACKER/jailer" "$BUSYBOX" "$p/"
install -m 0644 "$KERNEL" "$p/vmlinux"
install -m 0755 "$here/node.sh" "$p/node.sh"
# The machine image has no nft and no strace. Bring this host's with the libraries they need.
for tool in nft strace; do
  file=$(readlink -f "$(command -v $tool)")
  install -m 0755 "$file" "$p/lib/$tool"
  ldd "$file" | grep -o '/[^ ]*' | while read -r lib; do cp -L "$lib" "$p/lib/"; done
  printf '#!/bin/sh\nexec /payload/lib/ld-linux-x86-64.so.2 --library-path /payload/lib /payload/lib/%s "$@"\n' $tool > "$p/bin/$tool"
  chmod 0755 "$p/bin/$tool"
done
root=$(mktemp -d "$1/guest.XXXXXX")
mkdir -p "$root/bin" "$root/dev" "$root/etc" "$root/proc" "$root/sys" "$root/tmp"
cp "$BUSYBOX" "$root/bin/busybox"; ln -s busybox "$root/bin/sh"
install -m 0755 "$here/guest-init" "$root/init"
mke2fs -q -t ext4 -E root_owner=0:0 -d "$root" "$p/guest.ext4" "${GUEST_DISK:-256M}"
