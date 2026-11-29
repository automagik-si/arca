#!/bin/sh
# Downloads Firecracker's pinned release, checks the archive against its pinned SHA-256 and only then installs
# `firecracker` and `jailer` (the names the root helper's settings point at). Run as root on the host that runs the
# Firecracker launcher; DEST is the folder they go to (default /usr/local/bin).
#
#   images/firecracker/fetch.sh [DEST]
#
# The checksum is the release's own (firecracker-v1.18.0-x86_64.tgz.sha256.txt), which GitHub's asset digest of the
# same file matches. A new release changes VERSION and SHA256 here, and with them every class's snapshot key.
set -eu

VERSION=v1.18.0
ARCH=$(uname -m)
case "$ARCH" in
x86_64) SHA256=1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd ;;
*)
	echo "fetch.sh: no pinned checksum for $ARCH" >&2
	exit 1
	;;
esac
DEST=${1:-/usr/local/bin}
URL="https://github.com/firecracker-microvm/firecracker/releases/download/$VERSION/firecracker-$VERSION-$ARCH.tgz"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
curl -fsSL --proto '=https' --retry 3 -o "$WORK/release.tgz" "$URL"
echo "$SHA256  $WORK/release.tgz" | sha256sum -c --quiet -
mkdir "$WORK/release"
tar -xzf "$WORK/release.tgz" -C "$WORK/release"
FROM="$WORK/release/release-$VERSION-$ARCH"
mkdir -p "$DEST"
for program in firecracker jailer; do
	install -m 0755 "$FROM/$program-$VERSION-$ARCH" "$DEST/$program.new"
	if [ "$(id -u)" = 0 ]; then
		chown root:root "$DEST/$program.new"
	fi
	mv -f "$DEST/$program.new" "$DEST/$program"
done
"$DEST/firecracker" --version | head -n 1
"$DEST/jailer" --version | head -n 1
