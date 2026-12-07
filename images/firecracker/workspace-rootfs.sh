#!/bin/bash
# Run on an amd64 Debian image builder with curl, debootstrap, e2fsprogs, jq, skopeo and umoci.
# Usage: workspace-rootfs.sh OUT.ext4 STATIC_AGENT NODE_TARBALL
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: $0 OUT.ext4 STATIC_AGENT NODE_TARBALL" >&2; exit 2; }
out=$1 agent=$2 node=$3
files=$(dirname -- "$(realpath -- "$0")")/workspace
# shellcheck source=workspace/workspace-release
source "$files/workspace-release"
version=3.192.0
revision=d2d15e6730f8e2b4fa608d480139f1511f83de5e
image=ghcr.io/automagik-si/automagik-server@sha256:61e2d7a6e2b66b395c4143a750fa9986bbcea40de22ea68fceb9bbd8d93e1ec2
umask 022
work=$(mktemp -d)
root=$work/root
trap 'rm -rf -- "$work"' EXIT

echo "Checking the Automagik server attestation"
# Keep the same pinned amd64 verifier as the QEMU workspace keeper.
curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 30 --max-time 600 \
  -o "$work/cosign" https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-linux-amd64
printf '%s  %s\n' 424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa "$work/cosign" | sha256sum -c -
chmod 0755 "$work/cosign"
HOME="$work" PATH="$work:$PATH" verify_provenance "$image" >/dev/null
printf '%s  %s\n' dbf5b8665dec15e59e6359a517fefb47b23fdb9152d8def975b9bca3dfc6d355 "$node" | sha256sum -c -
unpack_release "$image" "$work"
skopeo inspect --config "oci:$work/image:server" | jq -e --arg version "$version" --arg revision "$revision" '
  .os == "linux" and .architecture == "amd64" and
  .config.Labels["org.opencontainers.image.version"] == $version and
  .config.Labels["org.opencontainers.image.revision"] == $revision' >/dev/null
payload=$work/bundle/rootfs

debootstrap --arch=amd64 --variant=minbase \
  --include=systemd-sysv,iproute2,e2fsprogs,ca-certificates,curl,jq,git,ripgrep,tini,containernetworking-plugins,skopeo,umoci \
  trixie "$root" https://deb.debian.org/debian
install -d "$root"/{data,caller-keys,dsh-view,opt,nodejs,usr/lib/arca,usr/local/bin}
tar -xzf "$node" --strip-components=1 --no-same-owner -C "$root/nodejs"
for path in /opt/automagik /opt/apps /opt/am /opt/omni; do cp -a -- "$payload$path" "$root/opt/"; done
for tool in dsh pnpm pnpm-admission am herdr-core hc; do
  cp -a -- "$payload/usr/local/bin/$tool" "$root/usr/local/bin/"
done
chroot "$root" useradd -u 1000 -U -d /data -s /bin/bash workspace
install -D -m 0755 "$agent" "$root/usr/local/sbin/arca-fc-agent"
install -m 0755 "$work/cosign" "$root/usr/local/sbin/cosign"
install -m 0755 "$files/workspace" "$root/usr/lib/arca/workspace"
install -m 0644 "$files/workspace-release" "$root/usr/lib/arca/workspace-release"
printf '{"schema":1,"current":{"ref":"%s","version":"%s"}}\n' "$image" "$version" >"$root/usr/lib/arca/install.json"
install -m 0644 "$files/"*.service "$files/"*.socket "$files/"*.timer "$root/etc/systemd/system/"
mkdir -p "$root/etc/systemd/system/multi-user.target.wants"
ln -s ../arca-workspace-agent.service "$root/etc/systemd/system/multi-user.target.wants/"
for file in hosts hostname resolv.conf; do ln -sfn "/run/arca-etc/$file" "$root/etc/$file"; done
: >"$root/etc/machine-id"
cat >"$root/etc/fstab" <<'FSTAB'
/dev/vda / ext4 ro 0 0
tmpfs /tmp tmpfs mode=1777,nosuid,nodev 0 0
tmpfs /var/tmp tmpfs mode=1777,nosuid,nodev 0 0
tmpfs /var/log tmpfs mode=0755,nosuid,nodev 0 0
tmpfs /var/lib/systemd tmpfs mode=0755,nosuid,nodev 0 0
FSTAB
rm -rf "$root/var/lib/apt/lists/"*
size=$(du -sm "$root" | cut -f1)
mkfs.ext4 -q -F -m 0 -L arca-workspace -d "$root" "$out.part" "$((size + 256))M"
chmod 0444 "$out.part"
mv -f -- "$out.part" "$out"
sha256sum "$out"
