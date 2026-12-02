#!/bin/bash
# Run on an amd64 Debian image builder with debootstrap, Docker, cosign and e2fsprogs.
# Usage: workspace-rootfs.sh OUT.ext4 STATIC_AGENT NODE_TARBALL
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: $0 OUT.ext4 STATIC_AGENT NODE_TARBALL" >&2; exit 2; }
out=$1 agent=$2 node=$3
files=$(dirname -- "$(realpath -- "$0")")/workspace
version=3.178.36
revision=49cef854290810012c8af64da9c8b6e4318d89dc
image=ghcr.io/automagik-si/automagik-server@sha256:341be52e7d2876bf7b19d7850f3895f009e0a5e77da4e13504752135f23d9d8f
umask 022
work=$(mktemp -d)
root=$work/root
container=
cleanup() {
  if [[ -n $container ]]; then docker rm "$container" >/dev/null; fi
  rm -rf "$work"
}
trap cleanup EXIT

echo "Checking the Automagik server attestation"
cosign verify-attestation --type slsaprovenance1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/automagik-si/automagik/' \
  "$image" >/dev/null
printf '%s  %s\n' dbf5b8665dec15e59e6359a517fefb47b23fdb9152d8def975b9bca3dfc6d355 "$node" | sha256sum -c -
docker pull --platform linux/amd64 "$image"
[[ $(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$image") == "$version $revision" ]]
container=$(docker create --platform linux/amd64 "$image")

debootstrap --arch=amd64 --variant=minbase \
  --include=systemd-sysv,iproute2,e2fsprogs,ca-certificates,curl,jq,git,ripgrep,tini \
  trixie "$root" https://deb.debian.org/debian
install -d "$root"/{data,caller-keys,dsh-view,opt,nodejs,usr/lib/arca,usr/local/bin}
tar -xzf "$node" --strip-components=1 --no-same-owner -C "$root/nodejs"
for path in /opt/automagik /opt/apps /opt/am; do docker cp "$container:$path" "$root/opt/"; done
for tool in dsh pnpm pnpm-admission am herdr-core hc; do
  docker cp "$container:/usr/local/bin/$tool" "$root/usr/local/bin/"
done
chroot "$root" useradd -u 1000 -U -d /data -s /bin/bash workspace
install -D -m 0755 "$agent" "$root/usr/local/sbin/arca-fc-agent"
install -m 0755 "$files/workspace" "$root/usr/lib/arca/workspace"
install -m 0644 "$files/"*.service "$files/"*.socket "$root/etc/systemd/system/"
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
