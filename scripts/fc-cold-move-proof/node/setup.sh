#!/bin/sh
# Runs as root at every boot of a disposable machine: make it a node without
# Incus, as Arca's own image does, and serve what the proof sends.
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
engine=/var/lib/arca-engine
if [ ! -e /etc/arca/ready ]; then
  mkdir -p "$engine" /etc/arca
  echo "/dev/disk/by-id/virtio-data $engine xfs defaults 0 0" >> /etc/fstab
  echo "/dev/disk/by-id/virtio-payload /payload ext4 ro 0 0" >> /etc/fstab
  systemctl daemon-reload; mount "$engine"
  useradd --system --user-group --groups kvm --home-dir /var/lib/arca --shell /usr/sbin/nologin arca
  install -d -o arca -g arca -m 0700 /var/lib/arca /var/lib/arca/tokens
  install -d -g arca -m 0750 "$engine/images" "$engine/jails" "$engine/store"
  install -d -m 0700 "$engine/store/.vm-imports"
  install -m 0444 /payload/vmlinux /payload/workload.ext4 /payload/empty.ext4 "$engine/images/"
  install -m 0755 /payload/firecracker /payload/jailer /payload/arca-fc-helper /usr/local/sbin/
  install -m 0755 /payload/bin/* /usr/local/bin/
  install -m 0755 /payload/node/gate.sh /usr/local/bin/helper-gate
  cat > /etc/arca/firecracker.json <<J
{"firecracker":"/usr/local/sbin/firecracker","jailer":"/usr/local/sbin/jailer","jails":"$engine/jails","store":"$engine/store","images":"$engine/images","workspaceStorage":"local","uidBase":200000,"gid":$(id -g arca)}
J
  cat > /etc/sudoers.d/arca <<J
Defaults:arca env_reset
Defaults:arca secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
arca ALL=(root) NOPASSWD: /usr/local/sbin/arca-fc-helper
J
  chmod 0440 /etc/sudoers.d/arca
  cat > /etc/systemd/system/arca.service <<J
[Unit]
Description=Arca node
RequiresMountsFor=/var/lib/arca $engine /payload
[Service]
User=arca
Group=arca
SupplementaryGroups=kvm
ExecStart=/usr/local/bin/arca serve --config /etc/arca/node.json
Restart=on-failure
RestartSec=5s
RuntimeDirectory=arca
RuntimeDirectoryMode=0700
UMask=0077
[Install]
WantedBy=multi-user.target
J
  cat > /etc/systemd/system/arca-link.service <<J
[Unit]
Description=Arca node link
RequiresMountsFor=/var/lib/arca /payload
After=arca.service
Wants=arca.service
[Service]
User=arca
Group=arca
UMask=0077
ExecStart=/usr/local/bin/arca link serve --config /etc/arca/node.json
Restart=on-failure
RestartSec=5s
[Install]
WantedBy=multi-user.target
J
  # Everything that starts a guest is in place before the daemon can start by itself at the next boot.
  printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/90-proof.conf
  sysctl -q -p /etc/sysctl.d/90-proof.conf
  touch /etc/arca/ready; sync
fi
install -d -o arca -g arca -m 0755 /run/proof /run/proof/hold /run/proof/held /run/proof/looks
nic=$(basename /sys/class/net/en*)
ip link set lo up; ip addr add "10.99.0.$NODE_NUMBER/24" dev "$nic" 2>/dev/null || true; ip link set "$nic" up
exec python3 -u /payload/node/agent.py
