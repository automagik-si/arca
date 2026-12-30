#!/bin/sh
# Runs as root in each disposable machine: set up the helper, then run what
# the proof sends over a private virtio port.
export PATH=/payload/bin:$PATH
mkdir -p /var/lib/arca-fc
mountpoint -q /var/lib/arca-fc || mount /dev/disk/by-id/virtio-data /var/lib/arca-fc
mkdir -p /etc/arca /var/lib/arca-fc/jails /var/lib/arca-fc/store/.vm-imports /var/lib/arca-fc/images /run/proof
chmod 0700 /var/lib/arca-fc/store/.vm-imports
[ -e /var/lib/arca-fc/images/vmlinux ] || install -m 0444 /payload/vmlinux /var/lib/arca-fc/images/vmlinux
[ -e /usr/local/sbin/firecracker ] || install -m 0755 /payload/firecracker /payload/jailer /usr/local/sbin/
cat > /etc/arca/firecracker.json <<J
{"firecracker":"/usr/local/sbin/firecracker","jailer":"/usr/local/sbin/jailer","jails":"/var/lib/arca-fc/jails","store":"/var/lib/arca-fc/store","images":"/var/lib/arca-fc/images","workspaceStorage":"local","uidBase":200000,"gid":200000}
J
sync
ip link set lo up
nic=$(ls /sys/class/net | grep -v lo | head -1)
ip addr add "10.99.0.$HOST_NUMBER/24" dev "$nic"; ip link set "$nic" up
echo 1 > /proc/sys/net/ipv4/ip_forward
setsid /payload/busybox nc -ll -p 53 -e /payload/busybox true < /dev/null > /dev/null 2>&1 &
exec 3<> /dev/virtio-ports/proof
echo "READY $(cat /proc/sys/kernel/random/boot_id)" >&3
while read -r line <&3; do
  out=$(echo "$line" | base64 -d | sh 2>&1); code=$?
  echo "$code $(printf '%s' "$out" | base64 -w0)" >&3
done
