#!/bin/sh
# The root half of a private test Arca that runs Void spaces, beside an Arca that already runs on this machine.
#
#   sudo tools/void-space/root.sh install <user>   once, before the first space
#   sudo tools/void-space/root.sh remove           puts the machine back
#
# Why it exists: `arca-fc-helper` run as root reads one settings file, /etc/arca/firecracker.json, and `reconcile`, which
# every Arca runs when it starts, ends the machines of each pool its caller does not list. Two Arcas on the same settings
# would end each other's machines. So this gives the test Arca its own jails, store, images and jail users, and a wrapper
# that shows the helper the test settings inside a mount namespace of its own. /etc/arca/firecracker.json on the host is
# never written.
#
# What `install` adds: /opt/arca-void-space (programs copied from the installed runtime), /var/lib/arca-void-space, and one
# sudo rule that lets <user> run the wrapper for the pool `void-space` only. It starts nothing.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

RUNTIME=/opt/arca-fc-runtime
PROGRAMS=/opt/arca-void-space
DATA=/var/lib/arca-void-space
RULE=/etc/sudoers.d/arca-void-space
HELPER=$PROGRAMS/helper
# space.py uses the same three values.
POOL=void-space
SUBNET=10.219.0.0/28
RANGE=0
# The one address the pool's rules let a guest call. It is a documentation address (RFC 5737): nothing answers there.
NOWHERE=192.0.2.53

die() {
	echo "root.sh: $*" >&2
	exit 1
}

[ "$(id -u)" = 0 ] || die "run it with sudo"

install_all() {
	user=${1:-}
	case "$user" in
	'' | root | *[!a-z0-9_-]*) die "usage: root.sh install <user>" ;;
	esac
	gid=$(id -g "$user")
	for path in "$PROGRAMS" "$DATA" "$RULE"; do
		[ ! -e "$path" ] || die "$path is already there: run 'root.sh remove' first"
	done
	for file in arca-fc-helper firecracker jailer images/vmlinux images/workload.ext4 images/empty.ext4; do
		[ -f "$RUNTIME/$file" ] || die "$RUNTIME/$file is missing"
	done
	[ -f /etc/arca/firecracker.json ] || die "/etc/arca/firecracker.json is missing: the wrapper mounts over it"

	# A half-finished install is taken away again.
	trap 'rm -rf "$PROGRAMS" "$DATA" "$RULE"' EXIT
	mkdir "$PROGRAMS" "$DATA" "$DATA/jails" "$DATA/store" "$DATA/images"
	for file in arca-fc-helper firecracker jailer; do
		install -o root -g root -m 0755 "$RUNTIME/$file" "$PROGRAMS/$file"
	done
	for file in vmlinux workload.ext4 empty.ext4; do
		cp --sparse=always "$RUNTIME/images/$file" "$DATA/images/$file"
		chmod 0644 "$DATA/images/$file"
	done

	cat >"$PROGRAMS/firecracker.json" <<EOF
{"firecracker":"$PROGRAMS/firecracker","jailer":"$PROGRAMS/jailer","jails":"$DATA/jails","store":"$DATA/store","images":"$DATA/images","workspaceStorage":"local","uidBase":1010000000,"gid":$gid}
EOF

	cat >"$HELPER" <<EOF
#!/bin/sh
# Made by tools/void-space/root.sh. Runs arca-fc-helper on the test Arca's own settings.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if [ "\${1:-}" = purge ]; then
	# After the last space: end what is left of the pool, then drop its snapshots and published images.
	"\$0" reconcile
	find $DATA/store -mindepth 1 -delete
	find $DATA/images -mindepth 1 ! -name vmlinux ! -name workload.ext4 ! -name empty.ext4 -delete
	exit 0
fi
# shellcheck disable=SC2016
exec unshare --mount --propagation private sh -euc '
	mount --bind $PROGRAMS/firecracker.json /etc/arca/firecracker.json
	exec $PROGRAMS/arca-fc-helper "\$@"
' arca-fc-helper "\$@"
EOF
	chmod 0755 "$HELPER"

	{
		echo "# Made by tools/void-space/root.sh"
		for args in \
			"store" "purge" "reconcile" "reconcile $POOL" "list $POOL" "net-down $POOL" \
			"cx-net-up $POOL $SUBNET $RANGE $NOWHERE" \
			"key $POOL *" "jail-boot $POOL *" "jail-restore $POOL *" "jail-image $POOL *" \
			"keep $POOL *" "end $POOL *" "prune $POOL *" \
			"workload-volume $POOL *" "workload-volume-remove $POOL *" "publish-workload-image *"; do
			echo "$user ALL=(root) NOPASSWD: $HELPER $args"
		done
	} >"$PROGRAMS/sudoers"
	chmod 0440 "$PROGRAMS/sudoers"
	visudo -cqf "$PROGRAMS/sudoers" || die "the sudo rule does not parse"

	# The proof that the wrapper reads the test settings and not the host's, before anyone may call it.
	"$HELPER" store | grep -qF "$DATA/store" || die "the wrapper does not read the test settings"
	mv "$PROGRAMS/sudoers" "$RULE"
	trap - EXIT
	echo "Installed. $user may now run spaces in the pool $POOL. Undo: root.sh remove"
}

remove_all() {
	if [ -x "$HELPER" ]; then
		"$HELPER" purge || die "a space could not be ended; nothing was removed"
	fi
	rm -f "$RULE"
	rm -rf "$PROGRAMS" "$DATA"
	echo "Removed."
}

case "${1:-}" in
install) install_all "${2:-}" ;;
remove) remove_all ;;
*) die "usage: root.sh install <user> | remove" ;;
esac
