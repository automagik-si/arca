#!/bin/sh
# Install Automagik Arca as a read-only node for the user who runs this, in one command.
#
#   sh install.sh                      install, or upgrade in place, the release named below
#   sh install.sh --version <version>  the same, for another release
#   sh install.sh --no-door            the same, and the node opens no TCP port: no HTTP MCP door, now or on a later run
#   sh install.sh --door               the same, and the door is opened again after an earlier --no-door
#   sh install.sh --enable-changes     the same, and then the node may make changes, each only after the owner
#                                      approves it with a passkey: it runs `arca init --enable-changes --yes`
#   sh install.sh --install-incus     install and configure Incus with sudo if this user cannot reach it
#   sh install.sh --open              open the first-access UI when the node is ready
#   sh install.sh --uninstall          remove the program and the service this script installed
#   sudo sh install.sh --fc-helper     install or replace the root helper of Firecracker microVMs, arca-fc-helper, and
#                                      nothing else (see "The root helper" below)
#   sh install.sh --help
#
# It leaves what the quickstart, docs/QUICKSTART.md ("By hand"), leaves:
#
#   ~/.local/bin/arca                        the program, checked against the release's SHA256SUMS
#   ~/.config/arca/node.json                 the quickstart's smallest config; it names no kernel project, so the node
#                                            only reads: it sends Incus nothing but GET. It opens the HTTP MCP door
#                                            on this machine only: 127.0.0.1, port 7471 or the next free one
#   ~/.config/arca/tokens/                   mode 0700; holds the hash of the one token
#   ~/.config/arca/assistant-1.secret        one `viewer` token, readable by this user only; never printed
#   ~/.local/state/arca-node/                mode 0700; the node's state
#   ~/.config/systemd/user/arca.service      where `systemctl --user` answers: the node as a service, enabled, started
#   ~/.local/state/arca-install/             this script's own note of the program it installed, for --uninstall
#
# Without --install-incus or --fc-helper it uses no sudo and writes only in this user's home and runtime directory (XDG_RUNTIME_DIR).
# It refuses root, but for --fc-helper, leaves configs it did not write alone, keeps tokens private, and asks for --version before putting an
# older program over a newer one. Commands take no input from the script stream, so `curl ... | sh` works.
#
# The one config it writes again is its own, letter for letter, from an earlier run, and only for the door: to add
# it when this run replaces a program from before the door with one that has it, to do what --door or --no-door
# asks, or to take the key out for an older program, which refuses a config that names it.
#
# The owner's no is kept. --no-door writes `"loopback": null` into the config, and a run without a flag never opens
# a door in a config that says null, nor in one that has been without a door under a program that has one.
#
# It starts a node only for a config it wrote, or through a service it wrote earlier, and only where it can ask the
# node afterwards what it is. For any other config it installs the program, starts nothing and says so.
#
# Templates. A node gets its service templates from `arca init`, not from this script. Where the node this script
# runs as a service already has them, an upgrade runs `arca templates install` for it: a template that is an
# earlier release's own file, byte for byte, becomes this release's, and the report names it. A template the owner
# edited is kept, and the report names it too, with the one command that replaces it. A node with no templates gets
# none here.
#
# The root helper. `arca-fc-helper` runs as root for a node with Firecracker microVMs, so only root replaces it, and
# only when it asks: `sudo sh install.sh --fc-helper`. That run checks the release's helper against SHA256SUMS, keeps
# the one before beside it as `arca-fc-helper.previous`, and prints the command that goes back. No other run writes it.
# It does nothing else, so it refuses every other word but --version. It also refuses a folder that others than root may
# write, a second run at the same time, and an older helper over a newer one unless --version names it.
# An upgrade of the program says when the helper on this machine is not that release's, unless it is a newer one.
#
# How it ends:
#   0   the node runs and answered `arca_status`, and Incus answers the node; or --fc-helper did its work
#   1   refused or failed; the words say what and how to continue
#   3   the program is installed and this script started no node; the words say why and give the one command
#
# A second run downloads the release again, replaces the program in place and restarts the service.
#
# Five values come from the environment: INCUS_SOCKET, the Incus socket when it is not /var/lib/incus/unix.socket
# (the name the Incus client itself reads); ARCA_INSTALL_FC_HELPER, the root helper's path when it is not
# /usr/local/sbin/arca-fc-helper; ARCA_INSTALL_WAIT, how many seconds to wait for the started node's first
# answer (30); and, for the tests, ARCA_INSTALL_RUN_ROOT, where per-user runtime directories live (/run/user), and
# ARCA_INSTALL_TCP_TABLES, the files that list this machine's TCP sockets (/proc/net/tcp and /proc/net/tcp6).
# Keep the script available for the group handoff even when the caller pipes it into sh.
# The inner script is also checked as POSIX shell.
copy_installer_source() {
    if command -v cat >/dev/null 2>&1; then
        command cat
    else
        # Let the normal preflight report a missing cat.
        while IFS= read -r source_line; do
            printf '%s\n' "$source_line"
        done
    fi
}

main() {
    installer_source=$(
        # Some shells use a temporary file to pass a large here-document.
        if [ -n "${HOME-}" ] && [ -d "$HOME" ] && [ -w "$HOME" ]; then
            TMPDIR=$HOME
            export TMPDIR
        fi
        copy_installer_source <<'ARCA_INSTALL_SCRIPT'
set -eu
installer_source=$1
shift
unset _ARCA_INSTALL_SOURCE

# The release this script installs. `--version` names another. The script never asks GitHub which release is the
# newest: each release carries its own copy of this script, with this line set to that release.
ARCA_VERSION=0.154.0

RELEASES=https://github.com/automagik-si/arca/releases
GUIDE=https://github.com/automagik-si/arca/blob/dev/docs/OPERATING.md
UNIT=arca.service
UNIT_MARK='# Automagik Arca: written by scripts/install.sh.'
# The two units the operating guide installs by hand. A user who has them already runs the node as a service.
GUIDE_UNITS='arca-watch.service arca-shim.service'
TOKEN_ID=assistant-1
# The first release whose program reads `listen.loopback`, the HTTP MCP door. An older program refuses a config that
# names the key, so for one this script writes the config without it.
DOOR_SINCE=0.11.0
# The ports the door may take, in this order: the first that nothing on this machine listens on.
DOOR_PORTS='7471 7472 7473 7474 7475 7476 7477 7478 7479 7480'
# The oldest glibc the published program starts on.
GLIBC_MAJOR=2
GLIBC_MINOR=34
# How this script ends when the program is installed and it started no node.
NOT_STARTED=3
# Every program this script starts, but for `arca` itself and `systemctl`, which is used only where it answers.
# --fc-helper also starts `chown` and `flock`.
INSTALL_PROGRAMS='uname id getconf curl sha256sum mktemp mkdir chmod mv rm cat ls find sleep expr'

tmp=
tmp_file=
problems=0

say() {
    printf '%s\n' "$*"
}

fail() {
    printf 'install: %s\n' "$1" >&2
    shift
    for line in "$@"; do
        printf '         %s\n' "$line" >&2
    done
    exit 1
}

# One thing that is missing, and how to fix it. The checks go on, so one run names everything.
problem() {
    problems=$((problems + 1))
    printf 'install: %s\n' "$1" >&2
    shift
    for line in "$@"; do
        printf '         %s\n' "$line" >&2
    done
}

usage() {
    cat <<EOF
Install Automagik Arca as a read-only node for this user.

  sh install.sh                      install, or upgrade in place, release $ARCA_VERSION
  sh install.sh --version VERSION    the same, for the release VERSION names (see $RELEASES)
  sh install.sh --uninstall          remove the program and the service; keep the config, the tokens and the state
  sh install.sh --fc-helper          as root (put sudo before it), install or replace the root helper of
                                     Firecracker microVMs, $fc_helper, and nothing else
  sh install.sh --help

It needs Linux on x86_64 or aarch64 with glibc $GLIBC_MAJOR.$GLIBC_MINOR or newer, curl, sha256sum, and an Incus this user can reach.
Without --install-incus or --fc-helper it uses no sudo and writes only in this user's home and runtime directory.
A program from release $DOOR_SINCE on answers MCP clients of this machine at http://127.0.0.1:PORT/mcp (PORT is
${DOOR_PORTS%% *}, or the next free one), with a token. It opens no address another machine can reach.

  sh install.sh --install-incus      if Incus is unreachable, set it up using sudo and apt on supported Debian/Ubuntu
  sh install.sh --open               open the first-access UI when a browser launcher is available
  sh install.sh --no-door            open no TCP port at all; a later run without a flag keeps it that way
  sh install.sh --door               open the door again
  sh install.sh --enable-changes     after installing, let the node make changes: what an assistant proposes runs
                                     only after you approve it with your passkey (it runs: arca init
                                     --enable-changes --yes, which names any token that does not wait for that).
                                     Without it the node only looks

It ends with 0 when the node runs and answered, with 1 when it refused or failed, and with $NOT_STARTED when the program
is installed and it started no node.
EOF
}

cleanup() {
    if [ -n "$tmp" ]; then
        rm -rf "${tmp:?}"
        tmp=
    fi
    if [ -n "$tmp_file" ]; then
        rm -f "${tmp_file:?}"
        tmp_file=
    fi
}

have() {
    command -v "$1" >/dev/null 2>&1
}

# Whether anything has this name, a link that points nowhere included.
exists() {
    [ -e "$1" ] || [ -L "$1" ]
}

number() {
    case $1 in
        '' | *[!0-9]*) return 1 ;;
    esac
    return 0
}

# A path this script may write into a JSON file and a systemd unit as it is: absolute, with no character that either
# would read as something else.
plain_path() {
    case $1 in
        /*) ;;
        *) return 1 ;;
    esac
    case $1 in
        *[[:space:]]* | *[[:cntrl:]]* | *\"* | *\'* | *\\* | *\$* | *%* | *\`*) return 1 ;;
    esac
    return 0
}

# Whether the directory $1 belongs to the user who runs this.
mine() {
    [ -n "$(find "$1/." -prune -user "$uid" 2>/dev/null)" ]
}

# Whether neither its group nor anyone else may write the directory $1.
closed() {
    [ -n "$(find "$1/." -prune ! -perm -020 ! -perm -002 2>/dev/null)" ]
}

# The first folder that others than root may write, of the folder $1 and those above it, or nothing. One above it may be
# shared as /tmp is, root's and sticky: nobody takes another's folder away there.
open_folder() {
    at=$1
    while :; do
        if ! { mine "$at" && closed "$at"; }; then
            if [ "$at" = "$1" ] || [ -z "$(find "$at/." -prune -user "$uid" -perm -1000 2>/dev/null)" ]; then
                printf '%s\n' "$at"
                return 0
            fi
        fi
        [ "$at" != / ] || return 0
        at=${at%/*}
        [ -n "$at" ] || at=/
    done
}

# The version the installed root helper says, or nothing: one from before helpers said it, or one that others than root
# may write, which is not run.
fc_helper_version() {
    [ -n "$(find "$fc_helper" -prune -user 0 ! -perm -020 ! -perm -002 2>/dev/null)" ] || return 0
    helper_said=$("$fc_helper" --version 2>/dev/null </dev/null) || return 0
    case $helper_said in
        'arca-fc-helper '*) printf '%s\n' "${helper_said#arca-fc-helper }" ;;
    esac
}

# The string value of the first "key":"value" in one line of compact JSON.
json_text() {
    case $1 in
        *"\"$2\":\""*) ;;
        *) return 1 ;;
    esac
    json_rest=${1#*"\"$2\":\""}
    printf '%s\n' "${json_rest%%\"*}"
}

# The names in the list `"$2":[...]` of the one-line JSON $1, as words with commas: `a, b`. Fails when $1 has no such
# list; prints nothing for an empty one. The names are file names, which hold no comma and no quote.
json_list() {
    case $1 in
        *"\"$2\":["*) ;;
        *) return 1 ;;
    esac
    json_rest=${1#*"\"$2\":["}
    json_rest=${json_rest%%]*}
    json_names=
    while [ -n "$json_rest" ]; do
        json_item=${json_rest%%,*}
        json_item=${json_item#\"}
        json_item=${json_item%\"}
        json_names=${json_names:+$json_names, }$json_item
        case $json_rest in
            *,*) json_rest=${json_rest#*,} ;;
            *) json_rest= ;;
        esac
    done
    printf '%s\n' "$json_names"
}

# The version in the line `arca --version` prints: "Automagik Arca <version> (<commit>, <target>)".
said_version() {
    case $1 in
        'Automagik Arca '*) ;;
        *) return 1 ;;
    esac
    said=${1#Automagik Arca }
    printf '%s\n' "${said%% *}"
}

# Whether version $1 is newer than version $2, in the order of semantic versioning: the three numbers first; then a
# release is newer than its pre-releases; then the pre-release's parts, numbers as numbers and words as words. A
# version this cannot read is not newer.
newer() {
    newer_a=${1%%+*}
    newer_b=${2%%+*}
    a_core=${newer_a%%-*}
    b_core=${newer_b%%-*}
    a_pre=
    b_pre=
    case $newer_a in
        *-*) a_pre=${newer_a#*-} ;;
    esac
    case $newer_b in
        *-*) b_pre=${newer_b#*-} ;;
    esac
    for _part in 1 2 3; do
        a_part=${a_core%%.*}
        b_part=${b_core%%.*}
        number "$a_part" || return 1
        number "$b_part" || return 1
        [ "$a_part" -le "$b_part" ] || return 0
        [ "$a_part" -ge "$b_part" ] || return 1
        case $a_core in
            *.*) a_core=${a_core#*.} ;;
            *) a_core=0 ;;
        esac
        case $b_core in
            *.*) b_core=${b_core#*.} ;;
            *) b_core=0 ;;
        esac
    done
    if [ -z "$a_pre" ]; then
        [ -n "$b_pre" ]
        return
    fi
    [ -n "$b_pre" ] || return 1
    while :; do
        a_part=${a_pre%%.*}
        b_part=${b_pre%%.*}
        if [ "$a_part" != "$b_part" ]; then
            if number "$a_part" && number "$b_part"; then
                [ "$a_part" -gt "$b_part" ]
                return
            fi
            # A number sorts before a word.
            number "$a_part" && return 1
            number "$b_part" && return 0
            LC_ALL=C expr "x$a_part" \> "x$b_part" >/dev/null
            return
        fi
        case $a_pre in
            *.*) a_pre=${a_pre#*.} ;;
            *) a_pre= ;;
        esac
        case $b_pre in
            *.*) b_pre=${b_pre#*.} ;;
            *) b_pre= ;;
        esac
        # The one with parts left over is the newer one.
        [ -n "$a_pre" ] || return 1
        [ -n "$b_pre" ] || return 0
    done
}

user_systemd() {
    have systemctl && systemctl --user show-environment >/dev/null 2>&1 </dev/null
}

# The first of the operating guide's units this user has, if any.
guide_unit() {
    for guide_name in $GUIDE_UNITS; do
        if exists "$unit_dir/$guide_name"; then
            printf '%s\n' "$guide_name"
            return 0
        fi
    done
    return 1
}

# Whether the unit file at this script's name is one this script wrote.
unit_is_ours() {
    unit_first=
    read -r unit_first <"$unit_file" || true
    case $unit_first in
        "$UNIT_MARK"*) return 0 ;;
    esac
    return 1
}

# Sets XDG_RUNTIME_DIR when the shell has none (a coding agent's shell often has none) and the usual directory is
# there. Fails when there is no runtime directory to use; the caller says why.
find_runtime_dir() {
    if [ -n "${XDG_RUNTIME_DIR-}" ]; then
        [ -d "$XDG_RUNTIME_DIR" ]
        return
    fi
    [ -n "$uid" ] || return 1
    runtime_guess="${ARCA_INSTALL_RUN_ROOT:-/run/user}/$uid"
    [ -d "$runtime_guess" ] || return 1
    XDG_RUNTIME_DIR=$runtime_guess
    export XDG_RUNTIME_DIR
    runtime_derived=1
}

# The config of the quickstart (docs/QUICKSTART.md), for this user and this machine. $1 is the door: a port, for the
# HTTP door on 127.0.0.1 and that port; `null`, for the owner's no, which the config states; or nothing, for a config
# that does not name the key. The text that does not name it is, letter for letter, what every release of this
# script before DOOR_SINCE wrote.
config_text() {
    case ${1-} in
        '') config_listen="{ \"unix\": \"$node_socket\" }" ;;
        null) config_listen="{ \"unix\": \"$node_socket\", \"loopback\": null }" ;;
        *) config_listen="{ \"unix\": \"$node_socket\", \"loopback\": \"127.0.0.1:$1\" }" ;;
    esac
    cat <<EOF
{
  "stateDir": "$state_dir",
  "incus": { "socket": "$incus_socket" },
  "listen": $config_listen,
  "tokens": { "hashDir": "$config_dir/tokens" },
  "kernel": { "droiddProjects": [] }
}
EOF
}

# Whether a TCP socket of this machine listens on port $1, on any address, read from the kernel's own tables: no
# connection is made. A table that cannot be read lists nothing.
port_taken() {
    port_hex=$(printf '%04X' "$1")
    for tcp_table in $tcp_tables; do
        [ -r "$tcp_table" ] || continue
        while read -r _slot local_address _remote tcp_state _rest; do
            case $local_address in
                *":$port_hex") [ "$tcp_state" != 0A ] || return 0 ;;
            esac
        done <"$tcp_table"
    done
    return 1
}

# The door's port: the first of DOOR_PORTS that nothing listens on.
free_door_port() {
    for door_try in $DOOR_PORTS; do
        if ! port_taken "$door_try"; then
            printf '%s\n' "$door_try"
            return 0
        fi
    done
    return 1
}

# Whether the program of version $1 reads `listen.loopback`: release DOOR_SINCE or a later one. A version this cannot
# read, and a pre-release of DOOR_SINCE, do not.
version_has_door() {
    [ "$1" = "$DOOR_SINCE" ] || newer "$1" "$DOOR_SINCE"
}

# Whether the program this run installed reads the key: its own version line says which release it is.
program_has_door() {
    door_program=$(said_version "$is") || return 1
    version_has_door "$door_program"
}

# Writes the config for the door $1 (see config_text), in one step.
put_config() {
    tmp_file=$(mktemp "$config_dir/.node.json.XXXXXX")
    config_text "$1" >"$tmp_file"
    mv -f "${tmp_file:?}" "${config:?}"
    tmp_file=
}

# ----------------------------------------------------------------------------------------------------------------------
# 1. The checks. Nothing is written before every one of them has passed.
# ----------------------------------------------------------------------------------------------------------------------

check_machine() {
    arch=x86_64
    for program in $INSTALL_PROGRAMS; do
        have "$program" || problem "the program \`$program\` is not on PATH." \
            "Install it with the machine's package manager, then run this again."
    done

    if have uname; then
        system=$(uname -s)
        machine=$(uname -m)
        [ "$system" = Linux ] || problem "this is $system, and Arca's published program is for Linux only." \
            "Run this on a Linux machine with Incus."
        case $machine in
            x86_64) arch=x86_64 ;;
            aarch64 | arm64) arch=aarch64 ;;
            *) problem "this machine is $machine, and Arca's published program is for x86_64 and aarch64 only." \
                "Run this on an x86_64 or aarch64 machine, or build Arca from source (docs/BUILDING.md, \"Build and test\")." ;;
        esac
    fi

    glibc=
    if have getconf; then
        glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null) || glibc=
    fi
    glibc=${glibc#glibc }
    glibc_major=${glibc%%.*}
    glibc_minor=${glibc#*.}
    glibc_minor=${glibc_minor%%.*}
    case "$glibc_major.$glibc_minor" in
        . | .* | *. | *[!0-9.]*)
            problem "this system does not say which glibc it has (\`getconf GNU_LIBC_VERSION\` gave no version)." \
                "Arca's published program needs glibc $GLIBC_MAJOR.$GLIBC_MINOR or newer: Enterprise Linux 9, Ubuntu 22.04, Debian 12, or newer." \
                "A system built on another C library, such as Alpine, cannot run it."
            glibc=
            ;;
        *)
            if [ "$glibc_major" -lt "$GLIBC_MAJOR" ] ||
                { [ "$glibc_major" -eq "$GLIBC_MAJOR" ] && [ "$glibc_minor" -lt "$GLIBC_MINOR" ]; }; then
                problem "this system has glibc $glibc, and Arca's published program needs $GLIBC_MAJOR.$GLIBC_MINOR or newer." \
                    "Use Enterprise Linux 9, Ubuntu 22.04, Debian 12, or newer."
            fi
            ;;
    esac
}

check_user() {
    if [ "$uid" = 0 ]; then
        problem "this is root, and Arca's node belongs to an ordinary user." \
            "A node that runs as root would hold more of the machine than it needs: it only has to reach Incus." \
            "Run this as the user who will own the node, in that user's own session, without sudo."
    fi
    if ! plain_path "$HOME"; then
        problem "the home directory \"$HOME\" is not a path this script can write into the config." \
            "It must be absolute and hold no space, quote, backslash, dollar, percent or backquote."
    elif [ ! -d "$HOME" ] || [ ! -w "$HOME" ]; then
        problem "the home directory $HOME is not a directory this user can write." \
            "Run this as the user who will own the node, with HOME set to that user's home."
    elif [ -n "$uid" ] && ! mine "$HOME"; then
        problem "the home directory $HOME belongs to another user, not to $user." \
            "Under sudo or su, HOME can stay the home of the user who called it, and the node would be installed there." \
            "Run this as the user who will own the node, in that user's own session."
    fi
}

check_runtime_dir() {
    if ! find_runtime_dir; then
        if [ -n "${XDG_RUNTIME_DIR-}" ]; then
            problem "XDG_RUNTIME_DIR is $XDG_RUNTIME_DIR, which is not a directory." \
                "The node's socket lives there. Unset it, or set it to this user's runtime directory, then run this again."
        else
            problem "XDG_RUNTIME_DIR is not set and ${ARCA_INSTALL_RUN_ROOT:-/run/user}/${uid:-YOUR_USER_NUMBER} does not exist." \
                "The node's socket lives in this user's runtime directory, which the system makes when the user logs in." \
                "Log in as this user (a console or ssh session), or have the machine's administrator keep the" \
                "directory without a session (\`loginctl enable-linger $user\`), then run this again."
        fi
        return 0
    fi
    node_socket=$XDG_RUNTIME_DIR/arca.sock
    if ! plain_path "$XDG_RUNTIME_DIR"; then
        problem "the runtime directory \"$XDG_RUNTIME_DIR\" is not a path this script can write into the config." \
            "It must be absolute and hold no space, quote, backslash, dollar, percent or backquote."
    elif ! mine "$XDG_RUNTIME_DIR" || ! closed "$XDG_RUNTIME_DIR"; then
        problem "the runtime directory $XDG_RUNTIME_DIR is not this user's alone:" \
            "$(ls -ldn "$XDG_RUNTIME_DIR/." 2>/dev/null || echo "(it cannot be listed)")" \
            "The node's socket lives there, and whoever else may write the directory could put their own in its place." \
            "Set XDG_RUNTIME_DIR to this user's own runtime directory (mode 0700; /run/user/${uid:-YOUR_USER_NUMBER} on most systems)."
    elif [ ! -w "$XDG_RUNTIME_DIR" ]; then
        problem "this user cannot write the runtime directory $XDG_RUNTIME_DIR." \
            "The node's socket lives there. Set XDG_RUNTIME_DIR to this user's own runtime directory."
    elif ! exists "$config" && [ "${#node_socket}" -gt 100 ]; then
        problem "the node's socket path $node_socket is longer than 100 characters." \
            "A unix socket path cannot be that long. Set XDG_RUNTIME_DIR to a shorter directory."
    fi
}

check_incus() {
    if ! plain_path "$incus_socket"; then
        problem "the Incus socket \"$incus_socket\" (INCUS_SOCKET) is not a path this script can write into the config." \
            "It must be absolute and hold no space, quote, backslash, dollar, percent or backquote."
    elif [ ! -S "$incus_socket" ]; then
        problem "there is no Incus socket at $incus_socket." \
            "Arca reads the machine through Incus. Install Incus and start it" \
            "(https://linuxcontainers.org/incus/docs/main/installing/), then run this again." \
            "If Incus listens on another socket, name it, with its path in place of SOCKET_PATH: INCUS_SOCKET=SOCKET_PATH sh install.sh"
    elif [ ! -r "$incus_socket" ] || [ ! -w "$incus_socket" ]; then
        problem "the user $user may not open the Incus socket $incus_socket:" \
            "$(ls -l "$incus_socket" 2>/dev/null || echo "(it cannot be listed)")" \
            "Add $user to the group that owns the socket (\`incus-admin\` on most installs), then log in again so" \
            "the new group applies. That step is the machine's administrator's: usermod -aG incus-admin $user"
    elif have curl && ! curl -fsS --max-time 10 --unix-socket "$incus_socket" -o /dev/null http://incus/1.0 </dev/null 2>/dev/null; then
        problem "the Incus socket $incus_socket is there, and nothing answers on it." \
            "Start Incus (on most installs the machine's administrator runs \`systemctl start incus\`), then run this again."
    fi
}

# Only the explicit --install-incus path calls this.
privileged() {
    command sudo "$@" </dev/null
}

incus_usable() {
    [ -S "$incus_socket" ] && [ -r "$incus_socket" ] && [ -w "$incus_socket" ] &&
        curl -fsS --max-time 10 --unix-socket "$incus_socket" -o /dev/null http://incus/1.0 </dev/null 2>/dev/null
}

incus_distribution() {
    os_id=
    os_suite=
    # Read os-release as data. The same parser is used with a fixture on the scratch machine.
    os_release=${ARCA_INSTALL_OS_RELEASE:-/etc/os-release}
    [ -r "$os_release" ] || return 1
    while IFS='=' read -r key value; do
        value=${value#\"}
        value=${value%\"}
        case $key in
            ID) os_id=$value ;;
            VERSION_CODENAME) os_suite=$value ;;
        esac
    done <"$os_release"
    case "$os_id:$os_suite" in
        ubuntu:jammy | ubuntu:noble | ubuntu:resolute | debian:bookworm | debian:trixie) return 0 ;;
        *) return 1 ;;
    esac
}

install_archive_file() {
    if exists "$2"; then
        # Reuse an identical file if an earlier run was interrupted between the key and source writes.
        if [ -L "$2" ] || [ ! -f "$2" ] ||
            ! archive_new_sum=$(sha256sum <"$1") || ! archive_old_sum=$(sha256sum <"$2") ||
            [ "$archive_new_sum" != "$archive_old_sum" ]
        then
            fail "An existing Zabbly apt file differs at $2. Check it before trying again."
        fi
    elif ! privileged install -m 0644 "$1" "$2"; then
        fail "Could not configure the signed Zabbly apt archive. Check /etc/apt before trying again."
    fi
}

add_zabbly_repository() {
    # The archive's published primary key, pinned independently of the download.
    fingerprint=4EFC590696CB15B87C73A3AD82CC8797C838DCFD
    have gpg || fail "Incus is missing from apt and gpg is needed to verify the Zabbly archive key." \
        "Install gnupg, or enable an Ubuntu/Debian archive that carries incus, and try again."
    have install || fail "--install-incus needs the install utility to add the Zabbly archive."
    tmp=$(mktemp -d "$HOME/.arca-incus.XXXXXX") || fail "Could not create a temporary directory for the Zabbly archive."
    curl -fsSL --proto '=https' --tlsv1.2 --max-time 30 -o "$tmp/zabbly.asc" https://pkgs.zabbly.com/key.asc </dev/null ||
        fail "Could not download the Zabbly archive key over HTTPS; check the network and try again."
    key_listing=$(gpg --no-options --homedir "$tmp" --batch --with-colons --show-keys "$tmp/zabbly.asc" 2>/dev/null) ||
        fail "Could not read the Zabbly archive key; no repository was added."
    primary_count=0
    primary_fingerprint=
    while IFS=: read -r record _a _b _c _d _e _f _g _h field _rest; do
        case $record in
            pub) primary_count=$((primary_count + 1)) ;;
            fpr) [ -n "$primary_fingerprint" ] || primary_fingerprint=$field ;;
        esac
    done <<EOF_KEYS
$key_listing
EOF_KEYS
    [ "$primary_count" = 1 ] && [ "$primary_fingerprint" = "$fingerprint" ] ||
        fail "The Zabbly archive key fingerprint does not match; no repository was added."
    keyring=/etc/apt/keyrings/arca-zabbly-incus.asc
    source_list=/etc/apt/sources.list.d/arca-zabbly-incus.sources
    case $arch in
        x86_64) apt_arch=amd64 ;;
        aarch64) apt_arch=arm64 ;;
    esac
    cat >"$tmp/incus.sources" <<EOF_SOURCE
Types: deb
URIs: https://pkgs.zabbly.com/incus/stable
Suites: $os_suite
Components: main
Architectures: $apt_arch
Signed-By: $keyring
EOF_SOURCE
    privileged install -d -m 0755 /etc/apt/keyrings ||
        fail "Could not prepare the apt keyring directory. Check /etc/apt before trying again."
    install_archive_file "$tmp/zabbly.asc" "$keyring"
    install_archive_file "$tmp/incus.sources" "$source_list"
    cleanup
    privileged apt-get update || fail "apt-get update failed for the Zabbly archive. Check the apt output and retry."
}

bootstrap_incus() {
    [ "${_ARCA_INSTALL_SG_REEXEC:-0}" != 1 ] ||
        fail "Incus still cannot be reached after entering incus-admin." \
            "Check the socket path and permissions, then rerun with --install-incus."
    have sudo || fail "--install-incus needs sudo to install or configure Incus." \
        "Install sudo or ask your administrator to configure Incus, then run the installer again."
    if ! incus_distribution || ! have apt-get || ! have apt-cache; then
        fail "--install-incus needs a supported Debian or Ubuntu Linux with apt-get." \
            "Use Ubuntu 22.04, 24.04 or 26.04 LTS, Debian 12 or 13, or configure Incus before running the installer."
    fi
    if ! have systemctl || ! have sg; then
        fail "--install-incus needs systemctl and sg." \
            "Install the systemd and login utilities, or ask your administrator to configure Incus."
    fi
    user=$(id -un) || fail "Could not identify the current user for incus-admin."
    say "Setting up Incus with apt and the incus-admin group."
    if ! have incus || ! systemctl cat incus.service </dev/null >/dev/null 2>&1; then
        privileged apt-get update || fail "apt-get update failed. Check the apt output and retry."
        set --
        if ! apt-cache show incus </dev/null >/dev/null 2>&1; then
            add_zabbly_repository
        elif [ "$os_id" = debian ] &&
            ! apt-get -s install incus </dev/null >/dev/null 2>&1 &&
            apt-get -s -t "${os_suite}-backports" install incus </dev/null >/dev/null 2>&1
        then
            set -- -t "${os_suite}-backports"
        fi
        privileged apt-get install -y "$@" incus ||
            fail "The Incus apt package could not be installed. Check the apt output and retry."
        if ! have incus; then
            privileged apt-get install -y "$@" incus-client ||
                fail "The Incus client could not be installed. Check the apt output and retry."
        fi
    fi
    privileged systemctl enable --now incus.socket incus.service ||
        fail "Could not enable and start Incus. Check systemctl status incus.socket incus.service."
    privileged incus admin waitready --timeout=30 ||
        fail "Incus did not become ready. Check journalctl -u incus.service, then retry."
    # Incus 6.0.0 has no --columns here. The C locale keeps MANAGED values stable.
    if ! pools=$(privileged incus --force-local storage list --format csv) ||
        ! networks=$(privileged env LC_ALL=C incus --force-local network list --format csv)
    then
        fail "Could not inspect Incus storage and networks. Check the daemon and retry."
    fi
    managed_network=no
    csv_quoted=
    while IFS= read -r network_row; do
        # Discard quoted CSV text so its commas and newlines cannot change the third field.
        continuation=$csv_quoted
        network_fields=
        while [ "${network_row#*\"}" != "$network_row" ]; do
            if [ -z "$csv_quoted" ]; then
                network_fields=$network_fields${network_row%%\"*}
                csv_quoted=1
            else
                csv_quoted=
            fi
            network_row=${network_row#*\"}
        done
        [ -z "$continuation" ] || continue
        [ -n "$csv_quoted" ] || network_fields=$network_fields$network_row
        case $network_fields in
            *,*,*)
                network_fields=${network_fields#*,}
                network_fields=${network_fields#*,}
                if [ "${network_fields%%,*}" = YES ]; then
                    managed_network=yes
                    break
                fi
                ;;
        esac
    done <<EOF_NETWORKS
$networks
EOF_NETWORKS
    if [ -z "$pools" ] && [ "$managed_network" = no ]; then
        privileged incus admin init --minimal ||
            fail "Incus minimal initialization failed. Check the Incus output and retry."
    fi
    privileged usermod -aG incus-admin "$user" ||
        fail "Could not add this user to incus-admin. Check the group and retry."
    group_launch=1
    if [ ! -r "$incus_socket" ] || [ ! -w "$incus_socket" ]; then
        # Only version and flags from the parser are interpolated. Each belongs to a fixed shell-safe alphabet.
        reexec_flags=--install-incus
        [ "$version_named" = 0 ] || reexec_flags="$reexec_flags --version=$version"
        [ -z "$door_flag" ] || reexec_flags="$reexec_flags --$door_flag"
        [ "$enable_flag" = 0 ] || reexec_flags="$reexec_flags --enable-changes"
        [ "$open_flag" = 0 ] || reexec_flags="$reexec_flags --open"
        export _ARCA_INSTALL_SG_REEXEC=1 _ARCA_INSTALL_SOURCE="$installer_source"
        say "Continuing the installer in incus-admin."
        # shellcheck disable=SC2016
        exec sg incus-admin -c 'exec /bin/sh -c "$_ARCA_INSTALL_SOURCE" arca-install "$_ARCA_INSTALL_SOURCE" '"$reexec_flags" </dev/null
    fi
    incus_usable || fail "Incus was configured but does not answer on the configured socket." \
        "Check INCUS_SOCKET and systemctl status incus.socket incus.service, then retry."
}

first_access() {
    [ "$answered" = 1 ] && [ -n "$door_url" ] && [ -z "$door_shut" ] || return 0
    door_origin=${door_url%/mcp}
    case $status in
        *'"loopback":{"addr":"'"${door_origin#http://}"'","open":true'*) ;;
        *) return 0 ;;
    esac
    onboard_url=$door_origin/onboard
    # An explicitly selected older release may have an MCP door without an onboarding page.
    curl -fsS --noproxy '*' --max-time 2 -o /dev/null "$onboard_url" </dev/null 2>/dev/null || return 0
    say "First-access UI: $onboard_url"
    if have xdg-open && { [ "$open_flag" = 1 ] || [ -n "${DISPLAY-}${WAYLAND_DISPLAY-}" ]; }; then
        xdg-open "$onboard_url" </dev/null >/dev/null 2>&1 &
    fi
}

check_units() {
    if guide_name=$(guide_unit); then
        problem "this user already runs Arca as a service set up by hand: $unit_dir/$guide_name is there." \
            "This script sets up a first read-only node, and it would replace the program that service runs." \
            "Upgrade that install by hand instead: step 1 of docs/QUICKSTART.md (\"By hand\"), then restart the service."
    elif exists "$unit_file" && ! unit_is_ours; then
        problem "$unit_file exists and this script did not write it." \
            "The installer's service has that name. Move that file away or rename your unit, then run this again."
    fi
}

# What is installed now. An older release is never put over a newer one unless `--version` asked for it.
check_installed() {
    was=
    was_version=
    if [ -x "$bin" ]; then
        was=$("$bin" --version 2>/dev/null </dev/null) || was=
        was_version=$(said_version "$was") || was_version=
    fi
    if [ -n "$was_version" ] && [ "$version_named" = 0 ] && newer "$was_version" "$version"; then
        problem "the program at $bin is $was_version, which is newer than $version, the release this script installs." \
            "This script does not put an older program over a newer one unless it is told to." \
            "To install $version all the same: sh install.sh --version $version"
    fi
}

# ----------------------------------------------------------------------------------------------------------------------
# 2. The program: one named release, checked against its SHA256SUMS, then put in place in one step.
# ----------------------------------------------------------------------------------------------------------------------

# The checksum that the SHA256SUMS in $tmp gives the file $1, or nothing. SHA256SUMS lists files that are not downloaded.
checksum_of() {
    found=
    sum=
    while read -r sum name || [ -n "$sum" ]; do
        case $name in
            "$1" | "*$1") found=$sum ;;
        esac
        sum=
    done <"$tmp/SHA256SUMS"
    case $found in
        *[!0-9a-f]*) found= ;;
    esac
    [ "${#found}" -ne 64 ] || printf '%s\n' "$found"
}

# Downloads the file $asset of release $version into $tmp and checks it against the release's SHA256SUMS. Its checksum
# is then in $got. A file that is not the one SHA256SUMS names ends the script.
download_checked() {
    base="$RELEASES/download/v$version"
    say "Downloading $asset and SHA256SUMS from $base"
    for file in "$asset" SHA256SUMS; do
        # A download that stalls ends; it never hangs whoever waits for this script.
        curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 20 --max-time 900 \
            -o "$tmp/$file" "$base/$file" </dev/null ||
            fail "could not download $base/$file" \
                "Check that the release v$version exists ($RELEASES) and that this machine reaches github.com." \
                "Nothing was installed."
    done

    want=$(checksum_of "$asset")
    [ -n "$want" ] ||
        fail "the SHA256SUMS of release v$version has no checksum for $asset." "Nothing was installed."
    got=$(sha256sum <"$tmp/$asset")
    got=${got%% *}
    [ "$got" = "$want" ] ||
        fail "the checksum of the downloaded $asset is wrong." \
            "SHA256SUMS says $want" \
            "the file is    $got" \
            "Nothing was installed. Run this again; if it happens twice, do not use this download."
}

install_program() {
    asset="arca-$version-linux-$arch"

    mkdir -p "$bin_dir"
    # The download lands beside its destination: inside the home, and on the same file system, so the last step is a
    # rename and a running node keeps the program it started with.
    tmp=$(mktemp -d "$bin_dir/.arca-install.XXXXXX")
    download_checked

    chmod 0755 "$tmp/$asset"
    is=$("$tmp/$asset" --version </dev/null) ||
        fail "the downloaded program does not start on this machine (\`$asset --version\` failed)." \
            "Nothing was installed."
    mv -f "${tmp:?}/$asset" "${bin:?}"
    # Whether this machine's root helper is this release's: SHA256SUMS says which file that is. It is only looked at.
    fc_helper_other=
    want=$(checksum_of "arca-fc-helper-$version-linux-$arch")
    if [ -n "$want" ] && [ -f "$fc_helper" ] && [ -r "$fc_helper" ]; then
        fc_helper_is=$(sha256sum <"$fc_helper")
        # A newer one is right: the helper is replaced before Arca is.
        [ "${fc_helper_is%% *}" = "$want" ] || newer "$(fc_helper_version)" "$version" || fc_helper_other=1
    fi
    cleanup
    # This script's own note of what it put there: --uninstall removes the program only while it is still this file.
    mkdir -p "$note_dir"
    printf '%s  %s\n' "$got" "$bin" >"$note"

    if [ -z "$was" ]; then
        program_note="installed: $is"
    elif [ "$was" = "$is" ]; then
        program_note="installed again: $is"
    else
        program_note="replaced: $is (it was: $was)"
    fi
}

# ----------------------------------------------------------------------------------------------------------------------
# 3. The config and the token, only where there is no config.
# ----------------------------------------------------------------------------------------------------------------------

write_config() {
    door_port=
    door_note=
    door_moved=
    config_flag_note=
    if exists "$config"; then
        # A config this script would write letter for letter, with the door on one of its ports, with the owner's no,
        # or without the key, is its own from an earlier run. Any other is the user's: this script changes nothing
        # in it, says nothing about what it makes the node do, and starts no node for it.
        config_ours=0
        config_note="kept as it was: this script changes nothing in a config it did not write"
        config_has=$(cat "$config" 2>/dev/null) || config_has=
        door_has=
        if [ "$config_has" = "$(config_text '')" ]; then
            door_has=absent
        elif [ "$config_has" = "$(config_text null)" ]; then
            door_has=null
        else
            for door_try in $DOOR_PORTS; do
                if [ "$config_has" = "$(config_text "$door_try")" ]; then
                    door_has=$door_try
                    break
                fi
            done
        fi
        if [ -n "$door_has" ]; then
            config_ours=1
            config_note="kept as it was: the config this script writes, from an earlier run"
            settle_door "$door_has"
        elif [ -n "$door_flag" ]; then
            config_flag_note="--$door_flag changed nothing: this config is not one this script wrote. Its own word for no door is \"loopback\": null in \"listen\"."
        fi
        if exists "$token_file"; then
            token_note="kept as it was"
        else
            token_note="missing: this script mints no token for a config that exists"
        fi
        door_words
        return 0
    fi

    mkdir -p "$config_dir/tokens" "$state_dir"
    chmod 0700 "$config_dir/tokens" "$state_dir"

    # `serve` reads its tokens when it starts, so the token comes before the node. The config comes last: a run that
    # stops here leaves no config, and the next run starts this step again.
    if exists "$token_file"; then
        token_note="kept as it was"
    else
        "$bin" token mint --scope viewer --id "$TOKEN_ID" --hash-dir "$config_dir/tokens" --out "$token_file" \
            >/dev/null </dev/null ||
            fail "\`arca token mint\` failed; its own words are above." \
                "If it says a token with the id $TOKEN_ID exists, the token's file is gone and its hash is not:" \
                "remove $config_dir/tokens/$TOKEN_ID.hash and run this again."
        token_note="minted now, scope viewer"
    fi

    settle_door new
    config_ours=1
    config_note="written now: it names no kernel project, so the node only reads"
    door_words
}

# Decides the door of this script's own config and writes the config when the decision changes it. $1 is what the
# config says now: `new` (there is none yet), `absent` (it does not name the key), `null` (the owner's no) or a port.
#
#   --no-door              no door, written as null: the config itself says no, and no later run overrides it
#   --door                 a door, where there is none
#   neither, a new config  a door
#   neither, a port        kept
#   neither, null          kept: the owner said no
#   neither, absent        a door only when this run replaces a program from before the door with one that has it,
#                          and the owner has not said no; otherwise kept. A config without the key under a program
#                          that has the door is the owner's doing, or a run that found no free port: no run opens
#                          one there unasked.
#
# An older program refuses a config that names the key at all, so for one the key is left out, and a no is kept in
# this script's own note instead, for the run that installs a program that can hold it.
settle_door() {
    door_was=$1
    door_no=$note_dir/no-door
    case $door_flag in
        no-door) : >"$door_no" ;;
        door) rm -f "${door_no:?}" ;;
    esac
    door_want=$door_was
    if ! program_has_door; then
        # A no the owner wrote by hand has only the config to live in, and this program's config cannot hold it: it
        # goes into the note, as --no-door's does. A null is that no; so is a config without the key under a program
        # that had the door.
        if [ -z "$door_flag" ]; then
            if [ "$door_was" = null ] ||
                { [ "$door_was" = absent ] && [ -n "$was_version" ] && version_has_door "$was_version"; }; then
                : >"$door_no"
            fi
        fi
        door_want=absent
        door_note="none: this program is older than $DOOR_SINCE, the first release that has one"
    elif [ "$door_flag" = no-door ] || { [ -z "$door_flag" ] && exists "$door_no" && { [ "$door_was" = new ] || [ "$door_was" = absent ]; }; }; then
        door_want=null
    elif [ "$door_flag" = door ]; then
        case $door_was in
            new | absent | null) door_want=open ;;
        esac
    elif [ "$door_was" = new ]; then
        door_want=open
    elif [ "$door_was" = absent ] && [ -n "$was_version" ] && ! version_has_door "$was_version"; then
        door_want=open
    fi
    if [ "$door_want" = open ]; then
        if door_want=$(free_door_port); then
            door_moved=new
        else
            # Nothing is opened, and what the config said stays said.
            door_want=$door_was
            door_note="none: something listens on every port from ${DOOR_PORTS%% *} to ${DOOR_PORTS##* } on this machine"
        fi
    fi
    [ "$door_want" != new ] || door_want=absent

    if [ "$door_want" != "$door_was" ]; then
        case $door_want in
            absent) put_config '' ;;
            *) put_config "$door_want" ;;
        esac
        if [ "$door_was" != new ]; then
            case $door_want in
                absent) config_note="written again without the HTTP door's key: this program is older than $DOOR_SINCE and refuses a config that names it" ;;
                null) config_note="written again with no HTTP door (\"loopback\": null): --no-door asked for none" ;;
                *)
                    if [ "$door_flag" = door ]; then
                        config_note="written again with the HTTP door: --door asked for it"
                    else
                        config_note="written again: it was this script's own, from before the HTTP door; the door is all that was added"
                    fi
                    ;;
            esac
        fi
    fi
    case $door_want in
        absent)
            [ -n "$door_note" ] ||
                door_note="none: the config names no door, and this script opens none unasked in a config that has been without one. To open it: sh install.sh --door"
            ;;
        null) door_note="none: the config says so (\"loopback\": null). To open it: sh install.sh --door" ;;
        *) door_port=$door_want ;;
    esac
}

# What the report says about the door of a config that is this script's. A config that is not gets no line: this
# script says nothing about what such a config opens.
door_words() {
    door_url=
    [ -n "$door_port" ] || return 0
    door_url=http://127.0.0.1:$door_port/mcp
    door_note="$door_url, from this machine only"
    if [ "$door_moved" = new ] && [ "$door_port" != "${DOOR_PORTS%% *}" ]; then
        door_note="$door_note; port ${DOOR_PORTS%% *} was in use, so the next free one was taken"
    fi
}

# ----------------------------------------------------------------------------------------------------------------------
# 4. The service: only for a node this script can vouch for, and can ask afterwards.
# ----------------------------------------------------------------------------------------------------------------------

start_service() {
    # Without a token the node cannot be asked what it is, before or after, so nothing is started or restarted.
    if ! exists "$token_file"; then
        service=unasked
        service_note="nothing started: there is no token to ask the node with"
        return 0
    fi
    # A config this script did not write, and no service of this script's from an earlier run: the node is the
    # user's to start. It may be one that writes.
    if [ "$config_ours" = 0 ] && ! exists "$unit_file"; then
        if ask_once; then
            service=other
            service_note="none written: a node already answers for this config, and this script did not start it"
        else
            service=declined
            service_note="none written: this script starts no node for a config it did not write"
        fi
        return 0
    fi
    if ! user_systemd; then
        service=none
        service_note="none: \`systemctl --user\` does not answer in this session"
        return 0
    fi
    # A node that already answers for this config, started some other way (a terminal, a unit of the user's own),
    # holds the socket: a second one beside it could not start.
    if ! systemctl --user is-active --quiet "$UNIT" </dev/null && ask_once; then
        service=other
        service_note="none written: a node already answers for this config, and it is not this script's service"
        return 0
    fi

    service_command="$bin serve --config $config"
    # A running user manager keeps the groups it inherited at login. Let the unit acquire the group itself.
    # Keep this launcher on upgrades by the same installer until the unit is removed.
    group_marker='# Incus access: incus-admin launcher.'
    if [ "$group_launch" = 0 ] && [ -r "$unit_file" ]; then
        while IFS= read -r unit_line; do
            if [ "$unit_line" = "$group_marker" ]; then
                group_launch=1
                break
            fi
        done <"$unit_file"
    fi
    if [ "$group_launch" = 1 ]; then
        if ! sg_path=$(command -v sg) || ! plain_path "$sg_path"; then
            fail "The Arca service needs sg to acquire incus-admin. Install the login utilities and retry."
        fi
        group_marker="
$group_marker"
        service_command="$sg_path incus-admin -c \"exec '$bin' serve --config '$config'\""
    else
        group_marker=
    fi
    mkdir -p "$unit_dir"
    tmp_file=$(mktemp "$unit_dir/.$UNIT.XXXXXX")
    cat >"$tmp_file" <<EOF
$UNIT_MARK A second run rewrites this file, and \`install.sh --uninstall\` removes it.
# It runs the node that $config describes.$group_marker

[Unit]
Description=Automagik Arca node
StartLimitIntervalSec=600
StartLimitBurst=5

[Service]
Type=simple
ExecStart=$service_command
Restart=on-failure
RestartSec=10
UMask=0077

[Install]
WantedBy=default.target
EOF
    chmod 0644 "$tmp_file"
    mv -f "${tmp_file:?}" "${unit_file:?}"
    tmp_file=
    systemctl --user daemon-reload </dev/null ||
        fail "\`systemctl --user daemon-reload\` failed after $unit_file was written."
    systemctl --user enable "$UNIT" </dev/null >/dev/null 2>&1 ||
        fail "\`systemctl --user enable $UNIT\` failed." "Look at: systemctl --user status $UNIT"
    # `restart` starts a unit that is not running, and puts a running node on the program just installed.
    systemctl --user restart "$UNIT" </dev/null ||
        fail "\`systemctl --user restart $UNIT\` failed." \
            "Look at: systemctl --user status $UNIT" \
            "and:     journalctl --user -u $UNIT -n 50"
    service=unit
    service_note="$UNIT, a systemd user unit ($unit_file): enabled and started"
}

# ----------------------------------------------------------------------------------------------------------------------
# 5. The node's own answer, and how to connect an assistant.
# ----------------------------------------------------------------------------------------------------------------------

# One question to the node. The answer is one line of JSON; the token is read from its file by `arca` itself.
ask_once() {
    status=
    [ -e "$token_file" ] || return 1
    status=$("$bin" call arca_status --config "$config" --token-file "$token_file" 2>/dev/null </dev/null)
}

# The same, once a second until the node this script just started answers. A node it did not start is asked once.
ask_status() {
    tries=1
    [ "$service" = unit ] && tries=$wait_seconds
    while :; do
        if ask_once; then
            return 0
        fi
        tries=$((tries - 1))
        [ "$tries" -gt 0 ] || return 1
        sleep 1
    done
}

# --enable-changes: the one step from a node that only looks to one that may change things, taken by the program
# itself. This script reads no standard input, so the flag is the owner's yes, and init takes its own defaults. It is
# run only for the node this script runs as a service, which init then restarts and asks; its words are the report's.
enable_changes() {
    init_said=
    init_done=
    [ "$enable_flag" = 1 ] || return 0
    init_command="$bin init --enable-changes --yes --config $config"
    if [ "$service" != unit ]; then
        init_done=skipped
        init_said="This script runs \`arca init\` only for the node it runs as a service, and it started none here."
        return 0
    fi
    # The program says whether it has the step: one from before it would only print its usage.
    case $("$bin" --help 2>/dev/null </dev/null) in
        *'init --enable-changes'*) ;;
        *)
            init_done=absent
            init_said="This program has no \`arca init\`: it is from a release before that step."
            return 0
            ;;
    esac
    if init_said=$("$bin" init --enable-changes --yes --config "$config" 2>&1 </dev/null); then
        init_done=yes
    else
        init_done=no
    fi
}

# The templates of the node this script runs as a service, on an upgrade. `arca init` installs a node's templates; a
# later release may change one, and a node must not keep a template that release fixed. The program does the work
# and decides: a file that is an earlier release's own, byte for byte, becomes this release's, and a file the owner
# edited is kept. This script only runs it and says what it answered.
#
# It runs only where templates are already installed, in the state directory this script names in the config it
# writes, and only while the config still names that directory: a node that only looks has none, and gets none here.
upgrade_templates() {
    templates_replaced=
    templates_kept=
    templates_failed=
    [ "$service" = unit ] || return 0
    exists "$state_dir/templates" || return 0
    case ${config_has-} in
        *"\"$state_dir\""*) ;;
        *) return 0 ;;
    esac
    templates_command="$bin templates install --config $config"
    # A run that puts an older program in place (--version asked for it): what that program keeps may be a newer
    # release's file, not an edit, and replacing it would bring back a template that release fixed.
    templates_older=
    if [ -n "${was_version-}" ] && newer "$was_version" "$version"; then
        templates_older=1
    fi
    # The program's own words when it stops: it names what it had already put in place.
    if ! templates_said=$("$bin" templates install --config "$config" 2>&1 </dev/null); then
        templates_failed=$templates_said
        [ -n "$templates_failed" ] || templates_failed="it said nothing"
        return 0
    fi
    # A program from before it named what it replaced answers without that list: there is then nothing to say.
    templates_replaced=$(json_list "$templates_said" replaced) || templates_replaced=
    templates_kept=$(json_list "$templates_said" kept) || templates_kept=
}

report() {
    status_command="$bin call arca_status --config $config --token-file $token_file"
    start_command="$bin serve --config $config"
    result=0
    answered=0
    reach=
    case $service in
        # A node this script did not start answered a moment ago, when the service was decided.
        other) answered=1 ;;
        unit | none)
            if ask_status; then
                answered=1
            fi
            ;;
    esac

    say
    case $service in
        unit | other) say "Automagik Arca is installed for the user $user." ;;
        *) say "The program of Automagik Arca is installed for the user $user. This script started no node." ;;
    esac
    say
    say "  program   $bin"
    say "            $program_note"
    say "  config    $config"
    say "            $config_note"
    if [ -n "$config_flag_note" ]; then
        say "            $config_flag_note"
    fi
    say "  token     $token_file"
    if exists "$token_file"; then
        say "            $token_note; readable by this user only, and never shown here"
    else
        say "            $token_note"
    fi
    if [ "$config_ours" = 1 ]; then
        say "  state     $state_dir"
    fi
    if [ -n "${templates_replaced-}" ]; then
        say "  templates brought up to this release: $templates_replaced"
        say "            (each was an earlier release's own file, not edited; a service that already runs is not changed)"
        say "            A create that was proposed from one of them and still waits is refused when it is approved:"
        say "            propose it again."
    fi
    if [ -n "${templates_kept-}" ] && [ -n "${templates_older-}" ]; then
        say "  templates kept as they are: $templates_kept"
        say "            This run put an older program ($version) in place of a newer one ($was_version). These files"
        say "            are that newer release's, or your own edits; either way this program does not replace them."
    elif [ -n "${templates_kept-}" ]; then
        say "  templates kept as you edited them: $templates_kept"
        say "            To replace them with this release's, losing those edits:"
        say "              $templates_command --replace"
    fi
    if [ -n "${templates_failed-}" ]; then
        say "  templates NOT finished: \`arca templates install\` stopped. Its words:"
        printf '%s\n' "$templates_failed" | while IFS= read -r templates_line; do
            say "              $templates_line"
        done
        say "            Run it again to finish; a template and its script may be of two releases until then:"
        say "              $templates_command"
    fi
    say "  service   $service_note"
    if [ -n "$fc_helper_other" ]; then
        say "  helper    $fc_helper is not this release's. It is root's, and this run left it as it was."
        say "            To replace it with this release's: sudo sh install.sh --fc-helper --version $version"
    fi
    # The node says whether it holds the door's port. A port another program took first does not stop the node: it
    # runs without the door and keeps trying.
    door_shut=
    if [ "$answered" = 1 ] && [ -n "$door_url" ]; then
        case $status in
            *'"open":false'*) door_shut=$(json_text "$status" reason) || door_shut="the node does not say why" ;;
        esac
    fi
    if [ -n "$door_shut" ]; then
        say "  door      CLOSED: the node could not take $door_url"
        say "            ($door_shut). It runs without the door and keeps trying the port."
    elif [ -n "$door_note" ]; then
        say "  door      $door_note"
    fi
    if [ "$answered" = 1 ]; then
        mode=$(json_text "$status" mode) || mode="not stated"
        node_version=$(json_text "$status" version) || node_version="not stated"
        case $status in
            *'"incusReachable":true'*) reach=yes ;;
            *) reach=no ;;
        esac
        if [ "$reach" = yes ]; then
            say "  node      mode $mode, version $node_version, Incus answers"
        else
            say "  node      mode $mode, version $node_version, INCUS DOES NOT ANSWER THE NODE"
        fi
        if [ "$mode" != watch-only ]; then
            if [ "$init_done" = yes ]; then
                say "            This node may now make changes: --enable-changes asked for it. Its words above say what waits for you."
            else
                say "            This node is not read-only: its config, which this script did not write, says so."
            fi
        fi
    elif exists "$token_file"; then
        say "  node      it has not answered \`arca_status\`"
    else
        say "  node      not asked: there is no token to ask it with"
    fi
    if [ -n "${runtime_derived-}" ]; then
        say
        say "This shell had no XDG_RUNTIME_DIR, so $XDG_RUNTIME_DIR was used. Set it the same way before"
        say "\`systemctl --user\` in this shell: export XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR"
    fi
    case ":${PATH-}:" in
        *":$bin_dir:"*) ;;
        *)
            say
            say "$bin_dir is not on this shell's PATH. The commands below name the program by its full path."
            ;;
    esac

    if [ -n "$init_done" ]; then
        say
        case $init_done in
            yes)
                say "--enable-changes: \`arca init\` ran, and these are its words."
                ;;
            no)
                say "--enable-changes was NOT done: \`arca init\` stopped, and the node still only looks. Its words:"
                result=1
                ;;
            *)
                say "--enable-changes was NOT done, and the node still only looks."
                result=1
                ;;
        esac
        say
        printf '%s\n' "$init_said" | while IFS= read -r init_line; do
            say "    $init_line"
        done
        if [ "$init_done" != yes ]; then
            say
            say "  To take the step yourself once that is settled:"
            say "    $init_command"
        fi
    fi
    say
    case $service in
        unit)
            if [ "$answered" = 0 ]; then
                say "The service was started and the node did not answer within $wait_seconds seconds. Look at:"
                say "  systemctl --user status $UNIT"
                say "  journalctl --user -u $UNIT -n 50"
                say "Then ask it again:"
                say "  $status_command"
                return 1
            fi
            if [ ! -e "/var/lib/systemd/linger/$user" ]; then
                say "The service runs while $user has a session on this machine, and starts again at the next login."
                say "To keep it running without a session, the machine's administrator turns lingering on for $user"
                say "(\`loginctl enable-linger $user\`)."
                say
            fi
            ;;
        other)
            say "The program was replaced, and the node that is running still uses the one it started with."
            say "This script started nothing and stopped nothing."
            if [ "$config_ours" = 1 ]; then
                say "To run the node as a service on the new program, stop that node and run this script again."
            fi
            say
            ;;
        none)
            if [ "$answered" = 0 ]; then
                say "The node is not running: this session has no \`systemctl --user\` to run it as a service."
                say "Start it yourself with this one command; it runs until it is stopped:"
                say "  $start_command"
                say
                result=$NOT_STARTED
            fi
            ;;
        declined)
            say "No node was started: this script did not write $config, so it"
            say "cannot say what that config makes the node do, and it sets up no service for it."
            say "If the node is yours to start, this one command starts it; it runs until it is stopped:"
            say "  $start_command"
            return "$NOT_STARTED"
            ;;
        unasked)
            say "No node was started or restarted: there is no token at $token_file,"
            say "so this script cannot ask the node what it is, and it starts no node it cannot ask."
            say "A node that is running still uses the program it started with."
            say "If the node is yours to start, this one command starts it; it runs until it is stopped:"
            say "  $start_command"
            say "To ask it, mint a token first (the node reads its tokens when it starts):"
            say "  $bin token mint --scope viewer --id TOKEN_ID --config $config --out TOKEN_FILE"
            say "  $bin call arca_status --config $config --token-file TOKEN_FILE"
            say "with a name for the token in place of TOKEN_ID, and the path to write it to in place of TOKEN_FILE."
            return "$NOT_STARTED"
            ;;
    esac

    if [ "$reach" = no ]; then
        say "The node answers, and Incus does not answer the node: it can read nothing. Its config names the Incus"
        say "socket it uses ($config). Ask it again once Incus answers there:"
        say "  $status_command"
        return 1
    fi

    if [ -n "$door_shut" ]; then
        # Another program holds the door's port. Whatever answers there is not this node, so nothing is printed that
        # would send the token to it: no line to run, and no entry to paste.
        say "Connect an assistant. One way works right now:"
        say
        say "  1. An assistant with a shell on this machine, as the user $user, runs \`arca call\` with a verb, such as:"
        say "       $status_command"
        say "     \`watch_report\` in place of \`arca_status\` lists every project and instance with its owner."
        say
        say "  The HTTP door is CLOSED: the node could not take port $door_port ($door_shut)."
        say "  Whatever answers on that port now is not this node, so this script prints no line and no entry for it:"
        say "  a token sent there would go to that program. The node keeps trying the port. The command above says"
        say "  \"open\":true under \"loopback\" once it has it; run this script again then, and it prints the line."
        say "  To have no door at all: sh install.sh --no-door"
        return "$result"
    fi
    first_access
    say "Connect an assistant. Two ways work today:"
    say
    if [ -n "$door_url" ]; then
        # The report shows what connects an assistant and one line that says where the cautions are. They are the
        # program's to say, for this node, when a person asks: a program from before that names the guide instead.
        case $("$bin" --help 2>/dev/null </dev/null) in
            *'--security'*) door_cautions="$bin status --security --config $config" ;;
            *) door_cautions="$GUIDE#loopback-listener" ;;
        esac
        say "  1. An assistant that takes an MCP server URL. On a machine other people log in to, paste the entry below"
        say "     instead of running the line, and read this first: $door_cautions"
        say "     For Claude Code, run this one line; the shell reads the token from its file, so it is not shown here:"
        say "       claude mcp add --transport http arca $door_url --header \"Authorization: Bearer \$(cat '$token_file')\""
        say "     Any other client takes this entry, with the content of $token_file"
        say "     in place of TOKEN:"
        say "       { \"mcpServers\": { \"arca\": { \"type\": \"http\", \"url\": \"$door_url\", \"headers\": { \"Authorization\": \"Bearer TOKEN\" } } } }"
        if [ "$service" != unit ]; then
            say "     This script started no node: the door is open once a node has started with this config."
        fi
        say
        say "  2. An assistant with a shell on this machine, as the user $user, runs \`arca call\` with a verb, such as:"
        say "       $status_command"
        say "     \`watch_report\` in place of \`arca_status\` lists every project and instance with its owner."
        return "$result"
    fi
    say "  1. An assistant with a shell on this machine, as the user $user, runs \`arca call\` with a verb, such as:"
    say "       $status_command"
    say "     \`watch_report\` in place of \`arca_status\` lists every project and instance with its owner."
    say
    say "  2. An assistant that takes an MCP server URL needs a TCP address. The node opens one only when its"
    say "     config names \`listen.loopback\`, \`listen.tailnet\` or \`listen.proxy\`, and this script wrote none of"
    say "     them here. The operating guide says how to turn one on: $GUIDE#the-config-file"
    say "     The client's entry is then the URL http://ADDRESS:PORT/mcp, with that address and port, and the header"
    say "     \"Authorization: Bearer TOKEN\", with the content of $token_file in place of TOKEN."
    return "$result"
}

# ----------------------------------------------------------------------------------------------------------------------
# 6. --uninstall: the program and the unit go; the config, the tokens and the state stay.
# ----------------------------------------------------------------------------------------------------------------------

uninstall() {
    find_runtime_dir || true

    if ! exists "$unit_file"; then
        say "service   there is no $unit_file; nothing to remove"
    elif ! unit_is_ours; then
        say "service   $unit_file was not written by this script; it is left alone"
    elif user_systemd; then
        systemctl --user disable --now "$UNIT" </dev/null >/dev/null 2>&1 ||
            fail "\`systemctl --user disable --now $UNIT\` failed; nothing was removed." \
                "Look at: systemctl --user status $UNIT"
        rm -f "${unit_file:?}"
        systemctl --user daemon-reload </dev/null || true
        say "service   $UNIT was stopped and disabled, and $unit_file was removed"
    else
        # With no user manager to ask, what `enable` left is removed by hand: the unit, and the link that starts it.
        rm -f "${unit_file:?}"
        if [ -L "$unit_wanted" ]; then
            rm -f "${unit_wanted:?}"
        fi
        say "service   $unit_file was removed, with the link that starts it at login."
        say "          \`systemctl --user\` does not answer in this session, so a node that is running was not"
        say "          stopped; it ends with this user's session"
    fi

    # The program goes only while it is still the file this script put there.
    noted=
    if [ -f "$note" ]; then
        read -r noted _rest <"$note" || true
    fi
    if ! exists "$bin"; then
        say "program   there is no $bin; nothing to remove"
    elif guide_name=$(guide_unit); then
        say "program   $bin is left in place: $guide_name, the operating guide's unit, runs it"
    elif [ -z "$noted" ]; then
        say "program   $bin is left in place: this script has no note of having installed it"
    elif ! have sha256sum; then
        say "program   $bin is left in place: without \`sha256sum\` this script cannot tell that it is"
        say "          still the file it installed"
    else
        now=$(sha256sum <"$bin") || now=
        now=${now%% *}
        if [ "$now" = "$noted" ]; then
            rm -f "${bin:?}"
            say "program   $bin was removed"
        else
            say "program   $bin is left in place: it is no longer the file this script installed"
        fi
    fi
    if ! exists "$bin" && exists "$note_dir"; then
        rm -rf "${note_dir:?}"
    fi

    say
    say "Kept, because they are yours:"
    say "  config   $config"
    say "  tokens   $config_dir/tokens and $token_file"
    say "  state    $state_dir"
    say "Run the installer again and the node comes back with the same config and the same token."
}

# ----------------------------------------------------------------------------------------------------------------------
# 7. --fc-helper: the root helper of Firecracker microVMs, by root, and nothing else.
# ----------------------------------------------------------------------------------------------------------------------

check_fc_helper() {
    for program in chown flock; do
        have "$program" || problem "the program \`$program\` is not on PATH." \
            "Install it with the machine's package manager, then run this again."
    done
    [ "$arch" = x86_64 ] || problem "no release has a root helper for $arch: Arca runs Firecracker on x86_64 only."
    [ "$uid" = 0 ] || problem "only root may replace the root helper, and this is $user." \
        "Run: sudo sh install.sh --fc-helper"
    if ! plain_path "$fc_helper"; then
        problem "ARCA_INSTALL_FC_HELPER is \"$fc_helper\", which is not a plain absolute path."
    elif [ ! -d "$fc_helper_dir" ]; then
        problem "there is no folder $fc_helper_dir for the root helper." \
            "Make it, as root with mode 0755, or name the helper's path in ARCA_INSTALL_FC_HELPER."
    elif exists "$fc_helper"; then
        # A link would be replaced, and the file it leads to left as it was.
        if [ -L "$fc_helper" ] || [ ! -f "$fc_helper" ]; then
            problem "$fc_helper is not a plain file." \
                "Name the helper's own path: sudo ARCA_INSTALL_FC_HELPER=PATH sh install.sh --fc-helper"
        fi
    elif fc_helper_found=$(command -v arca-fc-helper); then
        # A second one would not be the one that is used.
        problem "on this machine the root helper is $fc_helper_found, not $fc_helper." \
            "Run: sudo ARCA_INSTALL_FC_HELPER=$fc_helper_found sh install.sh --fc-helper"
    fi
    if [ "$uid" = 0 ] && [ -d "$fc_helper_dir" ]; then
        fc_helper_open=$(open_folder "$fc_helper_dir")
        # The folder may be a link: what it leads to counts as well.
        [ -n "$fc_helper_open" ] || fc_helper_open=$(open_folder "$(cd -P "$fc_helper_dir" && pwd -P)")
        [ -z "$fc_helper_open" ] ||
            problem "others than root may write $fc_helper_open, so they could put another file in the helper's place." \
                "If nobody else needs to write there, close it as root: chown root $fc_helper_open; chmod go-w $fc_helper_open"
    fi
}

# An older helper is never put over a newer one unless `--version` asked for it.
check_fc_helper_version() {
    [ "$version_named" = 0 ] || return 0
    fc_helper_now=$(fc_helper_version)
    newer "$fc_helper_now" "$version" || return 0
    set -- "the root helper $fc_helper is $fc_helper_now, which is newer than $version, the release this script installs." \
        "An older helper can keep Arca from starting: it refuses /etc/arca/firecracker.json when that has a setting it" \
        "does not know, such as \`gpuServices\`." \
        "To install $version all the same: sudo ARCA_INSTALL_FC_HELPER=$fc_helper sh install.sh --fc-helper --version $version"
    if [ -f "$fc_helper.previous" ]; then
        set -- "$@" "To go back to the helper before instead, as root: mv -f $fc_helper.previous $fc_helper"
    fi
    fail "$@" "Nothing was changed."
}

install_fc_helper() {
    # One run at a time, or the second would keep the first one's helper as the one before. The lock is on the folder
    # itself, so it leaves no file, and it ends with this script.
    exec 9<"$fc_helper_dir"
    flock -n 9 || fail "another run is replacing the root helper in $fc_helper_dir." \
        "Nothing was changed. Run this again when that one has ended."
    check_fc_helper_version
    asset="arca-fc-helper-$version-linux-$arch"
    # In the helper's own folder: the last steps are then renames, and the file gets that folder's SELinux label.
    tmp=$(mktemp -d "$fc_helper_dir/.arca-install.XXXXXX") ||
        fail "could not write in $fc_helper_dir." "Nothing was installed."
    download_checked
    fc_helper_was=
    if [ -f "$fc_helper" ]; then
        fc_helper_was=$(sha256sum <"$fc_helper")
        fc_helper_was=${fc_helper_was%% *}
    fi

    # Root's, and not to be written by anyone else, before it runs or takes the helper's name.
    { chown root:root "$tmp/$asset" && chmod 0755 "$tmp/$asset"; } ||
        fail "could not make the downloaded helper root's." "Nothing was installed."
    is=$("$tmp/$asset" --version </dev/null) ||
        fail "the downloaded helper does not start on this machine (\`$asset --version\` failed)." \
            "Nothing was installed."
    # The way back stays what it is when there is nothing to replace.
    if [ -n "$fc_helper_was" ] && [ "$fc_helper_was" != "$got" ]; then
        { cat "$fc_helper" >"$tmp/previous" && chown root:root "$tmp/previous" && chmod 0755 "$tmp/previous"; } ||
            fail "could not keep a copy of $fc_helper." "Nothing was installed."
        mv -f "${tmp:?}/previous" "${fc_helper:?}.previous"
    fi
    mv -f "${tmp:?}/$asset" "${fc_helper:?}"
    cleanup

    say
    if [ "$fc_helper_was" = "$got" ]; then
        say "The root helper $fc_helper is that release's already: $is"
        return 0
    fi
    say "The root helper is installed: $is"
    say "  $fc_helper (root:root, mode 0755)"
    if [ -n "$fc_helper_was" ]; then
        say "  the one before is kept: $fc_helper.previous"
        say "To go back to it, as root:"
        say "  mv -f $fc_helper.previous $fc_helper"
    else
        say "  there was no helper there before. If the node's config names another path in \"helper\", that one was"
        say "  not replaced."
    fi
    say "Arca starts the helper anew for each command, so nothing needs a restart for it."
}

refuse_problems() {
    [ "$problems" -gt 0 ] || return 0
    printf 'install: nothing was changed. Fix what is listed above, then run this again.\n' >&2
    exit 1
}

install_main() {
    # What this script makes is this user's alone, unless it sets a mode itself.
    umask 077

    version=$ARCA_VERSION
    version_named=0
    action=install
    door_flag=
    enable_flag=0
    install_incus=0
    open_flag=0
    group_launch=0
    fc_flag=0
    other_flag=
    fc_helper=${ARCA_INSTALL_FC_HELPER:-/usr/local/sbin/arca-fc-helper}
    fc_helper_dir=${fc_helper%/*}
    while [ "$#" -gt 0 ]; do
        case $1 in
            --uninstall | --enable-changes | --install-incus | --open | --no-door | --door) other_flag=$1 ;;
        esac
        case $1 in
            --version)
                [ "$#" -ge 2 ] || fail "--version needs a value, such as --version $ARCA_VERSION"
                version=$2
                version_named=1
                shift
                ;;
            --version=*)
                version=${1#--version=}
                version_named=1
                ;;
            --uninstall) action=uninstall ;;
            --fc-helper) fc_flag=1 ;;
            --enable-changes) enable_flag=1 ;;
            --install-incus) install_incus=1 ;;
            --open) open_flag=1 ;;
            --no-door)
                [ "$door_flag" != door ] || fail "--door and --no-door are not both given."
                door_flag=no-door
                ;;
            --door)
                [ "$door_flag" != no-door ] || fail "--door and --no-door are not both given."
                door_flag=door
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *)
                usage >&2
                fail "unknown argument: $1"
                ;;
        esac
        shift
    done
    if [ "$fc_flag" = 1 ]; then
        [ -z "$other_flag" ] || fail "--fc-helper goes with --version alone, not with $other_flag. Nothing was changed." \
            "It installs the root helper and does nothing else. This script does not remove one: as root, rm $fc_helper"
        action=fc-helper
    fi
    version=${version#v}
    case $version in
        '' | *[!0-9A-Za-z.+-]*)
            fail "\"$version\" is not a release version. A version looks like $ARCA_VERSION; see $RELEASES"
            ;;
    esac

    [ -n "${HOME-}" ] || fail "HOME is not set, so there is nowhere to install." \
        "Run this as the user who will own the node."
    bin_dir=$HOME/.local/bin
    bin=$bin_dir/arca
    config_dir=$HOME/.config/arca
    config=$config_dir/node.json
    token_file=$config_dir/$TOKEN_ID.secret
    state_dir=$HOME/.local/state/arca-node
    note_dir=$HOME/.local/state/arca-install
    note=$note_dir/program.sha256
    unit_dir=$HOME/.config/systemd/user
    unit_file=$unit_dir/$UNIT
    unit_wanted=$unit_dir/default.target.wants/$UNIT
    incus_socket=${INCUS_SOCKET:-/var/lib/incus/unix.socket}
    tcp_tables=${ARCA_INSTALL_TCP_TABLES:-/proc/net/tcp /proc/net/tcp6}
    node_socket=
    wait_seconds=${ARCA_INSTALL_WAIT:-30}
    case $wait_seconds in
        '' | *[!0-9]*) fail "ARCA_INSTALL_WAIT is a whole number of seconds, not \"$wait_seconds\"." ;;
    esac
    uid=$(id -u 2>/dev/null) || uid=
    user=$(id -un 2>/dev/null) || user=${USER:-this user}

    trap cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if [ "$action" = uninstall ]; then
        plain_path "$HOME" || fail "the home directory \"$HOME\" is not a plain absolute path."
        uninstall
        exit 0
    fi

    if [ "$action" = fc-helper ]; then
        check_machine
        check_fc_helper
        refuse_problems
        install_fc_helper
        exit 0
    fi

    check_machine
    check_user
    check_runtime_dir
    if [ "$install_incus" = 0 ]; then
        check_incus
    fi
    check_units
    check_installed
    if [ "$install_incus" = 1 ] && [ "$problems" = 0 ]; then
        plain_path "$incus_socket" || fail "INCUS_SOCKET must be a plain absolute path."
        if ! incus_usable; then
            bootstrap_incus
        fi
        if [ "${_ARCA_INSTALL_SG_REEXEC:-0}" = 1 ]; then
            group_launch=1
        fi
    fi
    refuse_problems

    if exists "$config"; then
        say "Installing Automagik Arca $version for the user $user, with the config that is at $config."
    else
        say "Installing Automagik Arca $version as a read-only node for the user $user."
    fi
    say "Checked: Linux on $arch, glibc $glibc, and Incus answers on $incus_socket."
    install_program
    write_config
    start_service
    upgrade_templates
    enable_changes
    report
}

# The whole script is read before anything runs, so a download that was cut short does nothing.
install_main "$@"
ARCA_INSTALL_SCRIPT
    ) || exit 1
    if [ -x /bin/sh ]; then
        exec /bin/sh -c "$installer_source" "$0" "$installer_source" "$@"
    fi
    exec sh -c "$installer_source" "$0" "$installer_source" "$@"
}
main "$@"
