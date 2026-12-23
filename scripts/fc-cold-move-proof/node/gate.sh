#!/bin/sh
# The daemon's way to the root helper. The proof can hold one command for one
# machine at an exact point; every other command passes straight through.
for file in /run/proof/hold/"${3:-none}"."${2:-none}"*; do
  [ -e "$file" ] && exec python3 /payload/node/gate.py "$@"
  break
done
exec sudo -n /usr/local/sbin/arca-fc-helper "$@"
