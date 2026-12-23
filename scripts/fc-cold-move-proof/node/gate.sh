#!/bin/sh
# The daemon's way to the root helper. The proof can hold one command for one
# machine at an exact point; every other command passes straight through.
note() { { echo "$1 $(date +%s.%N) ${3:-}" >> /run/proof/looks/"$2"; } 2>/dev/null; }

# When the target looked at a guest on trial, and what it heard, seen from outside the daemon.
case "${2:-}" in
  cold-begin|guest-answers) note "$2" "$3" ;;
esac
call() {
  for file in /run/proof/hold/"${3:-none}"."${2:-none}"*; do
    [ -e "$file" ] && exec python3 /payload/node/gate.py "$@"
    break
  done
  exec sudo -n /usr/local/sbin/arca-fc-helper "$@"
}
[ "${2:-}" = guest-answers ] || call "$@"
answer=$(call "$@")
code=$?
[ $code -ne 137 ] || kill -9 $$ # The proof killed it, and the daemon must see that.
note answered "$3" "$answer"
printf '%s\n' "$answer"
exit $code
