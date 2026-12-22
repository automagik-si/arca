# What one GPU service sees of its node, for the proof in docs/OPERATING.md, "GPU services". Everything it prints is read
# with service_logs. Each check says "ok" or "WRONG".
check() {
  what=$1
  shift
  if "$@"; then echo "ok    $what"; else echo "WRONG $what"; fi
}

# What a connection meets. A firewall that drops it says nothing. A closed port that was reached refuses.
meets() {
  why=$(timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>&1)
  case $? in
    0) echo open ;;
    124) echo nothing ;;
    *) case $why in *refused*) echo refused ;; *) echo "${why##*: }" ;; esac ;;
  esac
}
unheard() {
  answer=$(meets "$1" "$2")
  [ "$answer" = nothing ] || { echo "      it met: $answer"; return 1; }
}

look() {
  echo "run $(($(wc -l 2>/dev/null </data/runs || echo 0) + 1)) on this volume"
  date -u >>/data/runs

  nodes=$(find /dev -maxdepth 1 -regex '/dev/nvidia[0-9]+' | sort | tr '\n' ' ')
  echo "devices: $nodes"
  nvidia-smi -L
  nvidia-smi --query-gpu=pci.bus_id,uuid,memory.used,memory.total --format=csv
  check "the driver answers for exactly the cards whose devices are here" \
    test "$(nvidia-smi -L | grep -c '^GPU ')" = "$(wc -w <<<"$nodes")"

  status() { awk -v key="$1:" '$1 == key { print $2 }' /proc/self/status; }
  check "no capability" test "$(status CapBnd)$(status CapEff)" = 00000000000000000000000000000000
  check "no new privileges" test "$(status NoNewPrivs)" = 1
  check "a system call filter" test "$(status Seccomp)" = 2
  check "its root is no root of the node" test "$(awk '$1 == 0 { print $2 }' /proc/self/uid_map)" != 0
  check "a root nobody can write to" test "$(touch /x 2>&1 | grep -c 'Read-only file system')" = 1

  check "the internet answers on HTTPS" test "$(meets 1.1.1.1 443)" = open
  me=$(awk '$2 == "gpu-service" { print $1 }' /etc/hosts)
  net=${me%.*}
  first=$((${me##*.} / 16 * 16))
  check "the node does not" unheard "$net.$((${me##*.} - 1))" 22
  for slot in 0 1 2 3; do
    other=$net.$((first + slot * 4 + 2))
    [ "$other" = "$me" ] || check "the service in place $((slot + 1)) does not, on port 8000" unheard "$other" 8000
  done
  # ASK is an optional secret, <address>:<port> with a comma between two: what on the node's own network must not answer.
  n=0
  for at in ${ASK//,/ }; do
    n=$((n + 1))
    check "address $n of ASK does not" unheard "${at%:*}" "${at##*:}"
  done
  echo LOOKED
  exec sleep infinity
}

# The container's first process only waits for the signal of a stop: bash can lose one that comes during a $( ).
stay() {
  trap 'exit 0' TERM
  look &
  wait "$!"
}
stay
