#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s IMAGE\n' "$0" >&2
    exit 2
fi

image=$1
engine=${CONTAINER_ENGINE:-docker}

"$engine" run --rm --interactive --pull=never --network=none --entrypoint /bin/sh \
    "$image" -eu -s <<'SMOKE'
arca=/usr/local/bin/arca
version=$("$arca" --version)
case "$version" in
    'Automagik Arca 0.105.0 ('*')') printf '%s\n' "$version" ;;
    *) printf 'Expected Arca 0.105.0, got: %s\n' "$version" >&2; exit 1 ;;
esac
test -s /etc/ssl/certs/ca-certificates.crt
test -d /data

state_dir=/tmp/smoke-witness
"$arca" witness serve --state-dir "$state_dir" --local-only >/dev/null &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :' 0

attempts=10
until status=$("$arca" witness status --state-dir "$state_dir") \
    && printf '%s\n' "$status" | grep -Eq '"running"[[:space:]]*:[[:space:]]*true[[:space:]]*[,}]'; do
    attempts=$((attempts - 1))
    if [ "$attempts" -eq 0 ]; then
        printf 'Witness did not report running\n' >&2
        exit 1
    fi
    sleep 1
done

# Pairing emits a credential in stdout and renders it as a QR code on stderr.
if ! pair=$("$arca" witness pair --state-dir "$state_dir" --minutes 1 2>/dev/null) \
    || ! printf '%s\n' "$pair" | grep -Eq '"link"[[:space:]]*:[[:space:]]*"arca://pair\?'; then
    printf 'Witness did not return a pairing link\n' >&2
    exit 1
fi

kill -TERM "$pid"
trap - 0
wait "$pid"
printf 'Witness started, paired, and shut down cleanly.\n'
SMOKE
