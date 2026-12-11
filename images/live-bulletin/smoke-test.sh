#!/bin/sh
set -eu
umask 077

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s IMAGE\n' "$0" >&2
    exit 2
fi

image=$1
engine=${CONTAINER_ENGINE:-docker}
workdir=$(mktemp -d)
container=

fail() {
    printf 'Smoke test: %s\n' "$1" >&2
    exit 1
}

cleanup() {
    status=$?
    trap - 0
    trap '' INT TERM
    if [ -n "$container" ]; then
        if ! "$engine" stop --time 5 "$container" >/dev/null 2>&1 &&
            "$engine" inspect "$container" >/dev/null 2>&1; then
            "$engine" rm -f "$container" >/dev/null || status=1
        fi
    fi
    rm -rf "$workdir" || status=1
    exit "$status"
}

trap cleanup 0
trap 'exit 1' INT TERM

container=$("$engine" run --rm -d --pull=never --read-only \
    --tmpfs /tmp:rw,noexec,nosuid --tmpfs /data:rw,uid=10001,gid=10001 \
    -p 127.0.0.1:0:5177 "$image")
address=$("$engine" port "$container" 5177/tcp)
[ -n "$address" ] || fail 'Container port 5177 is not published.'
base_url=http://$address

request() {
    curl --silent --noproxy '*' --max-time 2 --output "$workdir/response" \
        --write-out '%{http_code}' "$base_url$1"
}

attempt=0
while :; do
    code=$(request /healthz) || :
    if [ "$code" = 200 ]; then
        break
    fi
    [ "$("$engine" inspect -f '{{.State.Running}}' "$container")" = true ] ||
        fail 'Container exited before becoming live.'
    attempt=$((attempt + 1))
    [ "$attempt" -lt 30 ] || fail 'Container did not become live within 30 attempts.'
    sleep 1
done
grep -Eq '"ok"[[:space:]]*:[[:space:]]*true[[:space:]]*[,}]' "$workdir/response" ||
    fail '/healthz did not report ok: true.'

code=$(request /readyz) || fail 'Could not reach /readyz.'
[ "$code" = 503 ] || fail "/readyz returned HTTP $code, expected 503."
grep -Eq '"ok"[[:space:]]*:[[:space:]]*false[[:space:]]*[,}]' "$workdir/response" ||
    fail '/readyz did not report ok: false.'

code=$(request /) || fail 'Could not reach /.'
case "$code" in
    302|401|503) ;;
    *) fail "/ returned HTTP $code without authentication." ;;
esac

printf '%s\n' 'Verified liveness, fail-closed readiness, and unauthenticated viewer access.'
