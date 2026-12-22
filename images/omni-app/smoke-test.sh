#!/bin/bash
# Boots the image as Arca's guest runs it (read-only root, uid 1000, one data volume, secrets as files) and checks what a
# standalone Omni has to keep. It contacts no channel and pairs nothing.
set -euo pipefail
umask 077

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s IMAGE\n' "$0" >&2
    exit 2
fi

image=$1
engine=${CONTAINER_ENGINE:-docker}
workdir=$(mktemp -d)
container=
# How the guest's systemd stops an app: `mixed` signals the entrypoint alone, and systemd's default every process.
kill_mode=$(sed -n 's/^ *"KillMode=\([a-z-]*\)"\.into(),$/\1/p' \
    "$(dirname "$0")/../../crates/arca-fc-agent/src/workload.rs")

fail() {
    printf 'Smoke test: %s\n' "$1" >&2
    exit 1
}

as_root() {
    if [ "$(id -u)" -eq 1000 ]; then
        "$@"
    else
        sudo -n "$@"
    fi
}

# The log so far, once it is known to hold no secret.
clean_logs() {
    "$engine" logs "$container" > "$workdir/logs" 2>&1 || return 1
    printf '%s\n' "$api_key" > "$workdir/patterns"
    as_root cat "$workdir/data/.postgres-password" >> "$workdir/patterns" 2>/dev/null || :
    # The password file has no line end, and an empty pattern would match every line.
    sed -i '/^$/d' "$workdir/patterns"
    if grep -Fq -f "$workdir/patterns" "$workdir/logs"; then
        printf 'Smoke test: a secret appeared in the logs. They are withheld.\n' >&2
        return 1
    fi
}

cleanup() {
    local status=$?
    trap - EXIT
    trap '' INT TERM
    if [ -n "$container" ]; then
        if [ "$status" -ne 0 ] && clean_logs; then
            tail -n 80 "$workdir/logs" >&2
        fi
        "$engine" rm -f "$container" > /dev/null || status=1
    fi
    as_root rm -rf "$workdir" || status=1
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

mkdir "$workdir/data" "$workdir/secrets" "$workdir/none"
api_key=omni_sk_$(openssl rand -hex 32)
printf '%s\n' "$api_key" > "$workdir/secrets/OMNI_API_KEY"
as_root chown -R 1000:1000 "$workdir/data" "$workdir/secrets" "$workdir/none"

create() {
    "$engine" create --pull=never --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m --user 1000:1000 \
        --cap-drop ALL --security-opt no-new-privileges \
        --mount "type=bind,src=$workdir/data,dst=/data" \
        --mount "type=bind,src=$1,dst=/run/arca-secrets,readonly" \
        --publish 127.0.0.1::8882 "$image"
}

# Stops the container as the guest stops its app. `docker stop` alone would hide an app that needs every service to end at
# its own time, since it signals the entrypoint only, whatever the guest does.
guest_stop() {
    if [ "${kill_mode:-control-group}" != mixed ]; then
        "$engine" exec "$container" bash -c 'kill -TERM 1 && kill -TERM -1' || :
    fi
    "$engine" stop --signal TERM --time 10 "$container" > /dev/null
    [ "$("$engine" inspect -f '{{.State.ExitCode}}' "$container")" = 0 ] || fail 'The stop was not clean.'
}

# The line of the log's last $1, or 0.
last_line() {
    local lines
    lines=$(grep -Fn "$1" "$workdir/logs") || lines=0:
    tail -n 1 <<< "$lines" | cut -d: -f1
}

running() { [ "$("$engine" inspect -f '{{.State.Running}}' "$container")" = true ]; }

# Waits for the health check of the Arca template: GET /api/v2/info answers 200.
wait_ready() {
    local phase=$1 budget_ms=$2 started elapsed_ms code
    started=$(date +%s%N)
    while :; do
        code=$(curl --silent --max-time 1 --output /dev/null --write-out '%{http_code}' "$base_url/api/v2/info") || :
        elapsed_ms=$((($(date +%s%N) - started) / 1000000))
        [ "$elapsed_ms" -lt "$budget_ms" ] || fail "$phase took longer than $budget_ms ms."
        if [ "$code" = 200 ]; then
            printf '%s: ready after %s ms\n' "$phase" "$elapsed_ms"
            return
        fi
        running || fail "$phase: the container ended."
        sleep 0.25
    done
}

start() {
    "$engine" start "$container" > /dev/null
    base_url=http://$("$engine" port "$container" 8882/tcp | head -n 1)
    wait_ready "$@"
}

request() {
    local expected=$1 route=$2 actual
    shift 2
    actual=$(curl --silent --show-error --max-time 15 --output "$workdir/response" --write-out '%{http_code}' \
        "$@" "$base_url$route")
    [ "$actual" = "$expected" ] || fail "$route answered HTTP $actual, not $expected."
}

# The setting, the owner and the file written after the first start are still there.
check_kept() {
    request 200 /health
    jq -e '.checks.database.status == "ok" and .checks.nats.status == "ok"' "$workdir/response" > /dev/null ||
        fail 'Omni does not reach its database or NATS.'
    request 200 /api/v2/settings/server.public_url --header "x-api-key: $api_key"
    grep -Fq https://omni.example.com "$workdir/response" || fail "$1: the setting was lost."
    request 200 /api/v2/login/status
    jq -e '.data.claimed == true' "$workdir/response" > /dev/null || fail "$1: the owner was lost."
    printf '%s: the setting and the owner are kept\n' "$1"
}

# The process whose command line begins with $1. The image has no pgrep.
main_pid() {
    # shellcheck disable=SC2016 # The container's shell expands these.
    "$engine" exec "$container" bash -c '
        for dir in /proc/[0-9]*; do
            line=$(tr "\0" " " 2>/dev/null < "$dir/cmdline") || continue
            if [[ $line == "$1"* ]]; then echo "${dir#/proc/}"; exit; fi
        done
        exit 1' find-pid "$1"
}

# Kills one of the three services: the container goes on, and all three come back.
crash() {
    local pid
    pid=$(main_pid "$2") || fail "$1 is not running."
    "$engine" exec "$container" bash -c "kill -KILL $pid"
    for _ in $(seq 40); do
        [ "$(main_pid "$2" || :)" = "$pid" ] || break
        sleep 0.25
    done
    # The other services stop first: Omni may still answer for a moment.
    for _ in $(seq 60); do
        clean_logs || fail 'The logs could not be read, or they hold a secret.'
        [ "$(grep -Fc 'Starting the services again' "$workdir/logs")" -le "$restarts" ] || break
        sleep 0.25
    done
    restarts=$((restarts + 1))
    [ "$(grep -Fc 'Starting the services again' "$workdir/logs")" -eq "$restarts" ] || fail "$1: no restart was logged."
    wait_ready "$1 killed" 60000
    check_kept "$1 killed"
}

# 1. Without its key Omni would make one and print it: the image refuses to start instead.
container=$(create "$workdir/none")
"$engine" start "$container" > /dev/null
for _ in $(seq 40); do
    running || break
    sleep 0.25
done
running && fail 'The image started without OMNI_API_KEY.'
[ "$("$engine" inspect -f '{{.State.ExitCode}}' "$container")" -ne 0 ] || fail 'A missing secret must be an error.'
[ -z "$(as_root ls -A "$workdir/data/postgres" 2>/dev/null)" ] || fail 'A refused start made a database.'
"$engine" rm -f "$container" > /dev/null
container=

# 2. A new Omni, inside the 60 seconds Arca gives a request that wakes an app.
container=$(create "$workdir/secrets")
start 'First start' 55000
# Every socket but Omni's own port (8882, 22B2 in the kernel's table) listens on loopback only.
"$engine" exec "$container" cat /proc/net/tcp /proc/net/tcp6 > "$workdir/sockets"
awk '
    $4 != "0A" { next }
    $2 ~ /:22B2$/ { api++; next }
    $2 ~ /^0100007F:/ { local++; next }
    $2 ~ /^00000000000000000000000001000000:/ { local++; next }
    { print "exposed socket " $2; bad = 1 }
    END { exit (bad || api != 1 || local < 2) }
' "$workdir/sockets" || fail 'PostgreSQL and NATS must listen on loopback only.'
request 401 /api/v2/settings/server.public_url
request 200 /api/v2/settings/server.public_url --request PUT --header "x-api-key: $api_key" \
    --header 'Content-Type: application/json' --data '{"value":"https://omni.example.com"}'
# The log says that nobody owns this Omni, and gives its reader no way to. The key does.
clean_logs || fail 'The logs could not be read, or they hold a secret.'
grep -Fq 'This Omni has no owner yet' "$workdir/logs" || fail 'The log does not say that Omni has no owner.'
if grep -Eq 'claim[^ ]*token=' "$workdir/logs"; then fail 'The log holds the claim link.'; fi
request 401 /api/v2/owner/claim --request POST
request 200 /api/v2/owner/claim --request POST --header "x-api-key: $api_key"
jq -e '.data.claimed == true' "$workdir/response" > /dev/null || fail 'The key did not claim the Omni.'
check_kept 'First start'

# 3. A service that ends comes back, and so do the others.
restarts=0
crash PostgreSQL 'postgres -D'
crash NATS 'nats-server --config'
crash Omni 'bun /app/dist/server/index.js'

# 4. A stop finishes inside the guest's 10 seconds: Omni first, then NATS, then PostgreSQL, which closes its files.
guest_stop
clean_logs || fail 'The logs could not be read, or they hold a secret.'
omni_ended=$(last_line 'Graceful shutdown complete') nats_told=$(last_line 'Initiating Shutdown...')
postgres_told=$(last_line 'received fast shutdown request')
[ "$omni_ended" -gt 0 ] || fail 'Omni did not finish its shutdown.'
[ "$nats_told" -gt "$omni_ended" ] || fail 'NATS was stopped before Omni had finished.'
[ "$postgres_told" -gt "$nats_told" ] || fail 'PostgreSQL was stopped before NATS had finished.'
state=$("$engine" run --rm --pull=never --read-only --network none --user 1000:1000 \
    --mount "type=bind,src=$workdir/data,dst=/data,readonly" --env LC_ALL=C \
    --entrypoint /usr/lib/postgresql/18/bin/pg_controldata "$image" /data/postgres) ||
    fail 'The volume holds no database.'
grep -Eq '^Database cluster state: +shut down$' <<< "$state" || fail 'PostgreSQL did not shut down cleanly.'
start 'Restart' 30000
check_kept 'Restart'

# 5. What Arca does to every guest when it restarts, or a host that loses power.
"$engine" kill --signal KILL "$container" > /dev/null
start 'Start after a power cut' 55000
check_kept 'Start after a power cut'

# 6. The update path: another container on the same volume.
guest_stop
clean_logs || fail 'The logs could not be read, or they hold a secret.'
"$engine" rm -f "$container" > /dev/null
container=
container=$(create "$workdir/secrets")
start 'New container on the same volume' 30000
check_kept 'New container on the same volume'
clean_logs || fail 'The logs could not be read, or they hold a secret.'
printf 'Smoke test passed.\n'
