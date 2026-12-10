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
virtual_key=

fail() {
    printf 'Smoke test: %s\n' "$1" >&2
    exit 1
}

as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        sudo -n "$@"
    fi
}

check_logs() {
    "$engine" logs "$container" > "$workdir/logs" 2>&1 || return 1
    [ -s "$workdir/logs" ] || return 1

    patterns=$workdir/secret-patterns
    printf '%s\n' "$master_key" "$salt_key" > "$patterns" || return 1
    if [ -n "$virtual_key" ]; then
        printf '%s\n' "$virtual_key" >> "$patterns" || return 1
    fi
    if as_root test -s "$workdir/data/.pgpass.secret"; then
        as_root cat "$workdir/data/.pgpass.secret" >> "$patterns" || return 1
    fi
    if grep -Fq -f "$patterns" "$workdir/logs"; then
        printf 'Smoke test: A secret appeared in the container logs. Logs withheld.\n' >&2
        return 1
    else
        [ "$?" -eq 1 ] || return 1
    fi
}

cleanup() {
    status=$?
    trap - 0
    trap '' INT TERM
    if [ -n "$container" ]; then
        if [ "$status" -ne 0 ]; then
            "$engine" stop --time 10 "$container" >/dev/null 2>&1 || :
            if check_logs; then
                cat "$workdir/logs"
            fi
        fi
        "$engine" rm -f "$container" >/dev/null || status=1
    fi
    as_root rm -rf "$workdir" || status=1
    exit "$status"
}

trap cleanup 0
trap 'exit 1' INT TERM

mkdir "$workdir/data" "$workdir/secrets"
master_key="sk-$(openssl rand -hex 32)"
salt_key=$(openssl rand -hex 32)
printf '%s\n' "$master_key" > "$workdir/secrets/LITELLM_MASTER_KEY"
printf '%s\r\n' "$salt_key" > "$workdir/secrets/LITELLM_SALT_KEY"
as_root chown -R 65532:65532 "$workdir/data" "$workdir/secrets"

container=$("$engine" create --pull=never --read-only \
    --tmpfs /tmp:rw,nosuid,nodev,size=256m --user 65532:65532 \
    --mount "type=bind,src=$workdir/data,dst=/data" \
    --mount "type=bind,src=$workdir/secrets,dst=/run/arca-secrets,readonly" \
    --publish 127.0.0.1::4000 "$image")

start_and_wait() {
    phase=$1
    budget_ms=$2
    started=$(date +%s%N)
    "$engine" start "$container" >/dev/null
    base_url=http://$("$engine" port "$container" 4000/tcp)
    while :; do
        code=$(curl --silent --max-time 1 --output /dev/null --write-out '%{http_code}' \
            "$base_url/health/liveliness") || :
        elapsed_ms=$(( ($(date +%s%N) - started) / 1000000 ))
        [ "$elapsed_ms" -lt "$budget_ms" ] ||
            fail "$phase readiness exceeded its ${budget_ms} ms budget (${elapsed_ms} ms elapsed)."
        if [ "$code" = 200 ]; then
            printf '%s readiness: %s ms (budget %s ms, HTTP 200)\n' "$phase" "$elapsed_ms" "$budget_ms"
            return
        fi
        [ "$("$engine" inspect -f '{{.State.Running}}' "$container")" = true ] || \
            fail 'Container exited before becoming ready.'
        sleep 0.25
    done
}

stop_cleanly() {
    "$engine" stop --signal TERM --time 10 "$container" >/dev/null
    [ "$("$engine" inspect -f '{{.State.ExitCode}}' "$container")" = 0 ] || \
        fail 'Container failed to exit cleanly on SIGTERM.'
    control=$("$engine" run --rm --pull=never --read-only --network none --user 65532:65532 \
        --mount "type=bind,src=$workdir/data,dst=/data,readonly" --env LC_ALL=C \
        --entrypoint pg_controldata "$image" /data/pgdata)
    printf '%s\n' "$control" | grep -Eq '^Database cluster state:[[:space:]]+shut down$' || \
        fail 'PostgreSQL did not finish a clean shutdown.'
    printf '%s\n' 'Verified PostgreSQL shut down cleanly within the 10 s stop budget.'
}

request() {
    expected=$1
    route=$2
    shift 2
    actual=$(curl --silent --show-error --max-time 15 --output "$workdir/response" \
        --write-out '%{http_code}' "$@" "$base_url$route")
    [ "$actual" = "$expected" ] || fail "$route returned HTTP $actual, expected $expected."
}

check_models() {
    request 200 /v1/models --header "Authorization: Bearer $virtual_key"
    jq -e '.object == "list" and (.data | type == "array")' "$workdir/response" >/dev/null
    request 401 /v1/models
}

start_and_wait 'Cold boot' 55000
# Check IPv4 and IPv6 listen sockets. The proc table encodes port 5432 as 1538.
# shellcheck disable=SC2016 # The field references belong to awk.
"$engine" exec "$container" awk '
    $4 == "0A" && $2 ~ /:1538$/ {
        if ($2 == "0100007F:1538") loopback++
        else unexpected++
    }
    END { exit (loopback != 1 || unexpected != 0) }
' /proc/net/tcp /proc/net/tcp6 || fail 'PostgreSQL must listen exclusively on IPv4 loopback.'
as_root test -s "$workdir/data/.pgpass.secret" || fail 'The generated database password was not persisted.'
schema_stamp=$workdir/data/.litellm-schema-stamp
as_root test -s "$schema_stamp" || fail 'The schema stamp is missing or empty.'
[ "$(as_root stat -c '%a' "$schema_stamp")" = 600 ] || fail 'The schema stamp must have mode 0600.'

request 200 /team/new --header "Authorization: Bearer $master_key" \
    --header 'Content-Type: application/json' --data '{"team_alias":"smoke","models":["smoke-model"]}'
team_id=$(jq -er '.team_id | strings | select(length > 0)' "$workdir/response")
payload=$(jq -cn --arg team "$team_id" '{team_id:$team,models:["smoke-model"]}')
request 200 /key/generate --header "Authorization: Bearer $master_key" \
    --header 'Content-Type: application/json' --data "$payload"
virtual_key=$(jq -er '.key | strings | select(length > 0)' "$workdir/response")
check_models

stop_cleanly
check_logs || fail 'Could not verify secret-free cold boot logs.'
grep -Fxq 'Applying LiteLLM schema migrations.' "$workdir/logs" || fail 'Cold boot did not run schema migrations.'
start_and_wait 'Restart' 30000
request 200 /team/info --header "Authorization: Bearer $master_key" --get --data-urlencode "team_id=$team_id"
jq -e --arg team "$team_id" '.team_info | .team_id == $team and .models == ["smoke-model"]' \
    "$workdir/response" >/dev/null
check_models
stop_cleanly

check_logs || fail 'Could not verify secret-free container logs.'
grep -Fxq 'Skipping LiteLLM schema migrations (stamp matches).' "$workdir/logs" ||
    fail 'Restart did not skip schema migrations.'
[ "$(grep -Fxc 'Applying LiteLLM schema migrations.' "$workdir/logs")" -eq 1 ] ||
    fail 'Schema migrations ran again on restart.'
printf '%s\n' 'Verified the schema stamp, migration skip, loopback PostgreSQL, team and key persistence, and secret-free logs.'
