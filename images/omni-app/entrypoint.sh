#!/bin/bash
# Runs PostgreSQL, NATS and Omni in one guest. Everything they keep is under /data. When one of them ends, all three are
# stopped and started again: nothing else in the guest restarts them.
set -euo pipefail
umask 077

secrets_dir=${ARCA_SECRETS_DIR:-/run/arca-secrets}
data=/data
pgdata=$data/postgres
password_file=$data/.postgres-password
run=/tmp/arca-omni
pg_host=127.0.0.1
pg_port=5432
nats_port=4222
api_port=8882
export PATH=/usr/lib/postgresql/18/bin:$PATH

pg_pid=
nats_pid=
api_pid=
stopping=

say() { printf 'arca-omni-app: %s\n' "$1" >&2; }
fail() {
    say "$1"
    exit 1
}

read_secret() {
    local value
    [ -r "$1" ] || fail "Secret file $2 is missing or cannot be read."
    value=$(tr -d '\r\n' < "$1")
    [ -n "$value" ] || fail "Secret file $2 is empty."
    printf '%s' "$value"
}

alive() { [ -n "$1" ] && kill -0 "$1" 2>/dev/null; }

# Ends the child $1 with signal $2, and kills it when it still runs after $3 tenths of a second.
end_child() {
    local pid=$1 signal=$2 tenths=$3
    [ -n "$pid" ] || return 0
    kill "-$signal" "$pid" 2>/dev/null || :
    while alive "$pid" && [ "$tenths" -gt 0 ]; do
        sleep 0.1
        tenths=$((tenths - 1))
    done
    if alive "$pid"; then
        say "Process $pid did not stop in time and was killed."
        kill -KILL "$pid" 2>/dev/null || :
    fi
    wait "$pid" 2>/dev/null || :
}

# Omni first, so it can finish its writes, then NATS, then PostgreSQL. The three limits stay under the 10 seconds the
# guest has to stop.
stop_all() {
    end_child "$api_pid" TERM 45
    api_pid=
    end_child "$nats_pid" TERM 10
    nats_pid=
    # SIGINT is PostgreSQL's fast shutdown. SIGTERM waits for every client to leave.
    end_child "$pg_pid" INT 35
    pg_pid=
}

# shellcheck disable=SC2317,SC2329 # The EXIT trap calls it.
cleanup() {
    local status=$?
    trap '' TERM INT
    stop_all
    exit "$status"
}
trap 'stopping=1' TERM INT
trap cleanup EXIT

init_postgres() {
    local new
    if [ -e "$pgdata" ]; then
        [ -s "$pgdata/PG_VERSION" ] || fail "$pgdata holds no PostgreSQL cluster."
        [ -s "$password_file" ] || fail "$password_file is missing: the existing database needs it."
        [ "$(cat "$pgdata/PG_VERSION")" = 18 ] || fail "$pgdata is not a PostgreSQL 18 cluster."
        return
    fi
    rm -rf "$data"/.postgres-init.*
    if [ ! -s "$password_file" ]; then
        new=$(mktemp "$data/.postgres-password.XXXXXX")
        od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$new"
        sync "$new"
        mv -T "$new" "$password_file"
    fi
    # The cluster gets its name only once initdb has finished, so a first start that is cut short begins again.
    new=$(mktemp -d "$data/.postgres-init.XXXXXX")
    initdb -D "$new" --username=omni --pwfile="$password_file" --auth-local=trust --auth-host=scram-sha-256 \
        --encoding=UTF8 --locale=C.UTF-8 > "$run/initdb.log" 2>&1 || {
        cat "$run/initdb.log" >&2
        fail 'initdb failed.'
    }
    mv -T "$new" "$pgdata"
    sync "$data"
}

# Waits until the check "$3..." succeeds, for at most $2 seconds, while the child $1 runs and no stop was asked for.
wait_for() {
    local pid=$1 until=$((SECONDS + $2))
    shift 2
    until "$@"; do
        [ -z "$stopping" ] && alive "$pid" && [ "$SECONDS" -lt "$until" ] || return 1
        sleep 0.2
    done
}

# shellcheck disable=SC2317,SC2329 # wait_for calls it.
pg_ready() { pg_isready -q -h "$pg_host" -p "$pg_port" -U omni -d postgres -t 1; }
# shellcheck disable=SC2317,SC2329 # wait_for calls it.
nats_ready() { (exec 3<> "/dev/tcp/127.0.0.1/$nats_port") 2>/dev/null; }

# Omni logs a link that makes whoever opens it the owner, and Arca shows this log to every viewer.
withhold_claim() {
    sed -u -E 's#(/api/login/claim)\?token=[A-Za-z0-9_-]+#\1 (link withheld: every viewer of Arca can read this log)#g'
}

start_all() {
    local log
    # jit: the image has no LLVM.
    postgres -D "$pgdata" -c "listen_addresses=$pg_host" -c "port=$pg_port" -c "unix_socket_directories=$run" \
        -c unix_socket_permissions=0700 -c shared_buffers=256MB -c max_connections=100 -c jit=off &
    pg_pid=$!
    nats-server --config "$run/nats.conf" &
    nats_pid=$!
    # A database that was cut off replays its log first.
    wait_for "$pg_pid" 120 pg_ready || return 1
    wait_for "$nats_pid" 30 nats_ready || return 1
    if [ -z "$(psql -XAtq -h "$run" -p "$pg_port" -U omni -d postgres \
        -c "SELECT 1 FROM pg_database WHERE datname = 'omni'")" ]; then
        createdb -h "$run" -p "$pg_port" -U omni omni || return 1
    fi
    [ -z "$stopping" ] || return 1
    # The filter is no part of the job: $! is Omni itself.
    exec {log}> >(withhold_claim)
    bun /app/dist/server/index.js >&"$log" 2>&1 &
    api_pid=$!
    exec {log}>&-
}

if [ ! -d "$data" ] || [ ! -w "$data" ]; then
    fail "$data must be a writable volume."
fi
mkdir -p "$run" "$data"/{nats,media,packages,home,update}
chmod 0700 "$run"
OMNI_API_KEY=$(read_secret "$secrets_dir/OMNI_API_KEY" OMNI_API_KEY)
init_postgres

# With "always", each listener Omni sets up waits for the disk, and on a busy one it gives up after 5 seconds and starts
# without that listener. A power cut can take the events of the last 10 seconds that Omni had not yet stored.
cat > "$run/nats.conf" <<CONF
listen: 127.0.0.1:$nats_port
jetstream {
  store_dir: $data/nats
  sync_interval: 10s
  max_memory_store: 256MB
  max_file_store: 20GB
}
CONF

DATABASE_URL="postgresql://omni:$(read_secret "$password_file" .postgres-password)@$pg_host:$pg_port/omni"
export OMNI_API_KEY DATABASE_URL
export NATS_URL="nats://127.0.0.1:$nats_port"
export API_HOST=0.0.0.0 API_PORT=$api_port NODE_ENV=production PGSERVE_EMBEDDED=false
export HOME=$data/home MEDIA_STORAGE_PATH=$data/media OMNI_PACKAGES_DIR=$data/packages
export OMNI_UPDATE_STATE_DIR=$data/update
# Arca's router is the only way in. It rewrites this header, and says with it whether a person came over HTTPS.
export TRUSTED_PROXY_HEADER=x-forwarded-for
# Arca updates the image. Omni must neither look for updates nor send its errors to its makers unless the owner asks.
export OMNI_UPDATE_CHECK=${OMNI_UPDATE_CHECK:-false} SENTRY_DSN=${SENTRY_DSN:-}
cd /app

delay=1
while [ -z "$stopping" ]; do
    began=$SECONDS
    gone=
    if start_all; then
        wait -n -p gone "$pg_pid" "$nats_pid" "$api_pid" || :
    fi
    [ -z "$stopping" ] || break
    case ${gone:-none} in
        "$api_pid") say 'Omni ended.' ;;
        "$nats_pid") say 'NATS ended.' ;;
        "$pg_pid") say 'PostgreSQL ended.' ;;
        *) say 'The services did not start.' ;;
    esac
    stop_all
    [ $((SECONDS - began)) -lt 300 ] || delay=1
    say "Starting the services again in $delay s."
    pause=$((SECONDS + delay))
    while [ -z "$stopping" ] && [ "$SECONDS" -lt "$pause" ]; do sleep 0.2; done
    delay=$((delay * 2 > 60 ? 60 : delay * 2))
done
say 'Stopping.'
exit 0
