#!/bin/sh
set -eu
umask 077

fail() {
    printf 'arca-litellm-app: %s\n' "$1" >&2
    exit 1
}

secrets_dir=${ARCA_SECRETS_DIR:-/run/arca-secrets}
pgdata=/data/pgdata
password_file=/data/.pgpass.secret
pg_host=127.0.0.1
pg_port=5432
child_pid=
pg_pid=
init_dir=
temp_password_file=

cleanup() {
    status=$?
    trap - 0
    trap '' TERM INT
    if [ -n "$child_pid" ]; then
        kill -TERM "$child_pid" 2>/dev/null || :
        wait "$child_pid" || :
    fi
    if [ -n "$pg_pid" ]; then
        if kill -0 "$pg_pid" 2>/dev/null; then
            if [ -s "$pgdata/postmaster.pid" ]; then
                pg_ctl -D "$pgdata" -m fast -w stop || exit 1
            else
                kill -TERM "$pg_pid" 2>/dev/null || :
            fi
        fi
        wait "$pg_pid" || :
    fi
    if [ -n "$temp_password_file" ]; then
        rm -f "$temp_password_file"
    fi
    if [ -n "$init_dir" ]; then
        rm -rf "$init_dir"
    fi
    exit "$status"
}

trap cleanup 0
trap 'exit 0' TERM INT

read_secret() {
    # Reject binary input and keep error details independent of secret contents.
    python3 -c '
import pathlib, sys

try:
    value = pathlib.Path(sys.argv[1]).read_bytes().rstrip(b"\r\n")
    if not value or b"\0" in value or b"\r" in value or b"\n" in value:
        sys.exit(1)
    sys.stdout.buffer.write(value)
except OSError:
    sys.exit(1)
' "$1" || fail "Secret file $2 is missing, empty, or invalid."
}

unset LITELLM_MASTER_KEY LITELLM_SALT_KEY LITELLM_DB_PASSWORD DATABASE_URL DIRECT_URL
unset PUBLIC_UPSTREAM_API_KEY PRIVATE_UPSTREAM_API_KEY OPENAI_API_KEY ANTHROPIC_API_KEY
master_key=$(read_secret "$secrets_dir/LITELLM_MASTER_KEY" LITELLM_MASTER_KEY)
salt_key=$(read_secret "$secrets_dir/LITELLM_SALT_KEY" LITELLM_SALT_KEY)

if [ -e "$secrets_dir/LITELLM_DB_PASSWORD" ]; then
    db_password=$(read_secret "$secrets_dir/LITELLM_DB_PASSWORD" LITELLM_DB_PASSWORD)
elif [ -e "$password_file" ]; then
    chmod 0600 "$password_file"
    db_password=$(read_secret "$password_file" .pgpass.secret)
elif [ -e "$pgdata" ]; then
    fail 'The existing database needs its original password file or LITELLM_DB_PASSWORD secret.'
else
    db_password=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
    temp_password_file=$(mktemp /data/.pgpass.secret.XXXXXX)
    printf '%s\n' "$db_password" > "$temp_password_file"
    mv -T "$temp_password_file" "$password_file"
    temp_password_file=
fi

if [ ! -e "$pgdata" ]; then
    # Publish the cluster directory only after initdb finishes successfully.
    init_dir=$(mktemp -d /data/.pgdata-init.XXXXXX)
    temp_password_file=$(mktemp /tmp/pg-password.XXXXXX)
    printf '%s\n' "$db_password" > "$temp_password_file"
    initdb -D "$init_dir" --auth-host=scram-sha-256 --auth-local=trust \
        --username=litellm --pwfile="$temp_password_file" --locale=C --encoding=UTF8
    rm -f "$temp_password_file"
    temp_password_file=
    mv -T "$init_dir" "$pgdata"
    init_dir=
fi
[ -s "$pgdata/PG_VERSION" ] || fail 'The database directory does not contain an initialized cluster.'
chmod 0700 "$pgdata"

postgres -D "$pgdata" \
    -c "listen_addresses=$pg_host" -c "port=$pg_port" \
    -c unix_socket_directories=/tmp -c unix_socket_permissions=0700 \
    -c shared_buffers=128MB -c max_connections=64 &
pg_pid=$!

attempt=0
until pg_isready -h "$pg_host" -p "$pg_port" -U litellm -d postgres -t 1 -q; do
    kill -0 "$pg_pid" 2>/dev/null || fail 'PostgreSQL exited before becoming ready.'
    attempt=$((attempt + 1))
    [ "$attempt" -lt 30 ] || fail 'Timed out waiting for PostgreSQL.'
    sleep 1
done

psql --no-psqlrc -h /tmp -p "$pg_port" -U litellm -d postgres -v ON_ERROR_STOP=1 <<'SQL'
SELECT 'CREATE DATABASE litellm' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'litellm')
\gexec
SQL

cat > /tmp/litellm_config.yaml <<'YAML'
model_list: []
litellm_settings:
  drop_params: true
  request_timeout: 600
  telemetry: false
  turn_off_message_logging: true
general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
  database_url: os.environ/DATABASE_URL
  store_model_in_db: true
  user_api_key_cache_ttl: 60
  disable_spend_logs: false
  disable_prisma_schema_update: true
YAML
chmod 0600 /tmp/litellm_config.yaml

export HOME=/tmp
export NO_DOCS="${NO_DOCS:-true}"
export LITELLM_LOCAL_MODEL_COST_MAP="${LITELLM_LOCAL_MODEL_COST_MAP:-true}"
export LITELLM_MIGRATION_DIR=/tmp/litellm-migrations
encoded_password=$(printf '%s' "$db_password" | python3 -c '
import sys, urllib.parse
print(urllib.parse.quote_from_bytes(sys.stdin.buffer.read(), safe=""))
')
export DATABASE_URL="postgresql://litellm:$encoded_password@$pg_host:$pg_port/litellm"
unset db_password encoded_password

python3 -m litellm.runtime.migrations.run &
child_pid=$!
wait "$child_pid"
child_pid=

export LITELLM_MASTER_KEY="$master_key" LITELLM_SALT_KEY="$salt_key"
unset master_key salt_key
for name in PUBLIC_UPSTREAM_API_KEY PRIVATE_UPSTREAM_API_KEY OPENAI_API_KEY ANTHROPIC_API_KEY; do
    if [ -e "$secrets_dir/$name" ]; then
        value=$(read_secret "$secrets_dir/$name" "$name")
        export "$name=$value"
    fi
done

litellm --config /tmp/litellm_config.yaml --host 0.0.0.0 --port 4000 &
child_pid=$!
wait "$child_pid"
child_pid=
