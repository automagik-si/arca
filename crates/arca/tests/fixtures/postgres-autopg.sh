#!/bin/sh
# Exercise the shipped entrypoint with real sh and stub PostgreSQL binaries.
set -eu
root=$(mktemp -d)
trap 'rm -r "$root"' 0
mkdir "$root/bin" "$root/config"
# Redirect the fixed container paths into this isolated fixture.
sed "s|^DATA=.*|DATA=\$TEST_ROOT/data/pgdata|; s|^SOCK=.*|SOCK=\$TEST_ROOT/socket|; s|/usr/lib/apt/apt-helper|apt-helper|g" "$1" > "$root/entrypoint"

cat > "$root/bin/postgres-stub" <<'STUB'
#!/bin/sh
set -eu
log=$TEST_ROOT/log
case "${0##*/}" in
  pg_isready) exit 0 ;;
  psql)
    for arg in "$@"; do
      case "$arg" in
        *"$APP_VAL"*|*"$REPL_VAL"*) echo 'Password in psql argv' >&2; exit 1 ;;
      esac
    done
    sql=$(cat)
    case "$sql" in
      *"$APP_VAL"*|*"$REPL_VAL"*) echo 'Password in psql stdin' >&2; exit 1 ;;
    esac
    case "$sql" in
      *'\getenv pw POSTGRES_PASSWORD'*) test "${POSTGRES_PASSWORD:-}" = "$APP_VAL" ;;
      *'\getenv repl_pw POSTGRES_REPLICATION_PASSWORD'*) test "${POSTGRES_REPLICATION_PASSWORD:-}" = "$REPL_VAL" ;;
      *'ALTER SYSTEM RESET synchronous_standby_names;'*) test "${PGOPTIONS:-}" = '-c synchronous_commit=local' ;;
    esac
    printf '%s\n' "$sql" >> "$log/sql"
    case " $* " in *" SELECT pg_reload_conf() "*) touch "$TEST_ROOT/reloaded" ;; esac
    ;;
  autopg)
    printf '%s\n' "$@" > "$log/postmaster"
    if [ "${POSTGRES_ROLE:-primary}" = primary ]; then
      for attempt in 1 2 3 4 5; do
        [ ! -f "$TEST_ROOT/reloaded" ] || exit 0
        sleep 1
      done
      exit 1
    fi
    ;;
  pg_basebackup)
    if [ "$1" = --version ]; then
      printf 'pg_basebackup (PostgreSQL) %s\n' "${STUB_PG_VERSION:-18.7}"
      exit 0
    fi
    printf '%s\n' "$@" >> "$log/backup-argv"
    test "${PGPASSWORD:-}" = "$REPL_VAL"
    test "$1" = -D
    data=$2
    printf '18\n' > "$data/PG_VERSION"
    if [ "${FAIL_BACKUP:-}" ]; then exit 1; fi
    touch "$data/standby.signal"
    printf 'primary_conninfo = '\''password=%s'\''\nsynchronous_standby_names = '\''upstream'\''\n' \
      "$REPL_VAL" > "$data/postgresql.auto.conf"
    printf 'local all all trust\n' > "$data/pg_hba.conf"
    ;;
  dpkg)
    test "$1" = --print-architecture
    printf '%s\n' "${STUB_ARCH:-amd64}"
    ;;
  apt-helper)
    test "$1" = download-file
    case "$2" in https://apt-archive.postgresql.org/*_18.7-1.pgdg12+2_"${STUB_ARCH:-amd64}".deb) ;; *) exit 1 ;; esac
    case "$4" in SHA256:*) test "${#4}" -eq 71 ;; *) exit 1 ;; esac
    printf '%s\n' "$2" >> "$log/downloads"
    touch "$3"
    ;;
  dpkg-deb)
    test "$1" = -x
    test -f "$2"
    mkdir -p "$3/usr/lib/postgresql/18/bin"
    ln -sf "$(command -v pg_basebackup)" "$3/usr/lib/postgresql/18/bin/pg_basebackup"
    ;;
esac
STUB
chmod +x "$root/bin/postgres-stub"
for bin in autopg psql pg_isready pg_basebackup dpkg dpkg-deb apt-helper; do ln -s postgres-stub "$root/bin/$bin"; done

new_data() {
  dir=$root/$1
  mkdir -p "$dir/log" "$dir/data"
}
app_val=fixture-app
repl_val=fixture-repl._~
bad_val="bad'password"
run() {
  rm -f "$dir/reloaded"
  env -i PATH="$root/bin:/usr/bin:/bin" TEST_ROOT="$dir" APP_VAL="$app_val" REPL_VAL="$repl_val" \
    AUTOPG_CONFIG_DIR="$root/config" POSTGRES_PASSWORD="$app_val" "$@" sh "$root/entrypoint"
}
reject() {
  variable=$1
  shift
  status=0
  run "$@" 2>"$root/error" || status=$?
  if [ "$status" -ne 64 ] || ! grep -qF "$variable" "$root/error"; then
    printf 'Expected an EX_USAGE error for %s, got %s\n' "$variable" "$status" >&2
    cat "$root/error" >&2
    exit 1
  fi
}

new_data primary
mkdir "$dir/data/pgdata"
hba=$dir/data/pgdata/pg_hba.conf
printf 'local all all trust\n' > "$hba"
run
printf '{"postgres":{"_extra":{"listen_addresses":"*"}}}\n' > "$root/expected"
cmp "$root/expected" "$root/config/settings.json"
printf 'local all all trust\n# postgres-autopg (templates/postgres-autopg.sh): the app role from the service subnet\nhost app app samenet scram-sha-256\n' > "$root/expected"
cmp "$root/expected" "$hba"
grep -qx '5432' "$dir/log/postmaster"
grep -qxF '\getenv pw POSTGRES_PASSWORD' "$dir/log/sql"
grep -q 'CREATE DATABASE app OWNER app' "$dir/log/sql"
if grep -q 'replicator' "$dir/log/sql"; then exit 1; fi
run
cmp "$root/expected" "$hba"

new_data replication
mkdir "$dir/data/pgdata"
hba=$dir/data/pgdata/pg_hba.conf
printf 'local all all trust\n' > "$hba"
run POSTGRES_REPLICA_SUBNET=192.0.2.0/24 POSTGRES_REPLICATION_PASSWORD="$repl_val" POSTGRES_SYNC_STANDBY_NAMES=one,two-2
grep -qxF 'host replication replicator 192.0.2.0/24 scram-sha-256' "$hba"
grep -qF 'REPLICATION LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L' "$dir/log/sql"
grep -qF ":'repl_pw'" "$dir/log/sql"
grep -qxF '\getenv repl_pw POSTGRES_REPLICATION_PASSWORD' "$dir/log/sql"
grep -qF 'ALTER SYSTEM SET synchronous_standby_names' "$dir/log/sql"
printf '{"postgres":{"_extra":{"listen_addresses":"*","synchronous_commit":"remote_write"}}}\n' > "$root/expected"
cmp "$root/expected" "$root/config/settings.json"
[ -f "$dir/data/pgdata.sync-standbys-initialized" ]
: > "$dir/log/sql"
run POSTGRES_REPLICA_SUBNET=2001:db8::/64 POSTGRES_REPLICATION_PASSWORD="$repl_val" POSTGRES_SYNC_STANDBY_NAMES=one,two-2
grep -qxF 'host replication replicator 2001:db8::/64 scram-sha-256' "$hba"
if grep -qE '192\.0\.2\.0|ALTER SYSTEM' "$hba" "$dir/log/sql"; then exit 1; fi
run
if grep -q 'host replication replicator' "$hba"; then exit 1; fi
[ ! -e "$dir/data/pgdata.sync-standbys-initialized" ]
grep -qxF 'ALTER SYSTEM RESET synchronous_standby_names;' "$dir/log/sql"
grep -qxF 'SELECT pg_reload_conf();' "$dir/log/sql"
: > "$dir/log/sql"
run
if grep -qF 'ALTER SYSTEM' "$dir/log/sql"; then exit 1; fi

new_data rejects
reject POSTGRES_ROLE POSTGRES_ROLE=leader
for port in '' 0 -1 65536 18446744073709551617 5e2 '54 32'; do
  reject POSTGRES_PORT "POSTGRES_PORT=$port"
done
for cidr in '' 0.0.0.0/0 ::/0 192.0.2.1/33 2001:db8::/129 256.1.1.1/24 \
  192.0.2/24 2001:::1/64 2001::1::2/64 ::ffff:192.0.2.999/64 2001:db8::a1.2.3.4/64 '192.0.2.0/24 #comment' \
  '192.0.2.0/24
host all all all trust'; do
  reject POSTGRES_REPLICA_SUBNET "POSTGRES_REPLICA_SUBNET=$cidr" POSTGRES_REPLICATION_PASSWORD="$repl_val"
done
reject POSTGRES_REPLICATION_PASSWORD POSTGRES_REPLICA_SUBNET=192.0.2.0/24
reject POSTGRES_REPLICATION_PASSWORD POSTGRES_REPLICA_SUBNET=192.0.2.0/24 POSTGRES_REPLICATION_PASSWORD="$bad_val"
reject POSTGRES_SYNC_COMMIT POSTGRES_REPLICA_SUBNET=192.0.2.0/24 POSTGRES_REPLICATION_PASSWORD="$repl_val" POSTGRES_SYNC_COMMIT=async
for names in 'one,two space' ',one' 'one,' 'one,,two' 'one,one' 'Upper' '*' 'x; RESET ALL'; do
  reject POSTGRES_SYNC_STANDBY_NAMES POSTGRES_REPLICA_SUBNET=192.0.2.0/24 POSTGRES_REPLICATION_PASSWORD="$repl_val" "POSTGRES_SYNC_STANDBY_NAMES=$names"
done
for host in '' 'x;y' "bad'host" 'bad..host' '-bad.example' '256.2.3.4' '2001:::1' '1:2:3:4:5:6:a1.2.3.4' 'host
host'; do
  reject POSTGRES_PRIMARY_HOST POSTGRES_ROLE=replica POSTGRES_REPLICATION_PASSWORD="$repl_val" "POSTGRES_PRIMARY_HOST=$host"
done
reject POSTGRES_PASSWORD POSTGRES_ROLE=replica POSTGRES_REPLICATION_PASSWORD="$repl_val" POSTGRES_PRIMARY_HOST=primary.example POSTGRES_PASSWORD="$bad_val"
reject POSTGRES_PRIMARY_PORT POSTGRES_ROLE=replica POSTGRES_REPLICATION_PASSWORD="$repl_val" POSTGRES_PRIMARY_HOST=primary.example POSTGRES_PRIMARY_PORT=0
reject POSTGRES_APP_NAME POSTGRES_ROLE=replica POSTGRES_REPLICATION_PASSWORD="$repl_val" POSTGRES_PRIMARY_HOST=primary.example POSTGRES_APP_NAME="x' y"
reject POSTGRES_SLOT_NAME POSTGRES_ROLE=replica POSTGRES_REPLICATION_PASSWORD="$repl_val" POSTGRES_PRIMARY_HOST=primary.example POSTGRES_SLOT_NAME=some-slot
[ ! -e "$dir/log/postmaster" ]

new_data replica
data=$dir/data/pgdata
mkdir "$data"
replica() {
  run POSTGRES_ROLE=replica POSTGRES_PORT=5433 POSTGRES_REPLICATION_PASSWORD="$repl_val" \
    POSTGRES_PRIMARY_HOST=2001:db8::10 POSTGRES_APP_NAME=read-1 POSTGRES_SLOT_NAME=read_1 "$@"
}
touch "$data/.keep"
reject PGDATA POSTGRES_ROLE=replica POSTGRES_REPLICATION_PASSWORD="$repl_val" POSTGRES_PRIMARY_HOST=primary.example
[ -f "$data/.keep" ]
[ ! -e "$dir/log/backup-argv" ]
rm "$data/.keep"
mkdir "$data.bootstrap.stale" "$data.pgclient.stale"
touch "$data.bootstrap.stale/PG_VERSION" "$data.pgclient.stale/client.deb"
status=0
replica FAIL_BACKUP=1 || status=$?
[ "$status" -eq 1 ]
[ ! -f "$data/PG_VERSION" ]
[ ! -e "$data.bootstrap.stale" ]
[ ! -e "$data.pgclient.stale" ]
[ "$(find "$dir/data" -type d -name 'pgdata.bootstrap.*' -print)" = '' ]
: > "$dir/log/backup-argv"
replica > "$dir/log/output" 2>&1
grep -qxF -- '-R' "$dir/log/backup-argv"
grep -qxF -- '-X' "$dir/log/backup-argv"
grep -qxF stream "$dir/log/backup-argv"
grep -qxF read_1 "$dir/log/backup-argv"
grep -qxF 5432 "$dir/log/backup-argv"
grep -qxF 5433 "$dir/log/postmaster"
grep -qxF 'host app app samenet scram-sha-256' "$data/pg_hba.conf"
grep -qF '"hot_standby":"on"' "$root/config/settings.json"
grep -qF 'application_name=read-1' "$data/postgresql.auto.conf"
grep -qF "primary_slot_name = 'read_1'" "$data/postgresql.auto.conf"
grep -qF '2001\:db8\:\:10:5432:replication:replicator:' "$data.replication.pgpass"
[ "$(stat -c %a "$data.replication.pgpass")" = 600 ]
[ "$(stat -c %a "$data")" = 700 ]
if grep -qF "$repl_val" "$dir/log/backup-argv" "$dir/log/output" "$data/postgresql.auto.conf"; then exit 1; fi
if grep -qF synchronous_standby_names "$data/postgresql.auto.conf"; then exit 1; fi
cp "$dir/log/backup-argv" "$root/expected"
replica
cmp "$root/expected" "$dir/log/backup-argv"
[ "$(grep -c '^host app app samenet scram-sha-256$' "$data/pg_hba.conf")" -eq 1 ]
rm "$data/standby.signal"
reject PGDATA POSTGRES_ROLE=replica POSTGRES_REPLICATION_PASSWORD="$repl_val" POSTGRES_PRIMARY_HOST=primary.example

# The pinned image's older client triggers the checked, unprivileged fallback.
for arch in amd64 arm64; do
  new_data "fallback-$arch"
  replica STUB_PG_VERSION=15.18 "STUB_ARCH=$arch"
  [ "$(wc -l < "$dir/log/downloads")" -eq 2 ]
  grep -qxF -- '-R' "$dir/log/backup-argv"
  if grep -qF "$repl_val" "$dir/log/backup-argv"; then exit 1; fi
  replica STUB_PG_VERSION=15.18 "STUB_ARCH=$arch"
  [ "$(wc -l < "$dir/log/downloads")" -eq 2 ]
done
