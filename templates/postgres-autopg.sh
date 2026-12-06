# Shared entrypoint for the digest-pinned autopg primary and hot standby.
set -eu
DATA=/var/lib/autopg/data/pgdata
SOCK=/var/run/autopg
SETTINGS=${AUTOPG_CONFIG_DIR:-/var/lib/autopg}/settings.json
ROLE=${POSTGRES_ROLE-primary}
RULE='host app app samenet scram-sha-256'
REPLICATION_MARKER='# postgres-autopg: managed replication access'

invalid() {
  echo "postgres-autopg: invalid or missing $1" >&2
  exit 64
}

port_number() {
  case "$1" in ''|*[!0123456789]*) invalid "$2" ;; esac
  [ "${#1}" -le 5 ] || invalid "$2"
  while [ "${1#0}" != "$1" ]; do set -- "${1#0}" "$2"; done
  [ "${1:-0}" -gt 0 ] && [ "$1" -le 65535 ] || invalid "$2"
  printf '%s\n' "$1"
}

valid_password() {
  case "$1" in
    ''|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~-]*) return 1 ;;
  esac
}

# Pass only allowlisted characters to awk, whose -v option interprets backslashes.
valid_address() {
  case "$2" in
    ''|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:/-]*) return 1 ;;
  esac
  LC_ALL=C awk -v mode="$1" -v value="$2" '
    function ipv4(ip, p, i) {
      if (split(ip, p, /\./) != 4) return 0
      for (i = 1; i <= 4; i++)
        if (p[i] !~ /^(0|[1-9][0-9]*)$/ || length(p[i]) > 3 || p[i] > 255) return 0
      return 1
    }
    function hextets(ip, p, i, n) {
      if (ip == "") return 0
      n = split(ip, p, ":")
      for (i = 1; i <= n; i++)
        if (p[i] !~ /^[0-9A-Fa-f]+$/ || length(p[i]) > 4) return -1
      return n
    }
    function ipv6(ip, p, left, right) {
      if (ip !~ /:/) return 0
      if (match(ip, /[0-9.]+$/) && index(substr(ip, RSTART), ".")) {
        if (RSTART <= 1 || substr(ip, RSTART - 1, 1) != ":") return 0
        if (!ipv4(substr(ip, RSTART))) return 0
        ip = substr(ip, 1, RSTART - 1) "0:0"
      }
      if (split(ip, p, /::/) != 2) return hextets(ip) == 8
      left = hextets(p[1])
      right = hextets(p[2])
      return left >= 0 && right >= 0 && left + right < 8
    }
    function hostname(host, p, i, n) {
      sub(/\.$/, "", host)
      if (length(host) > 253 || host ~ /^[0-9.]+$/) return 0
      n = split(host, p, /\./)
      for (i = 1; i <= n; i++)
        if (p[i] !~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/ || length(p[i]) > 63) return 0
      return n > 0
    }
    BEGIN {
      if (mode == "host") exit !(ipv4(value) || ipv6(value) || hostname(value))
      if (split(value, cidr, "/") != 2 || cidr[2] !~ /^[1-9][0-9]*$/ || length(cidr[2]) > 3) exit 1
      exit !((ipv4(cidr[1]) && cidr[2] <= 32) || (ipv6(cidr[1]) && cidr[2] <= 128))
    }
  '
}

standby_names() {
  case "$1" in
    ''|,*|*,|*,,*|*[!abcdefghijklmnopqrstuvwxyz0123456789_,-]*) invalid POSTGRES_SYNC_STANDBY_NAMES ;;
  esac
  # Names can include hyphens or PG keywords, so always quote them in the GUC.
  printf '%s\n' "$1" | awk -F, '
    {
      for (i = 1; i <= NF; i++) {
        if (length($i) > 63 || seen[$i]++) exit 1
        printf "%s\"%s\"", (i == 1 ? "" : ","), $i
      }
    }
  ' || invalid POSTGRES_SYNC_STANDBY_NAMES
}

# Replace our own previous CIDR on restart, preserving operator-managed rules.
clear_replication_rule() {
  hba=$1/pg_hba.conf
  if grep -qxF "$REPLICATION_MARKER" "$hba"; then
    temp_hba=$(mktemp "$hba.XXXXXX")
    awk -v marker="$REPLICATION_MARKER" '
      $0 == marker { getline; next }
      { print }
    ' "$hba" > "$temp_hba"
    mv "$temp_hba" "$hba"
  fi
}

configure_hba() {
  hba=$1/pg_hba.conf
  if [ "${2:-}" ]; then
    printf '%s\nhost replication replicator %s scram-sha-256\n' "$REPLICATION_MARKER" "$2" >> "$hba"
  fi
  if ! grep -qxF "$RULE" "$hba"; then
    printf '# postgres-autopg (templates/postgres-autopg.sh): the app role from the service subnet\n%s\n' "$RULE" >> "$hba"
  fi
}

# The pinned Bookworm image contains a PG18 server and the distro's older
# pg_basebackup. Use an installed PG18 client when present, otherwise extract
# the pinned PGDG client and its libpq as the service user for this backup.
basebackup() (
  case "$(pg_basebackup --version 2>/dev/null || :)" in
    'pg_basebackup (PostgreSQL) 18.'*)
      PGPASSWORD=$POSTGRES_REPLICATION_PASSWORD exec pg_basebackup "$@"
      ;;
  esac
  arch=$(dpkg --print-architecture)
  case "$arch" in
    amd64)
      triplet=x86_64-linux-gnu
      client_hash=4c5cbe1c266f47eca7631e73d8ae3b60582f67120bee3b015110e4b0b4adf76d
      libpq_hash=1da70ff2dbebd26da6b6a225f65b0d2a9a959dd6cfa7b0119af763c5e8b3a9e0
      ;;
    arm64)
      triplet=aarch64-linux-gnu
      client_hash=123f3092318336b843c35f3acecd069746cd3cac82721dc5367acf27f8da18d2
      libpq_hash=a994f2d1c3591929413c7e178742483fbf88475a42ecef0fb06e902b2f331e82
      ;;
    *) invalid 'architecture for the PostgreSQL 18 client' ;;
  esac
  client=$(mktemp -d "$DATA.pgclient.XXXXXX")
  trap 'rm -r "$client"' EXIT
  package_dir=https://apt-archive.postgresql.org/pub/repos/apt/pool/main/p/postgresql-18
  version=18.7-1.pgdg12+2
  /usr/lib/apt/apt-helper download-file "$package_dir/postgresql-client-18_${version}_$arch.deb" "$client/client.deb" "SHA256:$client_hash"
  /usr/lib/apt/apt-helper download-file "$package_dir/libpq5_${version}_$arch.deb" "$client/libpq.deb" "SHA256:$libpq_hash"
  dpkg-deb -x "$client/client.deb" "$client"
  dpkg-deb -x "$client/libpq.deb" "$client"
  LD_LIBRARY_PATH="$client/usr/lib/$triplet" PGPASSWORD=$POSTGRES_REPLICATION_PASSWORD \
    "$client/usr/lib/postgresql/18/bin/pg_basebackup" "$@"
)

case "$ROLE" in primary|replica) ;; *) invalid POSTGRES_ROLE ;; esac
PORT=$(port_number "${POSTGRES_PORT-5432}" POSTGRES_PORT)

if [ "$ROLE" = replica ]; then
  valid_password "${POSTGRES_PASSWORD:-}" || invalid POSTGRES_PASSWORD
  valid_password "${POSTGRES_REPLICATION_PASSWORD:-}" || invalid POSTGRES_REPLICATION_PASSWORD
  PRIMARY_HOST=${POSTGRES_PRIMARY_HOST:-}
  valid_address host "$PRIMARY_HOST" || invalid POSTGRES_PRIMARY_HOST
  PRIMARY_PORT=$(port_number "${POSTGRES_PRIMARY_PORT-5432}" POSTGRES_PRIMARY_PORT)
  APP_NAME=${POSTGRES_APP_NAME:-}
  SLOT=${POSTGRES_SLOT_NAME:-}
  case "$APP_NAME" in *[!abcdefghijklmnopqrstuvwxyz0123456789_-]*) invalid POSTGRES_APP_NAME ;; esac
  case "$SLOT" in *[!abcdefghijklmnopqrstuvwxyz0123456789_]*) invalid POSTGRES_SLOT_NAME ;; esac
  [ "${#APP_NAME}" -le 63 ] || invalid POSTGRES_APP_NAME
  [ "${#SLOT}" -le 63 ] || invalid POSTGRES_SLOT_NAME

  umask 077
  if [ ! -f "$DATA/PG_VERSION" ]; then
    # Recover space left by a bootstrap interrupted before its EXIT traps ran.
    for orphan in "$DATA".bootstrap.* "$DATA".pgclient.*; do
      if [ -d "$orphan" ] && [ ! -L "$orphan" ]; then rm -r "$orphan"; fi
    done
    if [ -e "$DATA" ] || [ -L "$DATA" ]; then
      [ -d "$DATA" ] && [ ! -L "$DATA" ] && [ -r "$DATA" ] && [ -x "$DATA" ] || invalid PGDATA
      for entry in "$DATA"/* "$DATA"/.[!.]* "$DATA"/..?*; do
        if [ -e "$entry" ] || [ -L "$entry" ]; then invalid PGDATA; fi
      done
    fi
    # Publish only a completed backup. PG_VERSION alone can exist in a partial backup.
    backup=$(mktemp -d "$DATA.bootstrap.XXXXXX")
    trap 'if [ -d "$backup" ]; then rm -r "$backup"; fi' EXIT
    set -- -D "$backup" -h "$PRIMARY_HOST" -p "$PRIMARY_PORT" -U replicator -w -R -X stream
    if [ "$SLOT" ]; then set -- "$@" -S "$SLOT"; fi
    basebackup "$@"
    [ -f "$backup/PG_VERSION" ] && [ -f "$backup/standby.signal" ] || invalid PGDATA
    if [ -d "$DATA" ]; then rmdir "$DATA"; fi
    mv "$backup" "$DATA"
    trap - EXIT
  fi
  # Promotion removes standby.signal. A subsequent start needs an explicit role change.
  [ -f "$DATA/standby.signal" ] || invalid PGDATA
  chmod 0700 "$DATA"

  # Keep the password outside PGDATA so a later base backup cannot copy it.
  passfile=$DATA.replication.pgpass
  temp_passfile=$(mktemp "$passfile.XXXXXX")
  escaped_host=$(printf '%s' "$PRIMARY_HOST" | sed 's/:/\\:/g')
  printf '%s:%s:replication:replicator:%s\n' "$escaped_host" "$PRIMARY_PORT" "$POSTGRES_REPLICATION_PASSWORD" > "$temp_passfile"
  chmod 0600 "$temp_passfile"
  mv "$temp_passfile" "$passfile"
  conninfo="host=$PRIMARY_HOST port=$PRIMARY_PORT user=replicator passfile=$passfile"
  if [ "$APP_NAME" ]; then conninfo="$conninfo application_name=$APP_NAME"; fi
  auto_conf=$DATA/postgresql.auto.conf
  temp_conf=$(mktemp "$auto_conf.XXXXXX")
  if [ -f "$auto_conf" ]; then
    # Replace the pg_basebackup -R settings and drop the upstream synchronous policy.
    awk '!/^[[:space:]]*(primary_conninfo|primary_slot_name|synchronous_standby_names)[[:space:]]*=/' "$auto_conf" > "$temp_conf"
  fi
  printf "primary_conninfo = '%s'\n" "$conninfo" >> "$temp_conf"
  if [ "$SLOT" ]; then printf "primary_slot_name = '%s'\n" "$SLOT" >> "$temp_conf"; fi
  mv "$temp_conf" "$auto_conf"
  clear_replication_rule "$DATA"
  configure_hba "$DATA"
  printf '{"postgres":{"_extra":{"listen_addresses":"*","hot_standby":"on"}}}\n' > "$SETTINGS"
  exec autopg postmaster --port "$PORT" --data "$DATA" --socket-dir "$SOCK" --log info
fi

[ ! -f "$DATA/standby.signal" ] || invalid PGDATA
: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set: this service was created from a template that did not make it (arca templates install, then create it again; or service_secret_set)}"
if ! valid_password "$POSTGRES_PASSWORD"; then
  echo 'postgres-autopg: POSTGRES_PASSWORD must be letters, digits and . _ ~ - only: it goes into DATABASE_URL as it is' >&2
  exit 64
fi

SUBNET=${POSTGRES_REPLICA_SUBNET-}
SYNC_NAMES=
SYNC_MARKER=$DATA.sync-standbys-initialized
if [ "${POSTGRES_REPLICA_SUBNET+x}" ]; then
  valid_address cidr "$SUBNET" || invalid POSTGRES_REPLICA_SUBNET
  valid_password "${POSTGRES_REPLICATION_PASSWORD:-}" || invalid POSTGRES_REPLICATION_PASSWORD
  SYNC_COMMIT=${POSTGRES_SYNC_COMMIT-remote_write}
  case "$SYNC_COMMIT" in remote_write|on|remote_apply|local|off) ;; *) invalid POSTGRES_SYNC_COMMIT ;; esac
  if [ "${POSTGRES_SYNC_STANDBY_NAMES:-}" ]; then
    SYNC_NAMES=$(standby_names "$POSTGRES_SYNC_STANDBY_NAMES")
  fi
  printf '{"postgres":{"_extra":{"listen_addresses":"*","synchronous_commit":"%s"}}}\n' \
    "$SYNC_COMMIT" > "$SETTINGS"
else
  printf '{"postgres":{"_extra":{"listen_addresses":"*"}}}\n' > "$SETTINGS"
fi

# A restart must not accept a previous subnet while the provisioner runs.
if [ -f "$DATA/pg_hba.conf" ]; then clear_replication_rule "$DATA"; fi

admin_psql() {
  psql -X -q -v ON_ERROR_STOP=1 -h "$SOCK" -p "$PORT" -U postgres -d postgres "$@"
}

provision() {
  i=0
  until pg_isready -q -h "$SOCK" -p "$PORT"; do
    i=$((i + 1))
    if [ "$i" -gt 150 ]; then
      echo 'postgres-autopg: postgres did not accept connections within 300 s' >&2
      return 1
    fi
    sleep 2
  done
  # Local provisioning must also finish during a synchronous standby outage.
  if [ "$SUBNET" ] || [ -f "$SYNC_MARKER" ]; then
    export PGOPTIONS="${PGOPTIONS:+$PGOPTIONS }-c synchronous_commit=local"
  fi
  if [ -z "$SUBNET" ] && [ -f "$SYNC_MARKER" ]; then
    admin_psql <<'SQL'
ALTER SYSTEM RESET synchronous_standby_names;
SELECT pg_reload_conf();
SQL
    rm "$SYNC_MARKER"
  fi
  admin_psql <<'SQL'
\getenv pw POSTGRES_PASSWORD
SET log_statement = 'none';
SELECT 'CREATE ROLE app LOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app') \gexec
SELECT format('ALTER ROLE app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L', :'pw') \gexec
SELECT 'CREATE DATABASE app OWNER app' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'app') \gexec
\connect app
ALTER SCHEMA public OWNER TO app;
SQL
  if [ "$SUBNET" ]; then
    # Suppress errors from this invocation as PostgreSQL diagnostics can contain SQL text.
    if ! admin_psql >/dev/null 2>&1 <<'SQL'
\getenv repl_pw POSTGRES_REPLICATION_PASSWORD
SET log_statement = 'none';
SET log_min_error_statement = 'panic';
SET log_min_duration_statement = -1;
SET pgaudit.log = 'none';
SET password_encryption = 'scram-sha-256';
SELECT 'CREATE ROLE replicator' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'replicator') \gexec
SELECT format('ALTER ROLE replicator WITH REPLICATION LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', :'repl_pw') \gexec
SQL
    then
      echo 'postgres-autopg: replication role provisioning failed' >&2
      return 1
    fi
    # Autopg turns settings.json into command-line GUCs, which ALTER SYSTEM
    # cannot override. Seed the reloadable setting once, then honor HA changes
    # (including RESET) across restarts.
    # Store the marker beside PGDATA so it is local to this primary.
    if [ "$SYNC_NAMES" ] && [ ! -f "$SYNC_MARKER" ]; then
      admin_psql -v names="$SYNC_NAMES" <<'SQL'
ALTER SYSTEM SET synchronous_standby_names = :'names';
SQL
      touch "$SYNC_MARKER"
    fi
  fi
  configure_hba "$DATA" "$SUBNET"
  admin_psql -c 'SELECT pg_reload_conf()' > /dev/null
  echo "postgres-autopg: database app and role app ready on port $PORT"
}

# $$ is the service process. An unsuccessful provisioner must stop it.
main=$$
(
  trap 'echo "postgres-autopg: provisioning failed; stopping the postmaster" >&2; kill -TERM "$main"' EXIT
  provision
  trap - EXIT
) &
exec autopg postmaster --port "$PORT" --data "$DATA" --socket-dir "$SOCK" --log info
