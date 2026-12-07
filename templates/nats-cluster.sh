set -eu
export LC_ALL=C
STORE=${ARCA_NATS_STORE_DIR:-/data/jetstream}
CONF=${ARCA_NATS_CONF:-/tmp/nats-server.conf}
SERVER=${ARCA_NATS_SERVER:-/usr/local/bin/nats-server}

invalid() {
  printf 'nats-cluster: invalid or missing %s\n' "$1" >&2
  exit 64
}

check_label() {
  case "$2" in
    '' | -* | *[!a-z0-9-]*) invalid "$1" ;;
  esac
  [ "${#2}" -le "$3" ] || invalid "$1"
}

check_label NATS_CLUSTER_NAME "${NATS_CLUSTER_NAME-}" 63
check_label NATS_SERVER_NAME "${NATS_SERVER_NAME-}" 63
DOMAIN=${NATS_JETSTREAM_DOMAIN:-$NATS_CLUSTER_NAME}
check_label NATS_JETSTREAM_DOMAIN "$DOMAIN" 63
case "${NATS_CLUSTER_PASSWORD-}" in
  '' | *[!A-Za-z0-9._~-]*) invalid NATS_CLUSTER_PASSWORD ;;
esac
ROLE=${NATS_NODE_ROLE-storage}
case "$ROLE" in
  storage) MAX_FILE_STORE=8589934592 ;;
  witness) MAX_FILE_STORE=67108864 ;;
  *) invalid NATS_NODE_ROLE ;;
esac
TAGS="\"role:$ROLE\""
if [ -n "${NATS_CELL-}" ]; then
  check_label NATS_CELL "$NATS_CELL" 32
  TAGS="$TAGS, \"cell:$NATS_CELL\""
fi
case "$STORE" in
  *[!A-Za-z0-9._/-]*) invalid ARCA_NATS_STORE_DIR ;;
  /*) ;;
  *) invalid ARCA_NATS_STORE_DIR ;;
esac

# Validate and normalize endpoints for duplicate detection. ENVIRON preserves literal input,
# including newlines and backslashes. Only validated strings reach the configuration.
check_endpoints() {
  ENDPOINTS="$1" ENDPOINT_LIMIT="$2" awk '
    function ipv4(text, parts, i) {
      if (split(text, parts, /[.]/) != 4) return 0
      for (i = 1; i <= 4; i++)
        if (parts[i] !~ /^[0-9]+$/ || length(parts[i]) > 3 ||
            parts[i] ~ /^0[0-9]/ || parts[i] + 0 > 255) return 0
      return 1
    }
    function hostname(text, labels, count, i) {
      if (length(text) > 253 || text !~ /^[a-z0-9][a-z0-9.-]*$/) return 0
      if (text == "localhost" || text ~ /[.]localhost$/) return 0
      count = split(text, labels, /[.]/)
      for (i = 1; i <= count; i++)
        if (length(labels[i]) > 63 || labels[i] !~ /^[a-z0-9]/ || labels[i] !~ /[a-z0-9]$/)
          return 0
      return 1
    }
    function ipv6(text, tail, octets, halves, groups, n, count, key, i, j, word) {
      if (text ~ /[.]/) {
        tail = text
        sub(/^.*:/, "", tail)
        if (tail == text || !ipv4(tail)) return ""
        split(tail, octets, /[.]/)
        sub(/[0-9.]+$/, sprintf("%x:%x", octets[1]*256+octets[2], octets[3]*256+octets[4]), text)
      }
      if (text !~ /^[0-9a-f:]+$/ || text ~ /:::/) return ""
      n = split(text, halves, /::/)
      if (n > 2) return ""
      count = 0
      for (i = 1; i <= n; i++) {
        key[i] = ""
        if (n == 2 && halves[i] == "") continue
        word = split(halves[i], groups, /:/)
        for (j = 1; j <= word; j++) {
          if (groups[j] == "" || length(groups[j]) > 4) return ""
          sub(/^0+/, "", groups[j])
          key[i] = key[i] ":" (groups[j] == "" ? "0" : groups[j])
          count++
        }
      }
      if (n == 1) return count == 8 ? key[1] : ""
      if (count >= 8) return ""
      while (count++ < 8) key[1] = key[1] ":0"
      return key[1] key[2]
    }
    function hex(word, i, number) {
      number = 0
      for (i = 1; i <= length(word); i++)
        number = number * 16 + index("0123456789abcdef", substr(word, i, 1)) - 1
      return number
    }
    function mapped_ipv4(host, words, high, low) {
      sub(/^:0:0:0:0:0:ffff:/, "", host)
      split(host, words, /:/)
      high = hex(words[1])
      low = hex(words[2])
      return sprintf("%d.%d.%d.%d", int(high/256), high%256, int(low/256), low%256)
    }
    function endpoint(text, host, port) {
      port = text
      sub(/^.*:/, "", port)
      if (port !~ /^[1-9][0-9]*$/ || length(port) > 5 || port + 0 > 65535) return ""
      if (text ~ /^\[[a-f0-9:.]+\]:[0-9]+$/) {
        host = text
        sub(/^\[/, "", host)
        sub(/\]:[0-9]+$/, "", host)
        host = ipv6(host)
        if (host == "" || host ~ /^:0:0:0:0:0:0:0:[01]$/) return ""
        if (host !~ /^:0:0:0:0:0:ffff:/) return "[" host "]:" port
        host = mapped_ipv4(host)
      } else {
        if (text !~ /^[a-z0-9.-]+:[0-9]+$/) return ""
        host = text
        sub(/:[0-9]+$/, "", host)
      }
      if (host ~ /^[0-9.]+$/) {
        if (!ipv4(host) || host == "0.0.0.0" || host ~ /^127[.]/) return ""
        return host ":" port
      }
      return hostname(host) ? host ":" port : ""
    }
    BEGIN {
      raw = ENVIRON["ENDPOINTS"]
      if (raw == "" || raw ~ /^,|,$|,,/) exit 1
      count = split(raw, routes, /,/)
      if (count > ENVIRON["ENDPOINT_LIMIT"] + 0) exit 1
      for (i = 1; i <= count; i++) {
        key = endpoint(tolower(routes[i]))
        if (key == "" || seen[key]++) exit 1
      }
    }
  '
}

check_endpoints "${NATS_CLUSTER_ROUTES-}" 16 || invalid NATS_CLUSTER_ROUTES
if [ -n "${NATS_CLUSTER_ADVERTISE-}" ]; then
  check_endpoints "$NATS_CLUSTER_ADVERTISE" 1 || invalid NATS_CLUSTER_ADVERTISE
  ADVERTISE="advertise: \"$NATS_CLUSTER_ADVERTISE\""
else
  ADVERTISE='no_advertise: true'
fi

write_config() {
  cat <<CONFIG || return 1
server_name: "$NATS_SERVER_NAME"
port: 4222
http: "0.0.0.0:8222"
server_tags: [$TAGS]
jetstream {
  store_dir: "$STORE"
  domain: "$DOMAIN"
  max_file_store: $MAX_FILE_STORE
  sync_interval: always
}
cluster {
  name: "$NATS_CLUSTER_NAME"
  listen: "0.0.0.0:6222"
  $ADVERTISE
  authorization {
    user: "cluster"
    password: "$NATS_CLUSTER_PASSWORD"
  }
  routes: [
CONFIG
  remaining=$NATS_CLUSTER_ROUTES
  while [ "${remaining#*,}" != "$remaining" ]; do
    printf '    "nats-route://%s@%s",\n' "$CLUSTER_LOGIN" "${remaining%%,*}" || return 1
    remaining=${remaining#*,}
  done
  printf '    "nats-route://%s@%s"\n  ]\n}\n' "$CLUSTER_LOGIN" "$remaining"
}

CLUSTER_LOGIN="cluster:$NATS_CLUSTER_PASSWORD"
umask 077
mkdir -p "$STORE"
TEMP_CONF=$(mktemp "$CONF.XXXXXX")
if ! write_config > "$TEMP_CONF" || ! mv -f "$TEMP_CONF" "$CONF"; then
  rm -f "$TEMP_CONF"
  exit 1
fi
exec "$SERVER" -c "$CONF"
