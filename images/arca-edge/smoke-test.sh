#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s IMAGE\n' "$0" >&2
    exit 2
fi

image=$1
sample_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
engine=${CONTAINER_ENGINE:-docker}

# Supply a reserved DNS name and a synthetic value for offline ACME provisioning.
"$engine" run --rm --interactive --pull=never --network=none --entrypoint /bin/sh \
    --volume "$sample_dir/sample.Caddyfile:/etc/caddy/Caddyfile:ro" \
    --env "ARCA_EDGE_LAN_NAME=$(printf '%s.%s' smoke invalid)" \
    --env "CLOUDFLARE_API_TOKEN=$(printf '%040d' 0)" \
    "$image" -eu -s <<'SMOKE'
/usr/bin/caddy version
modules=$(/usr/bin/caddy list-modules)
for module in dns.providers.cloudflare tailscale; do
    if ! printf '%s\n' "$modules" | grep -Fx "$module"; then
        printf 'Missing Caddy module: %s\n' "$module" >&2
        exit 1
    fi
done

for utility in /bin/sh cmp cp head grep chmod mv; do
    command -v "$utility"
done
test -s /etc/ssl/certs/ca-certificates.crt
test -d /data
test -d /config

/usr/bin/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
SMOKE
