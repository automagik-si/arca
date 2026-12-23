# The entrypoint of the edge service (templates/arca-edge.json reads it in, put on one line by service::entrypoint, as
# `sh -ec <it> arca-edge`). It runs in the arca-edge image (Alpine, BusyBox), as root, and execs
# Caddy on the Caddyfile Arca writes.
#
# Arca writes the whole Caddyfile to /etc/caddy/Caddyfile, on the container's root, which a stopped edge takes too.
# While the edge runs it also keeps a copy on the data volume, /data/Caddyfile. An update rebuilds the root from the
# new image, and a re-created instance starts from the image too: either way the root holds the image's own
# Caddyfile again, and the routes would be gone until the next route change. So before Caddy starts: when the file on
# the root is not one Arca wrote (its first line is Arca's) and the volume keeps one that is, the kept copy goes back
# in place. A root file of Arca's always wins, since it is the newer when a route changed while the edge was stopped,
# and it is copied to the volume first, so a rebuild after such a change brings it back too. A copy that cannot be
# made, either way, does not stop Caddy from starting.
#
# A running Caddy took every config Arca writes to the root, but a file written while the edge was stopped, or onto a
# rebuilt root, was never tried. When it differs from the kept copy and Caddy refuses it, the kept copy goes back in
# place, so one bad route does not take every site down at a start.
set -eu
# The ARCA_EDGE_* overrides are for tests.
LIVE=${ARCA_EDGE_CONFIG:-/etc/caddy/Caddyfile}
KEPT=${ARCA_EDGE_KEPT:-/data/Caddyfile}
CADDY=${ARCA_EDGE_CADDY:-/usr/bin/caddy}
MARK='# Written by Arca from this node'"'"'s routes'
arcas() {
  [ -s "$1" ] && head -n 1 "$1" | grep -qF "$MARK"
}
takes() {
  "$CADDY" validate --config "$1" --adapter caddyfile >/dev/null 2>&1
}
back() {
  { cp "$KEPT" "$LIVE.arca-new" && chmod 600 "$LIVE.arca-new" && mv -f "$LIVE.arca-new" "$LIVE"; } || true
}
if arcas "$LIVE"; then
  if cmp -s "$LIVE" "$KEPT"; then
    :
  elif ! takes "$LIVE"; then
    echo "arca-edge: Caddy refuses the newest config. The last one it took is used, if there is one" >&2
    if arcas "$KEPT" && takes "$KEPT"; then
      back
    fi
  else
    { cp "$LIVE" "$KEPT.arca-new" && chmod 600 "$KEPT.arca-new" && mv -f "$KEPT.arca-new" "$KEPT"; } || true
  fi
elif arcas "$KEPT"; then
  back
fi
# caddy-tailscale reads optional TS_AUTHKEY directly from the process environment.
TSNET=$(dirname "$KEPT")/tsnet
(umask 077; mkdir -p "$TSNET")
chmod 700 "$TSNET"
exec "$CADDY" run --config "$LIVE" --adapter caddyfile
