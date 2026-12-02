#!/bin/bash
set -euo pipefail
umask 077

# shellcheck source=../workspace-release
source "${BASH_SOURCE[0]%/*}/../workspace-release"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
RELEASES=$work/data/arca-automagik
INSTALL_RECORD=$work/install.json
printf -v old '%064d' 1
printf -v new '%064d' 2
pin=$LANE_IMAGE@sha256:$old
next=$LANE_IMAGE@sha256:$new
base=$work/root
old_package=$(release_dir "$pin")
new_package=$(release_dir "$next")
events=$work/events
lane_version=3.10.0
lane_digest=$new
fixed_digest=$new
signed=true
healthy_next=true

assert_eq() {
  if [[ $1 != "$2" ]]; then
    printf 'Expected <%s>, got <%s>\n' "$2" "$1" >&2
    exit 1
  fi
}

make_payload() {
  local root=$1 version=$2
  mkdir -p "$root/opt/"{automagik,apps,am} "$root/nodejs/bin" "$root/usr/local/bin"
  printf '{"automagik":"%s"}\n' "$version" >"$root/opt/automagik/versions.json"
  touch "$root/opt/automagik/"{entrypoint,gate-entrypoint}.mjs
  touch "$root/nodejs/bin/node"
  chmod +x "$root/nodejs/bin/node"
}

curl() {
  local digest=$lane_digest
  case ${*: -1} in
    "$SERVER_RELEASES/server-lane/server-image.json") echo lane >>"$events" ;;
    "$SERVER_RELEASES/v$lane_version/server-image.json") echo fixed >>"$events"; digest=$fixed_digest ;;
    *) return 90 ;;
  esac
  jq -cn --arg image "$LANE_IMAGE" --arg digest "sha256:$digest" --arg version "$lane_version" \
    '{schema: 1, image: $image, digest: $digest, ref: ($image + "@" + $digest), version: $version}'
}

cosign() {
  assert_eq "$*" "verify-attestation --type slsaprovenance1 --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp ^https://github\\.com/automagik-si/automagik/ --certificate-github-workflow-repository automagik-si/automagik $next"
  echo verify >>"$events"
  "$signed"
}

skopeo() {
  assert_eq "$*" "copy --override-os linux --override-arch amd64 docker://$next oci:$RELEASES/.stage/image:server"
  echo fetch >>"$events"
}

umoci() {
  assert_eq "$*" "unpack --rootless --image $RELEASES/.stage/image:server $RELEASES/.stage/bundle"
  make_payload "$RELEASES/.stage/bundle/rootfs" "$lane_version"
}

df() {
  assert_eq "$*" "-B1 --output=avail -- $RELEASES"
  printf 'Avail\n %s\n' "$((8 * 1024 * 1024 * 1024))"
}

sync() { return 0; }

launch_release() {
  test -d "$1" || return 1
  printf '%s\n' "${1##*/}" >>"$events"
  if [[ $1 == "$new_package" ]]; then "$healthy_next"; fi
}

field() {
  jq -r "$1" "$RELEASES/follow.json"
}

make_payload "$base" 3.9.0
jq -cn --arg ref "$pin" '{schema: 1, current: {ref: $ref, version: "3.9.0"}}' >"$INSTALL_RECORD"
mkdir -p "$work/data/"{automagik,gate,caller-keys}
for dir in automagik gate caller-keys; do
  echo "saved $dir" >"$work/data/$dir/marker"
done
seed_release "$base"

case "${1:?scenario required}" in
  newer)
    stage_release
    assert_eq "$(cat "$events")" $'lane\nfixed\nverify\nfetch'
    assert_eq "$(field .current.ref)" "$pin"
    assert_eq "$(field .pending.ref)" "$next"
    test -f "$old_package/opt/automagik/versions.json"
    test -f "$new_package/opt/automagik/versions.json"
    assert_eq "$(stat -c %a "$new_package/opt")" 755
    assert_eq "$(umask)" 0077
    ;;
  same)
    lane_version=3.9.0
    lane_digest=$old
    before=$(cat "$RELEASES/follow.json")
    stage_release
    assert_eq "$(cat "$events")" lane
    assert_eq "$(cat "$RELEASES/follow.json")" "$before"
    test ! -e "$new_package"
    ;;
  unverified)
    signed=false
    before=$(cat "$RELEASES/follow.json")
    if stage_release; then
      echo 'An unverified release was accepted' >&2
      exit 1
    fi
    assert_eq "$(cat "$events")" $'lane\nfixed\nverify'
    assert_eq "$(cat "$RELEASES/follow.json")" "$before"
    test ! -e "$new_package"
    ;;
  disagreement)
    fixed_digest=$old
    if stage_release; then exit 1; fi
    assert_eq "$(cat "$events")" $'lane\nfixed'
    assert_eq "$(field .pending)" null
    test ! -e "$new_package"
    ;;
  unhealthy)
    stage_release
    healthy_next=false
    : >"$events"
    boot_release
    assert_eq "$(cat "$events")" "sha256-$new"$'\n'"sha256-$old"
    assert_eq "$(field .current.ref)" "$pin"
    assert_eq "$(field .pending)" null
    assert_eq "$(field .refused)" "$next"
    : >"$events"
    stage_release
    boot_release
    assert_eq "$(cat "$events")" $'lane\n'"sha256-$old"
    test ! -e "$new_package"
    ;;
  restart)
    stage_release
    rm -rf -- "$base" "$INSTALL_RECORD"
    (
      seed_release "$base"
      boot_release
    )
    assert_eq "$(field .current.ref)" "$next"
    assert_eq "$(field .previous.ref)" "$pin"
    assert_eq "$(field .pending)" null
    test -f "$old_package/opt/automagik/versions.json"
    assert_eq "$(field .current.version)" "$(jq -r .automagik "$new_package/opt/automagik/versions.json")"
    : >"$events"
    (
      seed_release "$base"
      stage_release
      boot_release
    )
    assert_eq "$(cat "$events")" $'lane\n'"sha256-$new"
    for dir in automagik gate caller-keys; do
      assert_eq "$(cat "$work/data/$dir/marker")" "saved $dir"
    done
    ;;
  *) exit 92 ;;
esac
