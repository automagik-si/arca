#!/bin/bash
set -euo pipefail
umask 077

if [[ $# == 0 ]]; then
  for scenario in slow-seed slow-update rate-limit previous commit-error unreadable-state \
    seed-copy-error failed-check failed-state-check killed-check low-space update-now early-start-stop \
    default-env empty-default-env gateway-env deepseek-env invalid-llm-env normal-stop failed-systemctl-stop; do
    "$BASH" "$0" "$scenario"
    printf 'ok - %s\n' "$scenario"
  done
  exit
fi

files=$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
launcher=$work/workspace
store=$work/data/arca-automagik
ready=$work/run/arca/workspace-ready
state=$store/follow.json
workspace_json=$work/run/arca/workspace.json
dsh_env=$work/run/arca/dsh.env
secrets_dir=$work/run/workspace-secrets
printf -v old '%064d' 1
printf -v new '%064d' 2
printf -v newer '%064d' 3
image=ghcr.io/automagik-si/automagik-server
old_package=$store/sha256-$old
new_package=$store/sha256-$new

# Redirect only the guest filesystem paths. All launcher logic still runs in a separate process.
for file in workspace workspace-release arca-workspace-follow.service; do
  sed -e "s|/data\b|$work/data|g" -e "s#/run/arca\(/\|[[:space:]]\)#$work/run/arca\1#g" \
    -e "s|/run/workspace-secrets\b|$secrets_dir|g" \
    -e "s|/usr/lib/arca/|$work/|g" -e "s|/run/systemd/|$work/run/systemd/|g" \
    "$files/$file" >"$work/$file"
done
chmod +x "$launcher"
mkdir -p "$work/run/arca" "$work/data/automagik/gate-view" "$work/data/gate"
touch "$work/data/gate/marker"
jq -cn --arg ref "$image@sha256:$old" \
  '{schema: 1, current: {ref: $ref, version: "3.9.0"}}' >"$work/install.json"

make_payload() {
  local root=$1 version=$2
  mkdir -p "$root/opt/automagik" "$root/nodejs/bin" "$root/usr/local/bin"
  printf '{"automagik":"%s"}\n' "$version" >"$root/opt/automagik/versions.json"
  touch "$root/opt/automagik/"{entrypoint,gate-entrypoint}.mjs "$root/nodejs/bin/node"
  chmod +x "$root/nodejs/bin/node"
}
make_payload "$work/root" 3.9.0

# Advance the launcher's clock without waiting in real time.
cat >"$work/bash-env" <<'ENV'
if [[ ${0##*/} == workspace && ${1:-} == check ]]; then
  export check_pid=$BASHPID
fi
sleep() {
  [[ $1 == 1 ]] || return 90
  SECONDS=$((SECONDS + 10))
  local elapsed
  read -r elapsed <"$work/elapsed"
  printf '%d\n' "$((elapsed + 10))" >"$work/elapsed"
}
ENV

systemctl() {
  # systemd refuses the socket until the launcher supplies its listening address.
  if [[ $1 == stop && " $* " == *" arca-workspace-relay.socket "* &&
        ! -f $work/run/systemd/system/arca-workspace-relay.socket.d/listen.conf ]]; then
    return 5
  fi
  case "$*" in
    'start arca-workspace-follow.service')
      local rc=0
      local -a start post
      read -ra start <<<"$(sed -n 's/^ExecStart=//p' "$work/arca-workspace-follow.service")"
      read -ra post <<<"$(sed -n 's/^ExecStopPost=//p' "$work/arca-workspace-follow.service")"
      "${start[@]}" || rc=$?
      if (( ${#post[@]} )); then "${post[@]}"; fi
      return "$rc"
      ;;
    'stop arca-workspace-gate.service arca-workspace-dsh.service')
      if [[ -f $work/elapsed ]]; then cp "$work/elapsed" "$work/waited"; fi
      rm -f "$work/active"
      touch "$work/stopped"
      ;;
    'reset-failed arca-workspace-gate.service arca-workspace-dsh.service')
      test -f "$work/stopped" && rm -f "$work/start-limit"
      ;;
    'start arca-workspace-dsh.service arca-workspace-gate.service')
      test ! -e "$work/start-limit" || return 1
      cp "$work/bound" "$work/active"
      rm -f "$work/stopped"
      printf '0\n' >"$work/elapsed"
      ;;
    'is-active --quiet arca-workspace-dsh.service'|'is-active --quiet arca-workspace-gate.service')
      test -f "$work/active"
      ;;
    'is-failed --quiet arca-workspace-dsh.service arca-workspace-gate.service')
      test -f "$work/start-limit"
      ;;
    'start arca-workspace-relay.socket arca-workspace-follow.timer') touch "$work/relay" ;;
    'start --no-block arca-workspace-follow.service') touch "$work/queued" ;;
    'daemon-reload'|'start --no-block arca-workspace-start.service') ;;
    'stop arca-workspace-follow.timer arca-workspace-follow.service arca-workspace-start.service') ;;
    'stop arca-workspace-relay.socket arca-workspace-relay.service arca-workspace-gate.service arca-workspace-dsh.service')
      printf 'stop relay socket\n' >>"$work/shutdown"
      return "$stop_status"
      ;;
    'stop arca-workspace-relay.service arca-workspace-gate.service arca-workspace-dsh.service') ;;
    *) return 90 ;;
  esac
}

mountpoint() {
  [[ $1 == -q ]] || return 90
  case $2 in
    "$work/data") test ! -f "$work/data-unmounted" ;;
    "$work/run/arca/release") test -f "$work/bound" ;;
    *) return 90 ;;
  esac
}
mount() {
  [[ $1 == --bind && $3 == "$work/run/arca/release" ]] || return 90
  local source=$2
  if [[ $source == / ]]; then source=$work/root; fi
  rmdir "$3" && ln -s "$source" "$3" || return 90
  printf '%s\n' "$2" >"$work/bound"
  printf '%s\n' "$2" >>"$work/launches"
}
umount() {
  case $1 in
    "$work/run/arca/release") rm "$1" "$work/bound" ;;
    "$work/data")
      test -f "$work/data-synced" && touch "$work/data-unmounted" || return
      printf 'unmount data\n' >>"$work/shutdown"
      ;;
    *) return 90 ;;
  esac
}

install() {
  if [[ $* == '-d -m 0700 -o workspace -g workspace '* ]]; then
    shift 7
    mkdir -p -- "$@"
  else
    command install "$@"
  fi
}

chown() { test "$1" = workspace:workspace && test -f "$2"; }
ip() {
  test "$*" = '-4 -o addr show scope global' || return 90
  printf '2: eth0 inet 192.0.2.1/24\n'
}

curl() {
  case ${*: -1} in
    */server-lane/server-image.json|*/v"$lane_version"/server-image.json)
      jq -cn --arg image "$image" --arg version "$lane_version" --arg digest "sha256:$lane_digest" \
        '{schema: 1, image: $image, version: $version, digest: $digest, ref: ($image + "@" + $digest)}'
      ;;
    http://*:3081/|http://*:3082/)
      local active elapsed
      read -r active <"$work/active"
      read -r elapsed <"$work/elapsed"
      if [[ $active == "$unhealthy" ]]; then
        touch "$work/start-limit"
        printf '%s\n' "$elapsed" >"$work/failed-at"
        printf '503'
      elif (( elapsed < healthy_after )) || [[ ${*: -1} == *:3082/ && $gate_unfenced == yes ]]; then
        printf '503'
      else
        printf '401'
      fi
      ;;
    *) return 90 ;;
  esac
}

cp() {
  case ${3:-} in
    /opt)
      if [[ $seed_error == yes ]]; then
        mkdir -p "$5/opt"
        return 1
      fi
      command cp -a -- "$work/root/opt" "$work/root/nodejs" "$5"
      ;;
    /usr/local/bin) command cp -a -- "$work/root/usr/local/bin" "$4" ;;
    *) command cp "$@" ;;
  esac
}
df() {
  test "$*" = "-B1 --output=avail -- $store" || return 90
  printf 'Avail\n %s\n' "$free_bytes"
}
cosign() { return 0; }
skopeo() { touch "$work/fetched"; }
sync() {
  if [[ $* == "-f $work/data" ]]; then
    touch "$work/data-synced"
    printf 'sync data\n' >>"$work/shutdown"
  fi
}
date() {
  test "$*" = +%s || return 90
  printf '%s\n' "$fixture_now"
}
umoci() {
  touch "$work/unpacking"
  case $check_outcome in
    failed) return 1 ;;
    killed) kill -KILL "${check_pid:?}" ;;
    success) make_payload "$store/.stage/bundle/rootfs" "$lane_version" ;;
  esac
}

export work launcher store image BASH_ENV=$work/bash-env
export lane_version=3.9.0 lane_digest=$old healthy_after=0 unhealthy='' gate_unfenced=no
export seed_error=no check_outcome=success free_bytes=$((8 * 1024 * 1024 * 1024)) fixture_now=1800000000
export stop_status=0
export -f systemctl mountpoint mount umount install curl cp df cosign skopeo sync date umoci make_payload
export -f chown ip
printf 'launch URL\n' >"$work/data/automagik/gate-view/launch-url"

next_lane() {
  lane_version=3.10.0
  lane_digest=$new
}
assert_serving() {
  test "$(cat "$work/active")" = "$1"
  test -f "$work/relay"
  "$launcher" ready
}

write_workspace() {
  jq -cn --argjson config "$1" '
    {settings: {publicUrl: "https://workspace.example", AUTOMAGIK_GATE_CLOUD_WORKSPACE: "demo"},
      secrets: {}} * $config
  ' >"$workspace_json"
}

assert_no_llm_keys() {
  test ! -e "$secrets_dir/AUTOMAGIK_LLM_GATEWAY_KEY"
  test ! -e "$secrets_dir/DEEPSEEK_API_KEY"
  test ! -e "$secrets_dir/deepseek_api_key"
}

case $1 in
  slow-seed)
    healthy_after=120
    "$launcher" boot
    assert_serving "$old_package"
    test "$(cat "$work/elapsed")" = 120
    ;;
  slow-update)
    "$launcher" boot
    next_lane
    healthy_after=290
    "$launcher" boot
    assert_serving "$new_package"
    test "$(cat "$work/elapsed")" = 290
    test "$(jq -r .previous.ref "$state")" = "$image@sha256:$old"
    ;;
  rate-limit)
    "$launcher" boot
    next_lane
    unhealthy=$new_package
    : >"$work/launches"
    "$launcher" boot
    assert_serving "$old_package"
    test "$(cat "$work/launches")" = "$new_package"$'\n'"$old_package"
    test "$(jq -r .refused "$state")" = "$image@sha256:$new"
    test "$(cat "$work/failed-at")" -lt 30
    test "$(cat "$work/waited")" -lt 30
    ;;
  previous)
    "$launcher" boot
    next_lane
    "$launcher" boot
    # A newer candidate has already failed when this formerly healthy release fails.
    jq --arg ref "$image@sha256:$newer" --argjson retry "$((fixture_now + 3600))" \
      '.refused = $ref | .retryAfter = $retry' "$state" >"$state.new"
    mv "$state.new" "$state"
    lane_version=3.11.0
    lane_digest=$newer
    rm "$ready" "$work/relay"
    unhealthy=$new_package
    "$launcher" boot
    assert_serving "$old_package"
    test "$(jq -r .current.ref "$state")" = "$image@sha256:$old"
    test "$(jq -r .refused "$state")" = "$image@sha256:$new"
    next_lane
    unhealthy=''
    fixture_now=$((fixture_now + 3599))
    "$launcher" boot
    assert_serving "$old_package"
    test "$(jq -r .pending "$state")" = null
    fixture_now=$((fixture_now + 1))
    "$launcher" boot
    assert_serving "$new_package"
    test "$(jq -r .refused "$state")" = null
    test "$(jq 'has("retryAfter")' "$state")" = false
    ;;
  commit-error)
    "$launcher" boot
    next_lane
    "$launcher" check
    mkdir "$state.new"
    "$launcher" boot 2>"$work/log"
    assert_serving "$new_package"
    grep -q 'could not commit .* continuing to serve' "$work/log"
    test "$(jq -r .pending.ref "$state")" = "$image@sha256:$new"
    test -d "$old_package"
    rmdir "$state.new"
    lane_version=3.11.0
    lane_digest=$newer
    systemctl start arca-workspace-follow.service
    test "$(jq -r .pending.ref "$state")" = "$image@sha256:$newer"
    test -f "$new_package/opt/automagik/versions.json"
    assert_serving "$new_package"
    ;;
  unreadable-state)
    mkdir -p "$store"
    printf '{' >"$state"
    "$launcher" boot 2>"$work/log"
    assert_serving "$old_package"
    grep -q 'setting aside unreadable release state' "$work/log"
    test "$(cat "$state.bad")" = '{'
    test "$(jq -r .current.ref "$state")" = "$image@sha256:$old"
    test -f "$work/data/gate/marker"
    next_lane
    "$launcher" boot
    assert_serving "$new_package"
    ;;
  seed-copy-error)
    seed_error=yes
    "$launcher" boot 2>"$work/log"
    assert_serving /
    grep -q 'could not copy the image release to the workspace disk' "$work/log"
    test -f "$work/data/gate/marker"
    test ! -e "$old_package"
    ;;
  failed-state-check)
    "$launcher" boot
    mkdir "$store/.stage"
    printf '{' >"$state"
    if systemctl start arca-workspace-follow.service 2>"$work/log"; then exit 1; fi
    test ! -e "$store/.stage"
    assert_serving "$old_package"
    ;;
  failed-check|killed-check|low-space)
    "$launcher" boot
    next_lane
    case $1 in
      failed-check) check_outcome=failed; expected=1 ;;
      killed-check) check_outcome=killed; expected=137 ;;
      low-space) free_bytes=$((4 * 1024 * 1024 * 1024 - 1)); expected=1 ;;
    esac
    status=0
    systemctl start arca-workspace-follow.service 2>"$work/log" || status=$?
    test "$status" = "$expected"
    if [[ $1 == low-space ]]; then
      grep -q 'requires at least 4 GiB free' "$work/log"
      test ! -e "$work/fetched"
    else
      test -f "$work/unpacking"
    fi
    test ! -e "$store/.stage"
    test "$(jq -r .pending "$state")" = null
    assert_serving "$old_package"
    ;;
  update-now)
    if "$launcher" update-now 2>"$work/log"; then exit 1; fi
    grep -q 'the workspace is not ready' "$work/log"
    test ! -e "$work/queued"
    "$launcher" boot
    next_lane
    "$launcher" update-now
    test -f "$work/queued"
    test "$(jq -r .pending "$state")" = null
    systemctl start arca-workspace-follow.service
    test "$(jq -r .pending.ref "$state")" = "$image@sha256:$new"
    assert_serving "$old_package"
    gate_unfenced=yes
    if "$launcher" ready; then exit 1; fi
    gate_unfenced=no
    rm "$work/data/automagik/gate-view/launch-url"
    if "$launcher" ready; then exit 1; fi
    ;;
  early-start-stop)
    jq -cn --arg override '{"AUTOMAGIK_GATE_CLOUD_ISSUER":"invalid value"}' \
      '{settings: {publicUrl: "", AUTOMAGIK_GATE_CLOUD_ISSUER: "issuer"},
        secrets: {AUTOMAGIK_GATE_CLOUD: $override}}' >"$work/run/arca/workspace.json"
    status=0
    "$launcher" start 2>"$work/log" || status=$?
    test "$status" = 5
    grep -q 'invalid workspace environment value' "$work/log"
    test ! -e "$work/run/systemd/system/arca-workspace-relay.socket.d/listen.conf"
    "$launcher" stop
    test -f "$work/data-unmounted"
    rm "$work/data-synced"
    "$launcher" stop
    test ! -e "$work/data-synced"
    ;;
  default-env)
    write_workspace '{"secrets":{"GITHUB_TOKEN":"github-test-token"}}'
    "$launcher" start
    diff -u <(printf '%s\n' 'AUTOMAGIK_GATE_CLOUD_WORKSPACE="demo"') "$dsh_env"
    diff -u <(printf '%s\n' 'AUTOMAGIK_GATE_ORIGIN="https://workspace.example"' \
      'AUTOMAGIK_GATE_CLOUD_WORKSPACE="demo"') "$work/run/arca/gate.env"
    test "$(stat -c %a "$dsh_env")" = 600
    test "$(stat -c %a "$secrets_dir/GITHUB_TOKEN")" = 400
    cmp <(printf 'github-test-token') "$secrets_dir/GITHUB_TOKEN"
    assert_no_llm_keys
    ;;
  empty-default-env)
    write_workspace '{"settings": {
      "AUTOMAGIK_LLM_GATEWAY_URL": "",
      "AUTOMAGIK_LLM_GATEWAY_NAME": "",
      "AUTOMAGIK_LLM_GATEWAY_MODELS": "",
      "AUTOMAGIK_LLM_DEFAULT_MODEL": "",
      "AUTOMAGIK_PRELOAD": ""
    }}'
    "$launcher" start
    diff -u <(printf '%s\n' 'AUTOMAGIK_GATE_CLOUD_WORKSPACE="demo"') "$dsh_env"

    jq '.secrets.AUTOMAGIK_LLM_DEFAULT_MODEL = "gateway/smart"' "$workspace_json" >"$work/override.json"
    mv "$work/override.json" "$workspace_json"
    chmod u+w "$secrets_dir/GITHUB_TOKEN"
    "$launcher" start
    diff -u <(printf '%s\n' 'AUTOMAGIK_GATE_CLOUD_WORKSPACE="demo"' \
      'AUTOMAGIK_LLM_DEFAULT_MODEL="gateway/smart"') "$dsh_env"
    ;;
  gateway-env)
    write_workspace '{
      "settings": {
        "AUTOMAGIK_LLM_GATEWAY_URL": "https://settings.example/v1",
        "AUTOMAGIK_LLM_GATEWAY_NAME": "AI Gateway",
        "AUTOMAGIK_LLM_GATEWAY_MODELS": "gateway/fast,gateway/smart",
        "AUTOMAGIK_LLM_DEFAULT_MODEL": "gateway/base"
      },
      "secrets": {
        "AUTOMAGIK_LLM_GATEWAY": "{\"AUTOMAGIK_LLM_GATEWAY_URL\":\"https://bundle.example/v1\",\"AUTOMAGIK_LLM_DEFAULT_MODEL\":\"gateway/smart\"}",
        "AUTOMAGIK_LLM_GATEWAY_URL": "https://gateway.example/v1",
        "AUTOMAGIK_PRELOAD": "omni,genie",
        "AUTOMAGIK_LLM_GATEWAY_KEY": "gateway-test-key\n\n"
      }
    }'
    "$launcher" start
    diff -u <(printf '%s\n' 'AUTOMAGIK_GATE_CLOUD_WORKSPACE="demo"' \
      'AUTOMAGIK_LLM_GATEWAY_URL="https://gateway.example/v1"' \
      'AUTOMAGIK_LLM_GATEWAY_NAME="AI Gateway"' \
      'AUTOMAGIK_LLM_GATEWAY_MODELS="gateway/fast,gateway/smart"' \
      'AUTOMAGIK_LLM_DEFAULT_MODEL="gateway/smart"' 'AUTOMAGIK_PRELOAD="omni,genie"' \
      'AUTOMAGIK_LLM_GATEWAY_KEY_FILE="/run/arca-secrets/AUTOMAGIK_LLM_GATEWAY_KEY"') "$dsh_env"
    test "$(stat -c %a "$dsh_env")" = 600
    test "$(stat -c %a "$secrets_dir/AUTOMAGIK_LLM_GATEWAY_KEY")" = 400
    cmp <(printf 'gateway-test-key\n\n') "$secrets_dir/AUTOMAGIK_LLM_GATEWAY_KEY"

    write_workspace '{"secrets":{"DEEPSEEK_API_KEY":""}}'
    # The test process lacks the guest root user's permission to overwrite this file.
    chmod u+w "$secrets_dir/GITHUB_TOKEN"
    "$launcher" start
    assert_no_llm_keys
    diff -u <(printf '%s\n' 'AUTOMAGIK_GATE_CLOUD_WORKSPACE="demo"') "$dsh_env"
    ;;
  deepseek-env)
    for config in '{"secrets":{"DEEPSEEK_API_KEY":""}}' '{}' stop; do
      write_workspace '{"secrets":{"DEEPSEEK_API_KEY":"deepseek-test-key"}}'
      "$launcher" start
      diff -u <(printf '%s\n' 'AUTOMAGIK_GATE_CLOUD_WORKSPACE="demo"' \
        'AUTOMAGIK_MODEL_KEY_FILE="/run/arca-secrets/deepseek_api_key"' \
        'DEEPSEEK_API_KEY_FILE="/run/arca-secrets/deepseek_api_key"') "$dsh_env"
      test "$(stat -c %a "$secrets_dir/deepseek_api_key")" = 400
      cmp <(printf 'deepseek-test-key') "$secrets_dir/deepseek_api_key"
      if grep -Fqf "$secrets_dir/deepseek_api_key" "$dsh_env"; then
        echo 'dsh.env contains the raw DeepSeek key' >&2
        exit 1
      fi

      if [[ $config == stop ]]; then
        "$launcher" stop
        test ! -e "$dsh_env"
      else
        write_workspace "$config"
        chmod u+w "$secrets_dir/GITHUB_TOKEN"
        "$launcher" start
        diff -u <(printf '%s\n' 'AUTOMAGIK_GATE_CLOUD_WORKSPACE="demo"') "$dsh_env"
        chmod u+w "$secrets_dir/GITHUB_TOKEN"
      fi
      assert_no_llm_keys
    done
    ;;
  invalid-llm-env)
    for config in \
      '{"settings":{"AUTOMAGIK_LLM_GATEWAY_URL":"https://invalid host"}}' \
      '{"secrets":{"AUTOMAGIK_LLM_GATEWAY_URL":"https://gateway.example\t/v1"}}' \
      '{"settings":{"AUTOMAGIK_LLM_GATEWAY_NAME":"AI Gateway\n"}}' \
      '{"secrets":{"AUTOMAGIK_LLM_GATEWAY_NAME":"AI\u0001Gateway"}}'; do
      write_workspace "$config"
      status=0
      "$launcher" start 2>"$work/log" || status=$?
      test "$status" = 5
      grep -q 'invalid workspace environment value' "$work/log"
      test ! -e "$work/run/systemd/system/arca-workspace-relay.socket.d/listen.conf"
    done
    "$launcher" stop
    test -f "$work/data-unmounted"
    ;;
  normal-stop|failed-systemctl-stop)
    "$launcher" boot
    assert_serving "$old_package"
    mkdir -p "$work/run/systemd/system/arca-workspace-relay.socket.d"
    printf '[Socket]\nListenStream=3082\n' \
      >"$work/run/systemd/system/arca-workspace-relay.socket.d/listen.conf"
    if [[ $1 == failed-systemctl-stop ]]; then stop_status=5; fi
    status=0
    "$launcher" stop || status=$?
    test "$status" = "$stop_status"
    diff -u <(printf '%s\n' 'stop relay socket' 'sync data' 'unmount data') "$work/shutdown"
    test ! -e "$ready"
    test ! -e "$work/bound"
    test -f "$work/data-unmounted"
    ;;
  *) exit 92 ;;
esac
