#!/usr/bin/env bash
# Puts the tools that .arca/land.json uses, and that a host need not have, into /cache/tools: cargo-nextest as
# scripts/ci-setup.sh pins it, and the Node that .github/workflows/ci.yml pins. Each archive is checked against its SHA-256.
set -euo pipefail

node_version=24.11.0
node_sha256=46da9a098973ab7ba4fca76945581ecb2eaf468de347173897044382f10e0a0a
# shellcheck disable=SC1090
source <(grep -E '^NEXTEST_(VERSION|SHA256|URL)=' "$(dirname "$0")/ci-setup.sh")

tools=/cache/tools
pins="cargo-nextest $NEXTEST_VERSION, node $node_version"
if [ "$(cat "$tools/pins" 2>/dev/null)" = "$pins" ]; then exit 0; fi

fetch() { # <url> <sha256> <file>
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$3" "$1"
  printf '%s  %s\n' "$2" "$3" | sha256sum -c - >/dev/null
}
rm -rf "$tools"
mkdir -p "$tools/bin"
fetch "$NEXTEST_URL" "$NEXTEST_SHA256" /tmp/nextest.tar.gz
tar -xzf /tmp/nextest.tar.gz -C "$tools/bin" cargo-nextest
fetch "https://nodejs.org/dist/v$node_version/node-v$node_version-linux-x64.tar.xz" "$node_sha256" /tmp/node.tar.xz
mkdir "$tools/node"
tar -xJf /tmp/node.tar.xz -C "$tools/node" --strip-components=1
for name in node npm npx; do ln -s "../node/bin/$name" "$tools/bin/$name"; done
echo "$pins" >"$tools/pins"
