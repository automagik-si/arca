#!/bin/sh
# Builds target/release/Arca Desktop.app from this crate: the release binary, an Info.plist made from Cargo.toml's
# version, and an ad-hoc signature. The same sources and toolchain give the same bundle: nothing in it carries a date,
# a path or a host name. Nothing is installed, registered or published.
#
#     scripts/bundle-macos.sh            # prints the bundle's path
set -eu

cd "$(dirname "$0")/.."
[ "$(uname -s)" = Darwin ] || { echo "bundle-macos.sh: macOS only" >&2; exit 1; }

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ -n "$version" ] || { echo "bundle-macos.sh: no version in Cargo.toml" >&2; exit 1; }

cargo build --release --locked --bin arca-desktop

app="target/release/Arca Desktop.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp target/release/arca-desktop "$app/Contents/MacOS/arca-desktop"

# Web content may load plain http (an app on the lan proxy, a local app): the launcher itself only ever opens http
# and https addresses without a user name.
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleDisplayName</key><string>Arca Desktop</string>
  <key>CFBundleExecutable</key><string>arca-desktop</string>
  <key>CFBundleIdentifier</key><string>si.automagik.arca.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Arca Desktop</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${version}</string>
  <key>CFBundleVersion</key><string>${version}</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.productivity</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoadsInWebContent</key><true/>
    <key>NSAllowsLocalNetworking</key><true/>
  </dict>
</dict>
</plist>
PLIST
printf 'APPL????' > "$app/Contents/PkgInfo"

# Ad-hoc: runs on this Mac as built; a release for others needs a Developer ID signature and notarisation.
codesign --force --sign - --timestamp=none "$app" >/dev/null
codesign --verify --strict "$app"
plutil -lint "$app/Contents/Info.plist" >/dev/null

echo "$(pwd)/$app"
