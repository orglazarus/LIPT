#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Build into a new bundle, keeping any Keychain-authorized installed copy intact.
set -eu
export MACOSX_DEPLOYMENT_TARGET=15.0
export LIPT_SIGN_IDENTITY="${LIPT_SIGN_IDENTITY:--}"
cd "$(dirname "$0")"
parent=${1:-"$PWD/dist/rebuilt"}
mkdir -p "$parent"
app=$(cd "$parent" && pwd)/LIPT.app
if [ -e "$app" ]; then
    echo "Output bundle already exists: $app" >&2
    exit 1
fi
cargo build --locked --release --features large-h2-window --manifest-path ../lipt-rust/Cargo.toml --bin lipt
target=${CARGO_TARGET_DIR:-../lipt-rust/target}
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
res="$app/Contents/Resources"
cp mac/Info.plist "$app/Contents/"
cp mac/Fonts/* mac/RU.zone "$res/"
cp -R mac/*.lproj "$res/"
cp "$target/release/lipt" "$res/lipt"
# Remove Darwin's linker-generated OSO records containing build-machine paths.
xcrun strip -S "$res/lipt"
swiftc -target arm64-apple-macos15.0 -O -parse-as-library mac/LIPTApp.swift mac/Localization.swift mac/Model.swift mac/ProcessLines.swift mac/Noise.swift mac/ProfileFiles.swift mac/RuntimeFiles.swift mac/Appearance.swift mac/SplitRules.swift mac/SplitEditor.swift -o "$app/Contents/MacOS/LIPT"
codesign --force --options runtime --sign "$LIPT_SIGN_IDENTITY" --identifier local.lipt.core "$res/lipt"
LIPT_APP_BUNDLE="$app" sh ./build-network.sh
# One receipt installs the GUI, the protected runtime, and its launchd socket.
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
payload="$stage/root"
runtime="$payload/Library/Application Support/LIPT/Runtime"
mkdir -p "$runtime" "$payload/Library/LaunchDaemons" "$payload/Applications"
for tool in lipt lipt-network lipt-session; do install -m 755 "$res/$tool" "$runtime/$tool"; done
install -m 644 mac/local.lipt.network.plist "$payload/Library/LaunchDaemons/"
ditto --noextattr --norsrc --noacl "$app" "$payload/Applications/LIPT.app"
# Empty component list installs by exact path, without bundle relocation.
printf '%s\n' '<?xml version="1.0"?><plist version="1.0"><array/></plist>' > "$stage/components.plist"
pkgbuild --root "$payload" --component-plist "$stage/components.plist" --scripts mac/installer \
  --ownership recommended --identifier local.lipt.runtime \
  --version "$(/usr/libexec/PlistBuddy -c 'Print LIPTRuntimeVersion' mac/Info.plist)" \
  --install-location / "$stage/raw.pkg"
sh ./package-mac.sh "$stage/raw.pkg" "$(dirname "$app")/LIPT-Runtime.pkg"
