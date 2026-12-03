#!/usr/bin/env bash
#
# Build a release Fleasion.app for Intel macOS 10.15 (Catalina) and package it.
#
# Run from anywhere:
#   ./build.sh
#
# Output:
#   dist/Fleasion.app
#   dist/Fleasion-<version>-macOS-x86_64.zip
#   dist/Fleasion-<version>-macOS-x86_64.dmg
#
# Requires a macOS host with the x86_64-apple-darwin Rust target, Xcode command
# line tools (codesign, ditto, hdiutil, otool) and the icon at
# assets/Fleasion.icns.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

TARGET="x86_64-apple-darwin"
APP_NAME="Fleasion"
VERSION="$(sed -n 's/^version = "\([^"]*\)"$/\1/p' Cargo.toml | head -n 1)"
BINARY="target/${TARGET}/release/fleasion"
APP="dist/${APP_NAME}.app"
ZIP="dist/${APP_NAME}-${VERSION}-macOS-x86_64.zip"
DMG="dist/${APP_NAME}-${VERSION}-macOS-x86_64.dmg"
STAGING="dist/dmg-staging"
ICON="assets/Fleasion.icns"

trap 'rm -rf "$STAGING"' EXIT

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "build.sh: run this on macOS; codesign, ditto, hdiutil and otool are required." >&2
    exit 1
fi

for command in cargo codesign ditto hdiutil otool; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "build.sh: '$command' was not found in PATH." >&2
        exit 1
    fi
done

if [[ -z "$VERSION" ]]; then
    echo "build.sh: could not read the workspace version from Cargo.toml." >&2
    exit 1
fi

if [[ ! -f "$ICON" ]]; then
    echo "build.sh: missing $ICON." >&2
    exit 1
fi

if command -v rustup >/dev/null 2>&1 \
    && ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "build.sh: install the target with: rustup target add $TARGET" >&2
    exit 1
fi

binary_min_macos_version() {
    otool -l "$1" | awk '
        $1 == "cmd" && $2 == "LC_BUILD_VERSION" { build = 1; next }
        build && $1 == "minos" { print $2; exit }
        $1 == "cmd" && $2 == "LC_VERSION_MIN_MACOSX" { legacy = 1; next }
        legacy && $1 == "version" { print $2; exit }
    '
}

min_macos_is_above_10_15() {
    awk -v version="$1" 'BEGIN {
        split(version, parts, ".")
        major = parts[1] + 0
        minor = (2 in parts) ? parts[2] + 0 : 0
        exit (major > 10 || (major == 10 && minor > 15)) ? 0 : 1
    }'
}

export MACOSX_DEPLOYMENT_TARGET="10.15"

echo "Building ${APP_NAME} ${VERSION} for ${TARGET}..."
cargo build --release --locked --target "$TARGET" -p fleasion --bin fleasion

if [[ ! -x "$BINARY" ]]; then
    echo "build.sh: expected a release binary at $BINARY." >&2
    exit 1
fi

MIN_MACOS="$(binary_min_macos_version "$BINARY")"
if [[ -z "$MIN_MACOS" ]]; then
    echo "build.sh: could not read the minimum macOS version from $BINARY." >&2
    exit 1
fi
if min_macos_is_above_10_15 "$MIN_MACOS"; then
    echo "build.sh: $BINARY requires macOS ${MIN_MACOS}, above the 10.15 target." >&2
    exit 1
fi
echo "Minimum macOS version: ${MIN_MACOS}"

rm -rf "$APP" "$ZIP" "$DMG" "$STAGING"
mkdir -p "${APP}/Contents/MacOS" "${APP}/Contents/Resources"

install -m 0755 "$BINARY" "${APP}/Contents/MacOS/${APP_NAME}"
install -m 0644 "$ICON" "${APP}/Contents/Resources/${APP_NAME}.icns"

cat > "${APP}/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleExecutable</key>
    <string>${APP_NAME}</string>
    <key>CFBundleIconFile</key>
    <string>${APP_NAME}</string>
    <key>CFBundleIdentifier</key>
    <string>com.fleasion.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleSignature</key>
    <string>????</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key>
    <string>10.15</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

printf 'APPL????' > "${APP}/Contents/PkgInfo"

echo "Ad-hoc signing ${APP}..."
codesign --force --deep -s - "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

echo "Zipping ${ZIP}..."
ditto -c -k --keepParent "$APP" "$ZIP"

echo "Building ${DMG}..."
mkdir -p "$STAGING"
ditto "$APP" "${STAGING}/${APP_NAME}.app"
ln -s /Applications "${STAGING}/Applications"
hdiutil create \
    -volname "${APP_NAME}" \
    -srcfolder "$STAGING" \
    -ov \
    -format UDZO \
    "$DMG"
hdiutil verify "$DMG"

echo
echo "Built:"
echo "  ${ROOT}/${APP}"
echo "  ${ROOT}/${ZIP}"
echo "  ${ROOT}/${DMG}"
