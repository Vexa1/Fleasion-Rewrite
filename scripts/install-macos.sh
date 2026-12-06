#!/usr/bin/env bash
# Download, verify, install and open the published Fleasion macOS build
#
# Usage:
#   scripts/install-macos.sh                 install the pinned build and open it
#   scripts/install-macos.sh --run           exec the binary so launch errors print
#   scripts/install-macos.sh --zip FILE      install from an already downloaded zip
#   scripts/install-macos.sh --tag TAG --sha256 HEX
#
# The script is idempotent: re-running it replaces the same build in place

set -euo pipefail

REPO='Vexa1/Fleasion-Rewrite'
TAG='v2.4.2b1'
# Recorded from the published v2.4.2b1 macOS asset
SHA256='2e32c93fc5fc3abed329faf12f595ce0672d7a2d122b44a1840e7bcdce021d36'
DEST="$HOME/Applications"
ZIP=''
RUN=0
SHA_SET=0

usage() {
    cat <<'USAGE'
Usage:
  scripts/install-macos.sh                 install the pinned build and open it
  scripts/install-macos.sh --run           exec the binary so launch errors print
  scripts/install-macos.sh --zip FILE      install from an already downloaded zip
  scripts/install-macos.sh --tag TAG --sha256 HEX

The script is idempotent: re-running it replaces the same build in place
USAGE
}

fail() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --run) RUN=1 ;;
        --zip) ZIP="$2"; shift ;;
        --tag) TAG="$2"; shift ;;
        --sha256) SHA256="$2"; SHA_SET=1; shift ;;
        --dir) DEST="$2"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option: $1" ;;
    esac
    shift
done

if [ "$TAG" != 'v2.4.2b1' ] && [ "$SHA_SET" -eq 0 ]; then
    fail "--tag $TAG needs --sha256 HEX (only v2.4.2b1 has a recorded checksum)"
fi

mkdir -p "$DEST"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -n "$ZIP" ]; then
    [ -f "$ZIP" ] || fail "no such file: $ZIP"
else
    asset_path=''
    for page in \
        "https://github.com/$REPO/releases/expanded_assets/$TAG" \
        "https://github.com/$REPO/releases/tag/$TAG"
    do
        html=$(curl -fsSL "$page" 2>/dev/null || true)
        asset_path=$(printf '%s\n' "$html" \
            | grep -o "/$REPO/releases/download/[^\"]*MacOS-Universal\.zip" \
            | head -n 1 || true)
        if [ -n "$asset_path" ]; then
            break
        fi
    done
    if [ -z "$asset_path" ]; then
        fail "no MacOS-Universal.zip asset found for $TAG (pass --zip to install a download)"
    fi
    asset_name=$(basename "$asset_path")
    asset_name=${asset_name//%2B/+}
    ZIP="$work/$asset_name"
    printf 'Downloading %s\n' "$asset_name"
    curl -fL --progress-bar -o "$ZIP" "https://github.com$asset_path"
fi

printf 'Verifying SHA-256\n'
actual=$(shasum -a 256 "$ZIP" | awk '{print $1}')
if [ "$actual" != "$SHA256" ]; then
    fail "checksum mismatch for $ZIP
  expected: $SHA256
  actual:   $actual"
fi

app_name=$(basename "$ZIP" .zip)
app_name=${app_name%-MacOS-Universal}
app="$DEST/$app_name.app"
rm -rf "$app"
if command -v ditto >/dev/null 2>&1; then
    # ditto keeps symlinks, modes and the signature seal intact
    ditto -x -k "$ZIP" "$DEST"
else
    unzip -qo "$ZIP" -d "$DEST"
fi
if [ ! -d "$app" ]; then
    app=$(find "$DEST" -maxdepth 1 -type d -name 'Fleasion-v*.app' | head -n 1 || true)
fi
[ -n "$app" ] && [ -d "$app" ] || fail 'extraction did not produce a Fleasion app bundle'

exe_name=$(grep -A1 '<key>CFBundleExecutable</key>' "$app/Contents/Info.plist" \
    | sed -n 's|.*<string>\(.*\)</string>.*|\1|p' | head -n 1)
[ -n "$exe_name" ] || fail "could not read CFBundleExecutable from $app/Contents/Info.plist"
exe="$app/Contents/MacOS/$exe_name"
[ -f "$exe" ] || fail "missing executable: $exe"
chmod +x "$exe" 2>/dev/null || true

if [ "$(uname -s)" = 'Darwin' ]; then
    xattr -dr com.apple.quarantine "$app" 2>/dev/null || true
    if ! codesign --verify --strict "$app"; then
        fail "the extracted bundle failed signature verification; re-download instead of unzipping with a third-party tool"
    fi
fi

if [ "$RUN" -eq 1 ]; then
    printf 'Running %s\n' "$exe"
    printf 'Launch output and tracebacks appear below\n'
    exec "$exe"
fi

if [ "$(uname -s)" != 'Darwin' ]; then
    printf 'Installed to %s\n' "$app"
    printf 'Not macOS, so the app was not opened\n'
    exit 0
fi

printf 'Opening %s\n' "$app"
if ! open "$app"; then
    fail "macOS refused to open $app; rerun with --run to see the launch error"
fi
sleep 2
if pgrep -f 'Contents/MacOS/Fleasion' >/dev/null 2>&1; then
    printf 'Fleasion is running\n'
else
    printf 'Fleasion did not stay running; rerun with --run to see the launch error\n' >&2
fi
printf 'Fleasion is a menu-bar app: the dashboard opens in a window and adds its Dock icon\n'
printf 'Logs: %s\n' "$HOME/Library/Application Support/FleasionNT/logs/fleasion.log"
