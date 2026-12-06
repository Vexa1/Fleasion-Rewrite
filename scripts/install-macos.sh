#!/usr/bin/env bash
# Download, verify, install and open the published Fleasion macOS build
#
# Releases ship a SHA256SUMS.txt next to their assets and this script verifies the
# download against it. Releases published before that file existed only carry the
# digest GitHub reports for each asset, which is the fallback. No checksum at all
# means no install

# Usage:
#   scripts/install-macos.sh                 install the newest release and open it
#   scripts/install-macos.sh --run           exec the binary so launch errors print
#   scripts/install-macos.sh --zip FILE      install from an already downloaded zip
#   scripts/install-macos.sh --tag TAG       install a specific release
#   scripts/install-macos.sh --tag TAG --sha256 HEX
#
# The script is idempotent: re-running it replaces the same build in place

set -euo pipefail

REPO='Vexa1/Fleasion-Rewrite'
TAG='latest'
DEST="$HOME/Applications"
ZIP=''
RUN=0
SHA256=''
SHA_SET=0

usage() {
    cat <<'USAGE'
Usage:
  scripts/install-macos.sh                 install the newest release and open it
  scripts/install-macos.sh --run           exec the binary so launch errors print
  scripts/install-macos.sh --zip FILE      install from an already downloaded zip
  scripts/install-macos.sh --tag TAG       install a specific release
  scripts/install-macos.sh --tag TAG --sha256 HEX

The script is idempotent: re-running it replaces the same build in place
USAGE
}

fail() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

# Resolve the SHA-256 a release publishes for an asset
#
# Prints a short source label and writes the checksum to $4, or prints nothing
# when neither the release's SHA256SUMS.txt nor the API digest has it
release_checksum() {
    local name="$1" sums="$2" api="$3" out="$4" published
    if curl -fsSL -o "$sums" \
        "https://github.com/$REPO/releases/download/$TAG/SHA256SUMS.txt" 2>/dev/null
    then
        published=$(awk -v name="$name" '{ sub(/^\*/, "", $2) } $2 == name { print $1; exit }' "$sums")
        if [ -n "$published" ]; then
            printf '%s\n' "$published" > "$out"
            printf 'SHA256SUMS.txt\n'
            return 0
        fi
    fi
    # Each asset object starts with its own API url, so split on that marker and
    # read the digest out of the block whose name matches; this survives both
    # pretty-printed and compact JSON
    if curl -fsSL -o "$api" "https://api.github.com/repos/$REPO/releases/tags/$TAG" 2>/dev/null
    then
        published=$(tr -d '\n\r' < "$api" | awk -v name="$name" '
            {
                gsub(/"url": "https:\/\/api\.github\.com\/repos\/[^"]*\/releases\/assets\/[0-9]+"/, "\n&")
                n = split($0, blocks, "\n")
                for (i = 1; i <= n; i++) {
                    if (index(blocks[i], "\"name\": \"" name "\"") == 0 && index(blocks[i], "\"name\":\"" name "\"") == 0) { continue }
                    if (!match(blocks[i], /"sha256:[0-9a-f]+/)) { continue }
                    digest = substr(blocks[i], RSTART + 1, RLENGTH - 1)
                    sub(/^sha256:/, "", digest)
                    if (length(digest) == 64) { print digest; exit }
                }
            }
        ')
        if [ -n "$published" ]; then
            printf '%s\n' "$published" > "$out"
            printf 'the GitHub releases API digest for %s\n' "$TAG"
        fi
    fi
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

if [ "$TAG" = 'latest' ]; then
    TAG=$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=1" 2>/dev/null \
        | grep -o '"tag_name": *"[^"]*"' \
        | head -n 1 \
        | sed 's/.*"\([^"]*\)"$/\1/' || true)
    [ -n "$TAG" ] || fail 'could not resolve the newest release; pass --tag TAG'
    printf 'Using the newest release %s\n' "$TAG"
fi

mkdir -p "$DEST"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -n "$ZIP" ]; then
    [ -f "$ZIP" ] || fail "no such file: $ZIP"
    asset_name=$(basename "$ZIP")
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
if [ "$SHA_SET" -eq 0 ]; then
    checksum_source=$(release_checksum "$asset_name" \
        "$work/SHA256SUMS.txt" "$work/release.json" "$work/digest")
    SHA256=$(cat "$work/digest" 2>/dev/null || true)
    [ -n "$SHA256" ] || fail "no checksum is published for $asset_name in $TAG, so the download cannot be verified; pass --sha256 HEX"
    printf 'Using the checksum from %s\n' "$checksum_source"
fi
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
