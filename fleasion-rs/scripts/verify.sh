#!/usr/bin/env bash
#
# The Rust port's automated verification. One command runs every check that can
# be run on the current machine, in the order a failure should be read:
#
#   version   Cargo.toml, Cargo.lock and RELEASE_NOTES.md name one version
#   fmt       `cargo fmt --all -- --check`
#   clippy    `clippy --all-targets` against the shipping macOS target, -D warnings
#   check     `cargo check --workspace --all-targets` for the runnable target
#   test      `cargo test --workspace` for the runnable target
#   ui        the headless dashboard layout tests, with their measurements printed
#
# The runnable target is the host's: x86_64-unknown-linux-gnu in the build VM,
# x86_64-apple-darwin on a Mac (and on the macos-15-intel GitHub runner, which is
# where the macOS tests actually execute). Clippy always targets Darwin because
# that is the only target this application ships to; it therefore also compiles
# the macOS-only code paths the Linux run cannot reach.
#
# Usage:
#   scripts/verify.sh                 # every stage
#   scripts/verify.sh --list          # stage names only
#   scripts/verify.sh --only fmt,test # a subset, in the order given
#   scripts/verify.sh --fix           # `cargo fmt` first, then every stage
#
# Logs land in target/verify/<stage>.log and the result table in
# target/verify/summary.tsv. Exit status is 0 only when no stage failed.

set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root" || exit 2

out="$root/target/verify"
mkdir -p "$out"

export PATH="$HOME/.cargo/bin:$PATH"
# The macOS deployment target everything in this workspace is built for.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-10.15}"

case "$(uname -s)" in
Darwin) run_target="x86_64-apple-darwin" ;;
*) run_target="x86_64-unknown-linux-gnu" ;;
esac
darwin_target="x86_64-apple-darwin"

stages=(version fmt clippy check test ui)
only=""
fix=0

while [ $# -gt 0 ]; do
    case "$1" in
    --list)
        printf '%s\n' "${stages[@]}"
        exit 0
        ;;
    --only)
        shift
        only="${1:-}"
        ;;
    --only=*)
        only="${1#--only=}"
        ;;
    --fix)
        fix=1
        ;;
    -h | --help)
        sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *)
        echo "verify.sh: unknown argument: $1" >&2
        exit 2
        ;;
    esac
    shift
done

if [ -n "$only" ]; then
    selected=()
    IFS=',' read -r -a wanted <<<"$only"
    for want in "${wanted[@]}"; do
        found=0
        for stage in "${stages[@]}"; do
            if [ "$stage" = "$want" ]; then
                selected+=("$stage")
                found=1
            fi
        done
        if [ "$found" -eq 0 ]; then
            echo "verify.sh: no such stage: $want (see --list)" >&2
            exit 2
        fi
    done
else
    selected=("${stages[@]}")
fi

if [ "$fix" -eq 1 ]; then
    echo "verify: cargo fmt --all"
    cargo fmt --all || true
fi

# One line per stage in target/verify/summary.tsv: stage, status, seconds, command.
: >"$out/summary.tsv"
failures=0
skipped=0

now() { date +%s; }

# run <stage> <command...>
run() {
    local stage="$1"
    shift
    local log="$out/$stage.log"
    local started
    started="$(now)"
    printf 'verify: %-8s %s\n' "$stage" "$*"
    if "$@" >"$log" 2>&1; then
        local elapsed=$(($(now) - started))
        printf 'verify: %-8s PASS (%ss)\n' "$stage" "$elapsed"
        printf '%s\tPASS\t%s\t%s\n' "$stage" "$elapsed" "$*" >>"$out/summary.tsv"
    else
        local status=$?
        local elapsed=$(($(now) - started))
        printf 'verify: %-8s FAIL (%ss, exit %s) — %s\n' "$stage" "$elapsed" "$status" "$log"
        printf '%s\tFAIL\t%s\t%s\n' "$stage" "$elapsed" "$*" >>"$out/summary.tsv"
        failures=$((failures + 1))
        # The first useful error, so the failure reads without opening the log.
        grep -E '^(error|error\[|warning: unused|test .*FAILED|thread .* panicked)' "$log" | head -n 12 | sed 's/^/    /'
    fi
}

skip() {
    local stage="$1" reason="$2"
    printf 'verify: %-8s SKIP (%s)\n' "$stage" "$reason"
    printf '%s\tSKIP\t0\t%s\n' "$stage" "$reason" >>"$out/summary.tsv"
    skipped=$((skipped + 1))
}

workspace_version() {
    sed -n 's/^version = "\([^"]*\)"$/\1/p' Cargo.toml | head -n 1
}

stage_version() {
    local version lock notes
    version="$(workspace_version)"
    if [ -z "$version" ]; then
        echo "error: no workspace version in Cargo.toml"
        return 1
    fi
    echo "Cargo.toml: $version"
    # Every workspace crate must be locked at the same version.
    lock="$(grep -A1 '^name = "fleasion' Cargo.lock | sed -n 's/^version = "\([^"]*\)"$/\1/p' | sort -u)"
    echo "Cargo.lock: $(echo $lock)"
    if [ "$(echo "$lock" | wc -l)" -ne 1 ] || [ "$lock" != "$version" ]; then
        echo "error: Cargo.lock does not hold every fleasion crate at $version"
        return 1
    fi
    notes="$(sed -n '1s/^# Fleasion Rust v\([0-9][^ ]*\).*$/\1/p' RELEASE_NOTES.md)"
    if [ -z "$notes" ]; then
        echo "error: RELEASE_NOTES.md does not start with '# Fleasion Rust v<version>'"
        return 1
    fi
    echo "RELEASE_NOTES.md: $notes"
    if [ "$notes" != "$version" ]; then
        echo "error: RELEASE_NOTES.md is for $notes but the workspace is $version"
        return 1
    fi
    return 0
}

for stage in "${selected[@]}"; do
    case "$stage" in
    version) run version stage_version ;;
    fmt) run fmt cargo fmt --all -- --check ;;
    clippy)
        if cargo clippy --version >/dev/null 2>&1; then
            run clippy cargo clippy --workspace --all-targets --target "$darwin_target" -- -D warnings
        else
            skip clippy "clippy is not installed (rustup component add clippy)"
        fi
        ;;
    check) run check cargo check --workspace --all-targets --target "$run_target" ;;
    test) run test cargo test --workspace --target "$run_target" ;;
    ui) run ui cargo test -p fleasion-gui --lib --target "$run_target" headless_ui -- --nocapture ;;
    esac
done

echo
echo "verify: run target $run_target, clippy target $darwin_target"
sed 's/^/    /' "$out/summary.tsv"
if [ "$failures" -gt 0 ]; then
    echo "verify: FAILED $failures stage(s), $skipped skipped — logs in target/verify/"
    exit 1
fi
echo "verify: all selected stages passed ($skipped skipped) — logs in target/verify/"
exit 0
