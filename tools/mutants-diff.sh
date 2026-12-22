#!/usr/bin/env bash
# Usage: tools/mutants-diff.sh <base> [package ...]
# Runs cargo-mutants on the mutants that touch lines changed between <base> and HEAD, in each touched package, and prints one line per survivor.
# JOBS=N (default 2) runs N parallel jobs, each in its own copy of the tree with its own target directory: one shared CARGO_TARGET_DIR gave false survivors (C11).
# TMPDIR is set to target/mt: the copies under /tmp fail the trusted-program checks (world-writable ancestor), and a short name keeps unix socket paths under their limit.
# With no package given, every package with a changed src file is used. Output goes to target/mutants-diff/. Install the tool with lab/install-cargo-mutants.sh.
set -euo pipefail

readonly TEST_TIMEOUT_SECONDS=300
readonly JOBS="${JOBS:-2}"

if [[ ! "$JOBS" =~ ^[1-9][0-9]?$ ]]; then
    echo "mutants-diff: JOBS must be 1 to 99, got $JOBS" >&2
    exit 2
fi
if [[ $# -lt 1 ]]; then
    echo "usage: $0 <base> [package ...]" >&2
    exit 2
fi
base="$1"
shift
root="$(git rev-parse --show-toplevel)"
cd "$root"
export PATH="$HOME/.cargo/bin:$PATH"
unset CARGO_TARGET_DIR
unset RUSTFLAGS RUSTDOCFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_LLVM_COV CARGO_LLVM_COV_TARGET_DIR CARGO_LLVM_COV_BUILD_DIR LLVM_PROFILE_FILE

wrap=()
if [[ "$(id -u)" = 0 ]] && command -v setpriv >/dev/null 2>&1; then
    wrap=(setpriv --bounding-set "-dac_override,-dac_read_search,-fowner")
fi

out="$root/target/mutants-diff"
rm -rf "$out"
mkdir -p "$out"
export TMPDIR="$root/target/mt"
rm -rf "$TMPDIR"
mkdir -p "$TMPDIR"
git diff "$base...HEAD" -- '*.rs' >"$out/diff.patch"

mapfile -t crate_dirs < <(git diff --name-only "$base...HEAD" -- 'crates/*/src/*' 'tools/*/src/*' | sed -n 's#^\(\(crates\|tools\)/[^/]*\)/.*#\1#p' | sort -u)
packages=()
for crate_dir in "${crate_dirs[@]+"${crate_dirs[@]}"}"; do
    packages+=(-p "$(sed -n 's/^name *= *"\(.*\)"/\1/p' "$crate_dir/Cargo.toml" | head -n 1)")
done
if [[ $# -gt 0 ]]; then
    packages=()
    for package in "$@"; do
        packages+=(-p "$package")
    done
fi

if [[ ${#packages[@]} -eq 0 ]]; then
    echo "mutants-diff: no src file changed since $base" >&2
    exit 0
fi

status=0
"${wrap[@]+"${wrap[@]}"}" cargo mutants --in-diff "$out/diff.patch" "${packages[@]}" --jobs "$JOBS" --gitignore true --timeout "$TEST_TIMEOUT_SECONDS" \
    --no-shuffle --output "$out" >"$out/run.log" 2>&1 || status=$?
tail -n 3 "$out/run.log" >&2
if [[ -f "$out/mutants.out/missed.txt" ]]; then
    sed 's/^/SURVIVOR /' "$out/mutants.out/missed.txt"
fi
if [[ -f "$out/mutants.out/timeout.txt" ]]; then
    sed 's/^/TIMEOUT /' "$out/mutants.out/timeout.txt"
fi
echo "mutants-diff: cargo-mutants exit $status (0 none missed, 2 missed, 3 timeouts, 4 baseline failed)" >&2
exit 0
