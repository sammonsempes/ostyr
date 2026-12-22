#!/usr/bin/env bash
# Usage: tools/mutants-diff.sh <base> [package ...]
# Runs cargo-mutants on the mutants that touch lines changed between <base> and HEAD, in each touched package, and prints one line per survivor.
# JOBS=N (default 2) runs N parallel jobs, each in its own copy of the tree with its own target directory: one shared CARGO_TARGET_DIR gave false survivors (C11).
# TMPDIR is set to target/mt: the copies under /tmp fail the trusted-program checks (world-writable ancestor), and a short name keeps unix socket paths under their limit.
# TEST_TIMEOUT_SECONDS=N (default 300, 60 to 3600) limits the unmutated baseline's tests and each mutant's tests.
# Exit: 0 series run (survivors included), 1 no mutant tested for a non-empty diff, 2 bad setting, else the cargo-mutants failure (4 baseline).
# With no package given, every package with a changed src file is used. Output goes to target/mutants-diff/. Install the tool with lab/install-cargo-mutants.sh.
set -euo pipefail

readonly TEST_TIMEOUT_SECONDS="${TEST_TIMEOUT_SECONDS:-300}"
readonly JOBS="${JOBS:-2}"
readonly MIN_TIMEOUT_SECONDS=60
readonly MAX_TIMEOUT_SECONDS=3600
readonly NOTHING_TESTED="mutants-diff: 0 mutants tested for a non-empty diff: not a clean result"

if [[ ! "$JOBS" =~ ^[1-9][0-9]?$ ]]; then
    echo "mutants-diff: JOBS must be 1 to 99, got $JOBS" >&2
    exit 2
fi
if [[ ! "$TEST_TIMEOUT_SECONDS" =~ ^[1-9][0-9]{1,3}$ ]] ||
    ((TEST_TIMEOUT_SECONDS < MIN_TIMEOUT_SECONDS || TEST_TIMEOUT_SECONDS > MAX_TIMEOUT_SECONDS)); then
    echo "mutants-diff: TEST_TIMEOUT_SECONDS must be $MIN_TIMEOUT_SECONDS to $MAX_TIMEOUT_SECONDS, got $TEST_TIMEOUT_SECONDS" >&2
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
    if [[ -s "$out/diff.patch" ]]; then
        echo "$NOTHING_TESTED" >&2
        exit 1
    fi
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
count_of() {
    local file="$out/mutants.out/$1.txt" lines=0
    if [[ -f "$file" ]]; then
        lines=$(wc -l <"$file")
    fi
    echo "$lines"
}
caught=$(count_of caught)
missed=$(count_of missed)
timed_out=$(count_of timeout)
unviable=$(count_of unviable)
tested=$((caught + missed + timed_out + unviable))
echo "mutants-diff: cargo-mutants exit $status (0 none missed, 2 missed, 3 timeouts, 4 baseline failed)" >&2
echo "mutants-diff: $tested mutants tested ($caught caught, $missed missed, $timed_out timed out, $unviable unviable)" >&2

result=0
if [[ $status -eq 4 ]]; then
    echo "mutants-diff: the baseline failed or timed out: no mutant was tested;" \
        "see $out/run.log or raise TEST_TIMEOUT_SECONDS (now $TEST_TIMEOUT_SECONDS, at most $MAX_TIMEOUT_SECONDS)" >&2
    result=$status
elif [[ $status -ne 0 && $status -ne 2 && $status -ne 3 ]]; then
    echo "mutants-diff: cargo-mutants failed with exit $status: the series is incomplete, see $out/run.log" >&2
    result=$status
elif [[ $tested -eq 0 && -s "$out/diff.patch" ]]; then
    echo "$NOTHING_TESTED" >&2
    result=1
fi
exit "$result"
