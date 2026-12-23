#!/usr/bin/env bash
# Usage: tools/mutants-diff.sh <base> [package ...]
# Runs cargo-mutants on the mutants that touch lines changed between <base> and HEAD, in each touched package, and prints one line per survivor.
# JOBS=N (default 2) runs N parallel jobs, each in its own copy of the tree with its own target directory: one shared CARGO_TARGET_DIR gave false survivors (C11).
# TMPDIR is set to target/mt: the copies under /tmp fail the trusted-program checks (world-writable ancestor), and a short name keeps unix socket paths under their limit.
# TEST_TIMEOUT_SECONDS=N (default 300, 60 to 3600) limits the unmutated baseline's tests and each mutant's tests.
# Exit: 0 series run (survivors included), 1 no mutant tested for a non-empty diff, 2 bad setting, else the cargo-mutants failure (4 baseline).
# cargo-mutants runs in its own systemd scope: whatever is left in it is killed when it returns or when the script gets INT, TERM or HUP.
# Its timeout only sends SIGTERM to one process group. The last line says how many processes were ended. Needs root.
# While it runs, the unit is looked at every 30 s and what a finished mutant left in the series' session is killed at the second look (C22).
# With no package given, every package with a changed src file is used. Output goes to target/mutants-diff/. Install the tool with lab/install-cargo-mutants.sh.
set -euo pipefail

readonly TEST_TIMEOUT_SECONDS="${TEST_TIMEOUT_SECONDS:-300}"
readonly JOBS="${JOBS:-2}"
readonly MIN_TIMEOUT_SECONDS=60
readonly MAX_TIMEOUT_SECONDS=3600
readonly END_ATTEMPTS=100
readonly END_PAUSE_SECONDS=0.1
readonly CACHE_DEADLINE_SECONDS=120
readonly LOOKS=2880
readonly LOOK_PAUSE_SECONDS=30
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

# A compile cache server started here stays outside the series' unit, whose end would kill it under other trees' builds.
if [[ -n "${RUSTC_WRAPPER:-}" ]] && ! timeout --kill-after=5 "$CACHE_DEADLINE_SECONDS" "$RUSTC_WRAPPER" rustc --version >/dev/null; then
    echo "mutants-diff: $RUSTC_WRAPPER gave no answer: this series goes on without it" >&2
    unset RUSTC_WRAPPER
fi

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

unit="mutants-diff-$$-$EPOCHSECONDS.scope"
job=""
declare -A ended=()
# Of the last look: the orphans, as pid to start time. Of every look: the direct children of cargo-mutants, each the leader of its process group.
declare -A orphans=() mutant_groups=()

unit_procs() {
    [[ "$1" != */"$unit" || ! -d "/sys/fs/cgroup$1" ]] || find "/sys/fs/cgroup$1" -name cgroup.procs -exec cat {} +
}
end_unit() {
    local attempt cgroup pid procs running signal
    for ((attempt = 0; attempt < END_ATTEMPTS; attempt++)); do
        cgroup=$(systemctl show -p ControlGroup --value "$unit") || return 1
        procs=$(unit_procs "$cgroup") || procs=unread
        running=$(jobs -rp)
        if [[ -z "$procs" && -z "$running" ]]; then
            return 0
        fi
        for pid in $procs; do
            [[ "$pid" = unread ]] || ended[$pid]=1
        done
        # A job signalled before it entered its scope is not in the unit yet. The other job is the pause between two looks.
        for pid in $running; do
            signal=TERM
            [[ "$pid" != "$job" ]] || signal=KILL
            kill -s "$signal" "$pid" || echo "mutants-diff: job $pid ended on its own" >&2
        done
        [[ -z "$procs" ]] || echo 1 >"/sys/fs/cgroup$cgroup/cgroup.kill" || echo "mutants-diff: cannot kill $unit" >&2
        sleep "$END_PAUSE_SECONDS"
    done
    return 1
}
# Kills the orphans (parent chain not reaching cargo-mutants) seen at two looks in a row that no running mutant can own, and their descendants.
# An orphan in a session of its own is left for the end: it may be a compile cache server the series started.
end_orphans() {
    local cgroup procs pid line up step oldest="" fields
    local -A parent=() group=() session=() start=() seen=() doomed=()
    for pid in "${!orphans[@]}"; do
        seen[$pid]=${orphans[$pid]}
    done
    orphans=()
    cgroup=$(systemctl show -p ControlGroup --value "$unit") || return 1
    procs=$(unit_procs "$cgroup") || return 1
    for pid in $procs; do
        line=""
        # A process that ended since the listing has no stat any more.
        { IFS= read -r -d '' line <"/proc/$pid/stat"; } 2>/dev/null || [[ -n "$line" ]] || continue
        read -ra fields <<<"${line##*) }"
        parent[$pid]=${fields[1]}
        group[$pid]=${fields[2]}
        session[$pid]=${fields[3]}
        start[$pid]=${fields[19]}
    done
    [[ -n "${parent[$job]:-}" ]] || return 0
    for pid in "${!parent[@]}"; do
        [[ "${parent[$pid]}" = "$job" ]] || continue
        mutant_groups[$pid]=1
        [[ -n "$oldest" ]] && ((oldest <= start[$pid])) || oldest=${start[$pid]}
    done
    for pid in "${!parent[@]}"; do
        up=$pid
        for ((step = 0; step < ${#parent[@]}; step++)); do
            [[ "$up" != "$job" && -n "${parent[$up]:-}" ]] || break
            up=${parent[$up]}
        done
        [[ "$up" != "$job" ]] || continue
        orphans[$pid]=${start[$pid]}
        [[ "${seen[$pid]:-}" = "${start[$pid]}" && "${session[$pid]}" = "${session[$job]}" ]] || continue
        if [[ -n "${mutant_groups[${group[$pid]}]:-}" && -z "${parent[${group[$pid]}]:-}" ]] || [[ -z "$oldest" ]] || ((start[$pid] < oldest)); then
            doomed[$pid]=1
        fi
    done
    for pid in "${!orphans[@]}"; do
        up=$pid
        for ((step = 0; step < ${#parent[@]}; step++)); do
            [[ -z "${doomed[$up]:-}" && -n "${parent[$up]:-}" ]] || break
            up=${parent[$up]}
        done
        [[ -n "${doomed[$up]:-}" ]] || continue
        if kill -KILL "$pid"; then
            ended[$pid]=1
        else
            echo "mutants-diff: orphan $pid ended on its own" >&2
        fi
    done
}
series_runs() {
    [[ $'\n'"$(jobs -rp)"$'\n' = *$'\n'"$job"$'\n'* ]]
}
watch_series() {
    local look
    for ((look = 0; look < LOOKS; look++)); do
        sleep "$LOOK_PAUSE_SECONDS" &
        # Its status says nothing: the job's own is read by the caller.
        wait -n "$job" "$!" || true
        series_runs || return 0
        end_orphans || echo "mutants-diff: one look at $unit failed" >&2
    done
    echo "mutants-diff: $LOOKS looks done: the series goes on unwatched, what it leaves is ended with it" >&2
}
finish() {
    local code=$?
    trap '' INT TERM HUP
    if ! end_unit; then
        echo "mutants-diff: cannot end every process of $unit" >&2
        code=1
    fi
    echo "mutants-diff: ended ${#ended[@]} leftover process(es)" >&2
    exit "$code"
}
# Bash also runs the EXIT trap on INT, TERM and HUP.
trap finish EXIT

status=0
# In the background so that a signal reaches the EXIT trap at once; env gives back the INT and QUIT a background job ignores.
systemd-run --quiet --scope --collect --slice-inherit --property=OOMPolicy=continue --unit="$unit" -- \
    env --default-signal=INT,QUIT "${wrap[@]+"${wrap[@]}"}" cargo mutants --in-diff "$out/diff.patch" "${packages[@]}" --jobs "$JOBS" --gitignore true --timeout "$TEST_TIMEOUT_SECONDS" \
    --no-shuffle --output "$out" >"$out/run.log" 2>&1 &
job=$!
watch_series
wait "$job" || status=$?
if ! end_unit; then
    echo "mutants-diff: cannot end every process of $unit" >&2
    exit 1
fi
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
