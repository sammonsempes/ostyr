#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="${SCRIPT_UNDER_TEST:-$HERE/tools/mutants-diff.sh}"
mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
SCRATCH=$(mktemp -d -p "${CARGO_TARGET_DIR:-$PWD/target}")
STARTED="$SCRATCH/started"
: >"$STARTED"
# Ends only the sleeps this test started itself (a mutated script leaves them behind).
cleanup() {
  local pid
  while read -r pid; do
    if [[ -r /proc/$pid/comm && "$(cat "/proc/$pid/comm")" = sleep && "$(readlink "/proc/$pid/cwd")" = "$SCRATCH"/* ]]; then
      kill -KILL "$pid" || echo "cleanup: $pid already gone"
    fi
  done < <(head -n "$CLEANUP_CAP" "$STARTED")
  rm -rf "$SCRATCH"
}
CLEANUP_CAP=200
trap cleanup EXIT
export STARTED
export HOME="$SCRATCH/home"
export STUB_LOG="$SCRATCH/log"
unset CARGO_TARGET_DIR TEST_TIMEOUT_SECONDS JOBS STUB_LEFTOVERS STUB_HANG RUSTC_WRAPPER
mkdir -p "$HOME/.cargo/bin"
cat >"$HOME/.cargo/bin/cargo" <<'S'
#!/usr/bin/env bash
echo "args=$*" >>"$STUB_LOG"
echo "tmp=${TMPDIR:-}" >>"$STUB_LOG"
echo "wrapper=${RUSTC_WRAPPER:-none}" >>"$STUB_LOG"
[[ -d "${TMPDIR:-}" ]] && echo "tmpdir-exists" >>"$STUB_LOG"
previous=""
out=""
for argument in "$@"; do
    [[ "$previous" = --output ]] && out="$argument"
    previous="$argument"
done
mkdir -p "$out/mutants.out"
for kind in caught missed timeout unviable; do
    variable="STUB_${kind^^}"
    for ((i = 0; i < ${!variable:-0}; i++)); do
        echo "$kind mutant $i" >>"$out/mutants.out/$kind.txt"
    done
done
cgroup=$(cut -d: -f3- /proc/self/cgroup)
echo "cgroup=$cgroup" >>"$STUB_LOG"
echo "ignored=$(awk '/^SigIgn/{print $2}' /proc/self/status)" >>"$STUB_LOG"
echo "oom=$(systemctl show -p OOMPolicy --value "${cgroup##*/}")" >>"$STUB_LOG"
if [[ -n "${STUB_LEFTOVERS:-}" ]]; then
    env --ignore-signal=TERM sleep 300 &
    echo "left=$!" >>"$STUB_LOG"
    setsid sleep 300 &
    echo "left=$!" >>"$STUB_LOG"
    (
        sleep 300 &
        echo "left=$!" >>"$STUB_LOG"
    )
    sed -n 's/^left=//p' "$STUB_LOG" >>"$STARTED"
fi
if [[ -n "${STUB_HANG:-}" ]]; then
    echo "self=$$" >>"$STUB_LOG"
    echo "$$" >>"$STARTED"
    echo ready >>"$STUB_LOG"
    exec sleep 300
fi
exit "${STUB_EXIT:-0}"
S
chmod +x "$HOME/.cargo/bin/cargo"
cat >"$SCRATCH/wrapper" <<'S'
#!/usr/bin/env bash
echo "cache=$* $(cut -d: -f3- /proc/self/cgroup)" >>"$STUB_LOG"
exit "${STUB_WRAPPER_EXIT:-0}"
S
cat >"$HOME/.cargo/bin/timeout" <<'S'
#!/usr/bin/env bash
echo "deadline=$1 $2" >>"$STUB_LOG"
exec /usr/bin/timeout "$@"
S
chmod +x "$SCRATCH/wrapper" "$HOME/.cargo/bin/timeout"
REAL_SYSTEMD_RUN=$(command -v systemd-run)
export REAL_SYSTEMD_RUN
cat >"$HOME/.cargo/bin/systemd-run" <<'S'
#!/usr/bin/env bash
if [[ -n "${STUB_SLOW_START:-}" ]]; then
    echo "self=$$" >>"$STUB_LOG"
    echo "$$" >>"$STARTED"
    echo ready >>"$STUB_LOG"
    exec sleep 300
fi
exec "$REAL_SYSTEMD_RUN" "$@"
S
chmod +x "$HOME/.cargo/bin/systemd-run"
R="$SCRATCH/repo"
mkdir -p "$R/crates/a/src" "$R/crates/a/tests"
cd "$R"
git init -q
printf '[package]\nname = "a"\n' >crates/a/Cargo.toml
echo 'pub fn one() {}' >crates/a/src/lib.rs
git add -A
git -c user.name=t -c user.email=t@example.invalid commit -qm base
echo 'pub fn two() {}' >>crates/a/src/lib.rs
git -c user.name=t -c user.email=t@example.invalid commit -qam change
FAILS=0
STATUS=0
PACKAGE_ARGS=()

fail() {
  echo "FAIL: $1"
  cat "$SCRATCH/out" "$STUB_LOG"
  FAILS=$((FAILS + 1))
}

summary() {
  grep -v '^mutants-diff: ended ' "$SCRATCH/out" | tail -n 1
}

last_line() {
  tail -n 1 "$SCRATCH/out"
}

alive() {
  [[ -r /proc/$1/stat ]] && [[ "$(sed 's/.*) //' "/proc/$1/stat")" != Z* ]]
}

# Every process the stub left, and every process of its unit, is gone.
nothing_left() {
  local pid cgroup
  for pid in $(sed -n 's/^\(left\|self\)=//p' "$STUB_LOG"); do
    ! alive "$pid" || fail "$1: process $pid is still alive"
  done
  cgroup=$(sed -n 's/^cgroup=//p' "$STUB_LOG")
  [[ "$cgroup" = */mutants-diff-*.scope ]] || fail "$1: cargo did not run in a unit of its own"
  if [[ "$cgroup" = */mutants-diff-*.scope && -e /sys/fs/cgroup$cgroup/cgroup.procs ]]; then
    [[ -z "$(cat "/sys/fs/cgroup$cgroup/cgroup.procs")" ]] || fail "$1: the unit is not empty"
  fi
}

wait_ready() {
  local log="$1" i
  for ((i = 0; i < GUARD_STEPS; i++)); do
    ! grep -qx ready "$log" || return 0
    sleep 0.1
  done
  return 1
}

GUARD_STEPS=300
GUARD_SECONDS=60

run() {
  local base="$1"
  shift
  : >"$STUB_LOG"
  STATUS=0
  timeout "$GUARD_SECONDS" env "$@" "$SCRIPT" "$base" "${PACKAGE_ARGS[@]+"${PACKAGE_ARGS[@]}"}" >"$SCRATCH/out" 2>&1 || STATUS=$?
}

for caller_tmpdir in unset /tmp; do
  setting=(-u TMPDIR)
  [[ "$caller_tmpdir" = unset ]] || setting=("TMPDIR=$caller_tmpdir")
  run HEAD~1 "${setting[@]}" STUB_CAUGHT=1
  [[ $STATUS -eq 0 ]] || fail "exit $STATUS (caller TMPDIR $caller_tmpdir)"
  if ! grep -qF -- "tmp=$R/target/" "$STUB_LOG" || ! grep -qx "tmpdir-exists" "$STUB_LOG"; then
    fail "TMPDIR is not an existing directory under target/ (caller TMPDIR $caller_tmpdir)"
  fi
  grep -q -- "^args=mutants .*--gitignore true" "$STUB_LOG" || fail "cargo mutants without --gitignore true (caller TMPDIR $caller_tmpdir)"
done

run HEAD~1 STUB_CAUGHT=1
grep -q -- "^args=mutants .*--timeout 300 " "$STUB_LOG" || fail "default timeout is not 300"
run HEAD~1 STUB_CAUGHT=1 TEST_TIMEOUT_SECONDS=
grep -q -- "^args=mutants .*--timeout 300 " "$STUB_LOG" || fail "empty setting does not give 300"
for accepted in 60 900 3600; do
  run HEAD~1 STUB_CAUGHT=1 "TEST_TIMEOUT_SECONDS=$accepted"
  [[ $STATUS -eq 0 ]] || fail "accepted value $accepted: exit $STATUS"
  grep -q -- "^args=mutants .*--timeout $accepted " "$STUB_LOG" || fail "accepted value $accepted is not passed on"
done

for refused in 0 abc 99999 -1 59 3601 0900 '90 0' 900s; do
  run HEAD~1 STUB_CAUGHT=1 "TEST_TIMEOUT_SECONDS=$refused"
  [[ $STATUS -eq 2 ]] || fail "refused value '$refused': exit $STATUS, expected 2"
  [[ ! -s "$STUB_LOG" ]] || fail "refused value '$refused' reached cargo"
  grep -qF -- "TEST_TIMEOUT_SECONDS must be 60 to 3600" "$SCRATCH/out" || fail "refused value '$refused' is not named"
done

run HEAD~1 STUB_EXIT=4 TEST_TIMEOUT_SECONDS=120
[[ $STATUS -eq 4 ]] || fail "failed baseline: exit $STATUS, expected 4"
last=$(summary)
[[ "$last" = *"the baseline failed or timed out: no mutant was tested"* ]] || fail "failed baseline: last line does not say so"
[[ "$last" = *"TEST_TIMEOUT_SECONDS (now 120"* ]] || fail "failed baseline: last line does not name the setting"

run HEAD~1
[[ $STATUS -eq 1 ]] || fail "0 mutants tested: exit $STATUS, expected 1"
grep -qF -- "0 mutants tested (" "$SCRATCH/out" || fail "0 mutants tested: count not printed"
[[ "$(summary)" = *"not a clean result"* ]] || fail "0 mutants tested: not said"

run HEAD~1 STUB_EXIT=2 STUB_CAUGHT=3 STUB_MISSED=2 STUB_TIMEOUT=1 STUB_UNVIABLE=4
[[ $STATUS -eq 0 ]] || fail "missed mutants: exit $STATUS, expected 0"
[[ "$(summary)" = "mutants-diff: 10 mutants tested (3 caught, 2 missed, 1 timed out, 4 unviable)" ]] || fail "wrong count line"
[[ "$(grep -c '^SURVIVOR missed mutant' "$SCRATCH/out")" -eq 2 ]] || fail "survivors not listed"
run HEAD~1 STUB_EXIT=3 STUB_TIMEOUT=1
[[ $STATUS -eq 0 ]] || fail "timeouts: exit $STATUS, expected 0"

for broken in 1 70 143; do
  run HEAD~1 "STUB_EXIT=$broken" STUB_CAUGHT=2
  [[ $STATUS -eq $broken ]] || fail "cargo-mutants exit $broken: exit $STATUS"
  [[ "$(summary)" = *"the series is incomplete"* ]] || fail "cargo-mutants exit $broken: not said"
done

run HEAD
[[ $STATUS -eq 0 ]] || fail "empty diff: exit $STATUS, expected 0"
PACKAGE_ARGS=(a)
run HEAD
[[ $STATUS -eq 0 ]] || fail "empty diff with a package named: exit $STATUS, expected 0"
grep -q -- "^args=mutants .* -p a " "$STUB_LOG" || fail "named package is not passed on"
PACKAGE_ARGS=()

# The compile cache server is started before the unit, so the unit's end does not kill it.
run HEAD~1 STUB_CAUGHT=1
if grep -q '^cache=' "$STUB_LOG" || ! grep -qx wrapper=none "$STUB_LOG"; then fail "no wrapper: the cache was asked"; fi
run HEAD~1 STUB_CAUGHT=1 "RUSTC_WRAPPER=$SCRATCH/wrapper"
[[ $STATUS -eq 0 ]] || fail "wrapper: exit $STATUS, expected 0"
grep -qxF "cache=rustc --version $(cut -d: -f3- /proc/self/cgroup)" "$STUB_LOG" || fail "wrapper: the cache was not asked outside the unit"
grep -qxF "deadline=--kill-after=5 120" "$STUB_LOG" || fail "wrapper: the cache is asked without the deadline"
grep -qxF "wrapper=$SCRATCH/wrapper" "$STUB_LOG" || fail "wrapper: the series lost it"
run HEAD~1 STUB_CAUGHT=1 "RUSTC_WRAPPER=$SCRATCH/wrapper" STUB_WRAPPER_EXIT=124
[[ $STATUS -eq 0 ]] || fail "silent cache: exit $STATUS, expected 0"
grep -qx wrapper=none "$STUB_LOG" || fail "silent cache: the series still uses it"
grep -qF "gave no answer: this series goes on without it" "$SCRATCH/out" || fail "silent cache: not said"

sleep 300 &
BYSTANDER=$!
echo "$BYSTANDER" >>"$STARTED"
run HEAD~1 STUB_CAUGHT=1 STUB_LEFTOVERS=1
[[ $STATUS -eq 0 ]] || fail "leftovers: exit $STATUS, expected 0"
[[ "$(grep -c '^left=' "$STUB_LOG")" -eq 3 ]] || fail "leftovers: the stub did not leave 3 processes"
nothing_left leftovers
[[ "$(last_line)" = "mutants-diff: ended 3 leftover process(es)" ]] || fail "leftovers: wrong last line"
alive "$BYSTANDER" || fail "a process started before the series, in the same directory, was ended"
own=$(cut -d: -f3- /proc/self/cgroup)
unit_cgroup=$(sed -n 's/^cgroup=//p' "$STUB_LOG")
[[ "${unit_cgroup%/*}" = "${own%/*}" ]] || fail "the unit left the caller's slice: $unit_cgroup"
grep -qx "oom=continue" "$STUB_LOG" || fail "one OOM kill would end the whole series"
ignored=$(sed -n 's/^ignored=//p' "$STUB_LOG")
((16#${ignored:-6} & 6)) && fail "cargo runs with INT or QUIT ignored"

run HEAD~1 STUB_CAUGHT=1
[[ "$(last_line)" = "mutants-diff: ended 0 leftover process(es)" ]] || fail "clean series: wrong last line"

# Stopped while cargo-mutants runs: the stub, hanging, and its 3 processes are ended.
for stop in TERM:143 INT:130 HUP:129; do
  : >"$STUB_LOG"
  env --default-signal=INT STUB_LEFTOVERS=1 STUB_HANG=1 timeout --foreground "$GUARD_SECONDS" "$SCRIPT" HEAD~1 >"$SCRATCH/out" 2>&1 &
  series=$!
  wait_ready "$STUB_LOG" || fail "stop ${stop%:*}: the stub never got ready"
  kill -s "${stop%:*}" "$series"
  STATUS=0
  for ((i = 0; i < GUARD_STEPS; i++)); do
    alive "$series" || break
    sleep 0.1
  done
  if alive "$series"; then
    fail "stop ${stop%:*}: the script is still running"
    kill -KILL "$series"
  fi
  wait "$series" || STATUS=$?
  [[ $STATUS -eq ${stop#*:} ]] || fail "stop ${stop%:*}: exit $STATUS, expected ${stop#*:}"
  nothing_left "stop ${stop%:*}"
  [[ "$(last_line)" = "mutants-diff: ended 4 leftover process(es)" ]] || fail "stop ${stop%:*}: wrong last line"
done

# Stopped before the job reached its unit: the job itself is ended.
: >"$STUB_LOG"
env STUB_SLOW_START=1 timeout --foreground "$GUARD_SECONDS" "$SCRIPT" HEAD~1 >"$SCRATCH/out" 2>&1 &
series=$!
wait_ready "$STUB_LOG" || fail "stop before the unit: the job never got ready"
kill -s TERM "$series"
STATUS=0
wait "$series" || STATUS=$?
[[ $STATUS -eq 143 ]] || fail "stop before the unit: exit $STATUS, expected 143"
job=$(sed -n 's/^self=//p' "$STUB_LOG")
! alive "$job" || fail "stop before the unit: the job is still alive"

# Two series at once, in two trees: the one that ends leaves the other alone.
cp -r "$R" "$SCRATCH/other"
: >"$SCRATCH/other.log"
(
  cd "$SCRATCH/other"
  exec env STUB_LOG="$SCRATCH/other.log" STUB_LEFTOVERS=1 STUB_HANG=1 timeout --foreground "$GUARD_SECONDS" "$SCRIPT" HEAD~1
) >"$SCRATCH/other.out" 2>&1 &
other=$!
wait_ready "$SCRATCH/other.log" || fail "two series: the first never got ready"
run HEAD~1 STUB_CAUGHT=1 STUB_LEFTOVERS=1
[[ $STATUS -eq 0 ]] || fail "two series: the second exits $STATUS"
nothing_left "two series, second"
for pid in $(sed -n 's/^\(left\|self\)=//p' "$SCRATCH/other.log"); do
  alive "$pid" || fail "two series: the second ended process $pid of the first"
done
kill -s TERM "$other"
STATUS=0
wait "$other" || STATUS=$?
[[ $STATUS -eq 143 ]] || fail "two series: the first exits $STATUS, expected 143"
for pid in $(sed -n 's/^\(left\|self\)=//p' "$SCRATCH/other.log"); do
  ! alive "$pid" || fail "two series: process $pid of the first is still alive"
done

echo 'fn t() {}' >crates/a/tests/t.rs
git add -A
git -c user.name=t -c user.email=t@example.invalid commit -qm tests
run HEAD~1
[[ $STATUS -eq 1 ]] || fail "diff with no src change: exit $STATUS, expected 1"
grep -qF -- "0 mutants tested" "$SCRATCH/out" || fail "diff with no src change: count not printed"

if [[ $FAILS -ne 0 ]]; then
  echo "mutants-diff test: $FAILS failures"
  exit 1
fi
echo "mutants-diff test: PASS"
