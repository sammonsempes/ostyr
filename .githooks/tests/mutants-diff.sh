#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="${SCRIPT_UNDER_TEST:-$HERE/tools/mutants-diff.sh}"
mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
SCRATCH=$(mktemp -d -p "${CARGO_TARGET_DIR:-$PWD/target}")
trap 'rm -rf "$SCRATCH"' EXIT
export HOME="$SCRATCH/home"
export STUB_LOG="$SCRATCH/log"
unset CARGO_TARGET_DIR TEST_TIMEOUT_SECONDS JOBS
mkdir -p "$HOME/.cargo/bin"
cat >"$HOME/.cargo/bin/cargo" <<'S'
#!/usr/bin/env bash
echo "args=$*" >>"$STUB_LOG"
echo "tmp=${TMPDIR:-}" >>"$STUB_LOG"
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
exit "${STUB_EXIT:-0}"
S
chmod +x "$HOME/.cargo/bin/cargo"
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

run() {
  local base="$1"
  shift
  : >"$STUB_LOG"
  STATUS=0
  env "$@" "$SCRIPT" "$base" "${PACKAGE_ARGS[@]+"${PACKAGE_ARGS[@]}"}" >"$SCRATCH/out" 2>&1 || STATUS=$?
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
last=$(tail -n 1 "$SCRATCH/out")
[[ "$last" = *"the baseline failed or timed out: no mutant was tested"* ]] || fail "failed baseline: last line does not say so"
[[ "$last" = *"TEST_TIMEOUT_SECONDS (now 120"* ]] || fail "failed baseline: last line does not name the setting"

run HEAD~1
[[ $STATUS -eq 1 ]] || fail "0 mutants tested: exit $STATUS, expected 1"
grep -qF -- "0 mutants tested (" "$SCRATCH/out" || fail "0 mutants tested: count not printed"
[[ "$(tail -n 1 "$SCRATCH/out")" = *"not a clean result"* ]] || fail "0 mutants tested: not said"

run HEAD~1 STUB_EXIT=2 STUB_CAUGHT=3 STUB_MISSED=2 STUB_TIMEOUT=1 STUB_UNVIABLE=4
[[ $STATUS -eq 0 ]] || fail "missed mutants: exit $STATUS, expected 0"
[[ "$(tail -n 1 "$SCRATCH/out")" = "mutants-diff: 10 mutants tested (3 caught, 2 missed, 1 timed out, 4 unviable)" ]] || fail "wrong count line"
[[ "$(grep -c '^SURVIVOR missed mutant' "$SCRATCH/out")" -eq 2 ]] || fail "survivors not listed"
run HEAD~1 STUB_EXIT=3 STUB_TIMEOUT=1
[[ $STATUS -eq 0 ]] || fail "timeouts: exit $STATUS, expected 0"

for broken in 1 70 143; do
  run HEAD~1 "STUB_EXIT=$broken" STUB_CAUGHT=2
  [[ $STATUS -eq $broken ]] || fail "cargo-mutants exit $broken: exit $STATUS"
  [[ "$(tail -n 1 "$SCRATCH/out")" = *"the series is incomplete"* ]] || fail "cargo-mutants exit $broken: not said"
done

run HEAD
[[ $STATUS -eq 0 ]] || fail "empty diff: exit $STATUS, expected 0"
PACKAGE_ARGS=(a)
run HEAD
[[ $STATUS -eq 0 ]] || fail "empty diff with a package named: exit $STATUS, expected 0"
grep -q -- "^args=mutants .* -p a " "$STUB_LOG" || fail "named package is not passed on"
PACKAGE_ARGS=()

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
