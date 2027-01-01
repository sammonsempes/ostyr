#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
HOOK="${HOOK_UNDER_TEST:-$HERE/.githooks/pre-commit}"
mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
SCRATCH=$(mktemp -d -p "${CARGO_TARGET_DIR:-$PWD/target}")
mkdir -p "$SCRATCH/tmp"
export TMPDIR="$SCRATCH/tmp"
unset CARGO_TARGET_DIR
trap 'rm -rf "$SCRATCH"' EXIT
export HOME="$SCRATCH/home"
mkdir -p "$HOME" "$SCRATCH/bin"
for tool in cargo custom_lint; do
  cat >"$SCRATCH/bin/$tool" <<'S'
#!/usr/bin/env bash
[[ " $* " != *" kernel-declared "* ]] || echo absent
echo "$(basename "$0") $*" >>"$STUB_LOG"
S
  chmod +x "$SCRATCH/bin/$tool"
done
cat >"$SCRATCH/bin/gate-ok" <<'S'
#!/usr/bin/env bash
echo "android-gate $*" >>"$STUB_LOG"
S
cat >"$SCRATCH/bin/gate-fail" <<'S'
#!/usr/bin/env bash
echo "android-gate $*" >>"$STUB_LOG"
exit 1
S
cat >"$SCRATCH/bin/gate-sleep" <<'S'
#!/usr/bin/env bash
echo "android-gate $*" >>"$STUB_LOG"
exec sleep 30
S
chmod +x "$SCRATCH"/bin/gate-*
export PATH="$SCRATCH/bin:$PATH"
export CUSTOM_LINT="$SCRATCH/bin/custom_lint"
export COVERAGE_GATE="$SCRATCH/bin/custom_lint"
export COVERAGE_EXPORT="$SCRATCH/cov.json"
export STUB_LOG="$SCRATCH/log"
export ANDROID_GATE="$SCRATCH/bin/gate-ok"
R="$SCRATCH/repo"
mkdir -p "$R/.githooks"
cp "$HOOK" "$R/.githooks/pre-commit"
cd "$R"
git init -q
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m base
FAILS=0

run_commit() {
  local label=$1
  shift
  : >"$STUB_LOG"
  RC=0
  env "$@" git -c core.hooksPath=.githooks -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m "$label" >"$SCRATCH/out" 2>&1 || RC=$?
}

stage() {
  local path
  for path in "$@"; do
    mkdir -p "$(dirname "$path")"
    echo "line" >>"$path"
  done
  git add -A
}

expect() {
  local label=$1 condition=$2
  if ! eval "$condition"; then
    echo "FAIL: $label ($condition)"
    cat "$SCRATCH/out"
    FAILS=$((FAILS + 1))
  fi
}

gate_ran() { grep -q '^android-gate --offline$' "$STUB_LOG"; }
cargo_ran() { grep -q '^cargo' "$STUB_LOG"; }
said() { grep -qF -- "$1" "$SCRATCH/out"; }

stage android/dpc/app/src/main/kotlin/A.kt
run_commit "android only"
expect "android only: exit 0" '[ "$RC" = 0 ]'
expect "android only: gate ran" gate_ran
expect "android only: no cargo" '! cargo_ran'
expect "android only: says so" 'said "android-only commit"'
expect "android only: custom_lint ran" 'grep -q "^custom_lint" "$STUB_LOG"'

stage android/dpc/app/src/main/kotlin/A.kt crates/a/src/lib.rs
run_commit "android plus crate"
expect "mixed: gate ran" gate_ran
expect "mixed: cargo ran" cargo_ran
expect "mixed: not android-only" '! said "android-only commit"'

stage crates/a/src/lib.rs
run_commit "crate only"
expect "crate only: gate not run" '! gate_ran'
expect "crate only: skip line" 'said "android step skipped (no android path in scope)"'
expect "crate only: cargo ran" cargo_ran

stage .githooks/marker
run_commit "hook itself"
expect "hook path: gate ran" gate_ran

stage android/dpc/notes.md
run_commit "android markdown"
expect "android markdown: gate ran" gate_ran
expect "android markdown: not documentation-only" '! said "documentation-only commit"'

: >"$STUB_LOG"
run_commit "empty full" GATE_SCOPE=full
expect "full: gate ran" gate_ran
expect "full: cargo ran" cargo_ran

run_commit "empty unset"
expect "unset and nothing staged: gate not run" '! gate_ran'
expect "unset and nothing staged: skip line" 'said "android step skipped (no android path in scope)"'

mkdir -p crates/b
echo 'see android/dpc here' >crates/b/mention.txt
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m mention
stage android/dpc/app/src/main/kotlin/B.kt
run_commit "android only but mentioned"
expect "mentioned: not android-only" '! said "android-only commit"'
expect "mentioned: gate ran" gate_ran
expect "mentioned: cargo ran" cargo_ran
git rm -q -f crates/b/mention.txt
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m unmention

stage android/dpc/app/src/main/kotlin/C.kt
run_commit "failing gate" ANDROID_GATE="$SCRATCH/bin/gate-fail"
expect "failing gate: exit 1" '[ "$RC" = 1 ]'
expect "failing gate: named" 'said "FAILED at step: android dpc"'
expect "failing gate: override printed" 'said "override ANDROID_GATE="'

stage android/dpc/app/src/main/kotlin/D.kt
run_commit "hanging gate" ANDROID_GATE="$SCRATCH/bin/gate-sleep" ANDROID_GATE_TIMEOUT_SECONDS=2
expect "hanging gate: exit 1" '[ "$RC" = 1 ]'
expect "hanging gate: timed out" 'said "android gate timed out after 2 s"'
expect "hanging gate: override printed" 'said "override ANDROID_GATE_TIMEOUT_SECONDS=2"'
mkdir -p crates/b
echo 'see android/dpc here' >crates/b/mention.txt
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m mention2
rm crates/b/mention.txt
echo line >android/dpc/app/src/main/kotlin/E.kt
git add android/dpc/app/src/main/kotlin/E.kt
run_commit "unstaged deletion of a reader"
expect "unstaged deletion: not android-only" '! said "android-only commit"'
expect "unstaged deletion: cargo ran" cargo_ran
git checkout -q -- crates/b/mention.txt
git rm -q -f crates/b/mention.txt
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m unmention2

mkdir -p "$SCRATCH/fakebin"
cat >"$SCRATCH/fakebin/git" <<'S'
#!/usr/bin/env bash
if [[ " $* " == *" grep "* ]]; then exit 2; fi
exec /usr/bin/git "$@"
S
chmod +x "$SCRATCH/fakebin/git"
stage android/dpc/app/src/main/kotlin/F.kt
: >"$STUB_LOG"
RC=0
env PATH="$SCRATCH/fakebin:$PATH" .githooks/pre-commit >"$SCRATCH/out" 2>&1 || RC=$?
expect "search failure: not android-only" '! said "android-only commit"'
expect "search failure: cargo ran" cargo_ran

mkdir -p crates/b
echo 'see android/dpc here' >crates/b/mention.txt
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m mention3
stage android/dpc/app/src/main/kotlin/G.kt
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m android3
: >"$STUB_LOG"
RC=0
env GATE_SCOPE=diff:HEAD~1 .githooks/pre-commit >"$SCRATCH/out" 2>&1 || RC=$?
expect "diff scope: reader at HEAD, not android-only" '! said "android-only commit"'
expect "diff scope: exit 0" "[ $RC = 0 ]"
git rm -q -f crates/b/mention.txt
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m unmention3
stage android/dpc/app/src/main/kotlin/H.kt
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m android4
: >"$STUB_LOG"
RC=0
env GATE_SCOPE=diff:HEAD~1 .githooks/pre-commit >"$SCRATCH/out" 2>&1 || RC=$?
expect "diff scope: no reader, android-only" 'said "android-only commit"'
expect "diff scope: android-only no cargo" '! cargo_ran'
expect "diff scope: android-only exit 0" "[ $RC = 0 ]"
exit "$FAILS"
