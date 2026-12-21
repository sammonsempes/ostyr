#!/usr/bin/env bash
set -euo pipefail
HERE=${HOOK_UNDER_TEST_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}
HOOK=${HOOK_UNDER_TEST:-$HERE/.githooks/pre-commit}
mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
SCRATCH=$(mktemp -d -p "${CARGO_TARGET_DIR:-$PWD/target}")
mkdir -p "$SCRATCH/tmp"
export TMPDIR="$SCRATCH/tmp"
unset CARGO_TARGET_DIR
trap 'rm -rf "$SCRATCH"' EXIT
export HOME="$SCRATCH/home"
mkdir -p "$HOME" "$SCRATCH/bin" "$SCRATCH/ram"
cat >"$SCRATCH/bin/cargo" <<'S'
#!/usr/bin/env bash
[[ " $* " != *" kernel-declared "* ]] || echo absent
if [ "$1" = "+nightly" ] && [ "$2" = "llvm-cov" ]; then
  echo "cargo $*" >>"$STUB_LOG"
  if [ "$3" = "report" ]; then
    for profile in "$CARGO_LLVM_COV_TARGET_DIR"/*.profraw; do
      [ -e "$profile" ] || continue
      if [ ! -s "$profile" ] || grep -q corrupt "$profile"; then
        echo "error: invalid instrumentation profile data" >&2
        exit 1
      fi
    done
    echo ok >>"$STUB_LOG"
  else
    mkdir -p "$CARGO_LLVM_COV_TARGET_DIR"
    : >"$CARGO_LLVM_COV_TARGET_DIR/ostyr-1-aaaa_0.profraw"
    printf 'good' >"$CARGO_LLVM_COV_TARGET_DIR/ostyr-2-bbbb_0.profraw"
    if [ -n "${PLANT_CORRUPT:-}" ]; then printf 'corrupt' >"$CARGO_LLVM_COV_TARGET_DIR/ostyr-3-cccc_0.profraw"; fi
  fi
fi
S
chmod +x "$SCRATCH/bin/cargo"
export STUB_LOG="$SCRATCH/log"
R="$SCRATCH/repo"
mkdir -p "$R"
cd "$R"
git init -q
echo x >f.rs
git add -A
FAILS=0
HOOK_ENV=(env -u COVERAGE_EXPORT -u CARGO_TARGET_DIR PATH="$SCRATCH/bin:/usr/bin:/bin" GATE_TMPFS="$SCRATCH/ram")

fail() {
  echo "FAIL: $1"
  cat "$SCRATCH/out" 2>/dev/null || true
  FAILS=$((FAILS + 1))
}

: >"$STUB_LOG"
RC=0
"${HOOK_ENV[@]}" "$HOOK" >"$SCRATCH/out" 2>&1 || RC=$?
if [ "$RC" != 0 ]; then fail "empty profile: gate refused ($RC)"; fi
if ! grep -qF "pre-commit: dropped 1 empty profile(s): ostyr-1-aaaa_0.profraw" "$SCRATCH/out"; then fail "empty profile: dropped line missing or names the wrong file"; fi
if ! grep -qx ok "$STUB_LOG"; then fail "empty profile: report did not succeed"; fi
if grep -qF "ostyr-2-bbbb" "$SCRATCH/out"; then fail "non-empty profile named as dropped"; fi

: >"$STUB_LOG"
RC=0
PLANT_CORRUPT=1 "${HOOK_ENV[@]}" PLANT_CORRUPT=1 "$HOOK" >"$SCRATCH/out" 2>&1 || RC=$?
if [ "$RC" = 0 ]; then fail "corrupt non-empty profile: gate passed"; fi
if ! grep -qF "FAILED at step: 4/6" "$SCRATCH/out"; then fail "corrupt non-empty profile: wrong failing step"; fi
if grep -qF "ostyr-3-cccc" "$SCRATCH/out" && grep -F "dropped" "$SCRATCH/out" | grep -qF "ostyr-3-cccc"; then fail "corrupt non-empty profile was dropped"; fi
if ! grep -qF "dropped 1 empty profile(s): ostyr-1-aaaa_0.profraw" "$SCRATCH/out"; then fail "corrupt case: empty file not dropped"; fi

if [ "$FAILS" != 0 ]; then exit 1; fi
echo "pre-commit-profraw: ok"
