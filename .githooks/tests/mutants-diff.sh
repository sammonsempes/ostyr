#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
SCRATCH=$(mktemp -d -p "${CARGO_TARGET_DIR:-$PWD/target}")
trap 'rm -rf "$SCRATCH"' EXIT
export HOME="$SCRATCH/home"
export STUB_LOG="$SCRATCH/log"
unset CARGO_TARGET_DIR
mkdir -p "$HOME/.cargo/bin"
cat >"$HOME/.cargo/bin/cargo" <<'S'
#!/usr/bin/env bash
echo "args=$*" >>"$STUB_LOG"
echo "tmp=${TMPDIR:-}" >>"$STUB_LOG"
[[ -d "${TMPDIR:-}" ]] && echo "tmpdir-exists" >>"$STUB_LOG"
exit 0
S
chmod +x "$HOME/.cargo/bin/cargo"
R="$SCRATCH/repo"
mkdir -p "$R/crates/a/src"
cd "$R"
git init -q
printf '[package]\nname = "a"\n' >crates/a/Cargo.toml
echo 'pub fn one() {}' >crates/a/src/lib.rs
git add -A
git -c user.name=t -c user.email=t@example.invalid commit -qm base
echo 'pub fn two() {}' >>crates/a/src/lib.rs
git -c user.name=t -c user.email=t@example.invalid commit -qam change
FAILS=0

for caller_tmpdir in unset /tmp; do
  : >"$STUB_LOG"
  setting=(-u TMPDIR)
  [[ "$caller_tmpdir" = unset ]] || setting=("TMPDIR=$caller_tmpdir")
  if ! env "${setting[@]}" "$HERE/tools/mutants-diff.sh" HEAD~1 >"$SCRATCH/out" 2>&1; then
    echo "FAIL: mutants-diff.sh exited non-zero (caller TMPDIR $caller_tmpdir)"
    cat "$SCRATCH/out"
    FAILS=$((FAILS + 1))
  fi
  if ! grep -qF -- "tmp=$R/target/" "$STUB_LOG" || ! grep -qx "tmpdir-exists" "$STUB_LOG"; then
    echo "FAIL: TMPDIR is not an existing directory under target/ (caller TMPDIR $caller_tmpdir)"
    cat "$STUB_LOG"
    FAILS=$((FAILS + 1))
  fi
  if ! grep -q -- "^args=mutants .*--gitignore true" "$STUB_LOG"; then
    echo "FAIL: cargo mutants without --gitignore true (caller TMPDIR $caller_tmpdir)"
    cat "$STUB_LOG"
    FAILS=$((FAILS + 1))
  fi
done

if [[ $FAILS -ne 0 ]]; then
  echo "mutants-diff test: $FAILS failures"
  exit 1
fi
echo "mutants-diff test: PASS"
