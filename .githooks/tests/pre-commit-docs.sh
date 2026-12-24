#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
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
export PATH="$SCRATCH/bin:$PATH"
export CUSTOM_LINT="$SCRATCH/bin/custom_lint"
export COVERAGE_GATE="$SCRATCH/bin/custom_lint"
export COVERAGE_EXPORT="$SCRATCH/cov.json"
export STUB_LOG="$SCRATCH/log"
export ANDROID_GATE=/bin/true
R="$SCRATCH/repo"
mkdir -p "$R/.githooks"
cp "${HOOK_UNDER_TEST:-$HERE/.githooks/pre-commit}" "$R/.githooks/pre-commit"
cd "$R"
git init -q
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m base
FAILS=0

check() {
  local label=$1 expect=$2 got=full path
  shift 2
  : >"$STUB_LOG"
  for path in "$@"; do
    mkdir -p "$(dirname "$path")"
    echo "line" >>"$path"
  done
  git add -A
  git -c core.hooksPath=.githooks -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m "$label" >"$SCRATCH/out" 2>&1 || true
  if grep -qF "Rust steps skipped" "$SCRATCH/out"; then got=skip; fi
  if [ "$got" = skip ] && grep -q '^cargo' "$STUB_LOG"; then got=skip-but-cargo; fi
  if [ "$got" = full ] && ! grep -q '^cargo' "$STUB_LOG"; then got=full-but-no-cargo; fi
  if [ "$got" != "$expect" ]; then
    echo "FAIL: $label expected $expect got $got"
    cat "$SCRATCH/out"
    FAILS=$((FAILS + 1))
  fi
}

check "backlog only" skip backlog/x.md
check "backlog plus crate" full backlog/y.md crates/a/src/lib.rs
check "docs file nobody reads" skip docs/spec.md
check "docs file plus crate" full docs/spec.md crates/a/src/lib.rs
check "crate notes" skip crates/a/NOTES.md
check "crate notes plus rs" full crates/a/NOTES.md crates/a/src/lib.rs
check "root markdown" skip NOTES.md
check "cache dir" skip .cache/z.json
git rm -q backlog/x.md
check "backlog deletion" skip
check "hook itself" full .githooks/pre-commit
check "empty staged set" full

restore_hook() {
  cp "${HOOK_UNDER_TEST:-$HERE/.githooks/pre-commit}" .githooks/pre-commit
  git add -A
  git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m restore
}

seed() {
  local path
  for path in "$@"; do
    mkdir -p "$(dirname "$path")"
    echo "seed" >"$path"
  done
  git add -A
  git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m seed
}

restore_hook
seed crates/a/src/moved.rs android/dpc/Moved.kt crates/a/src/linked.rs tools/t/src/lib.rs lab/l.sh
git mv crates/a/src/moved.rs backlog/moved.md
check "rename from crates into backlog" full
git mv android/dpc/Moved.kt backlog/Moved.md
check "rename from android into backlog" full
git rm -q -f crates/a/src/linked.rs
ln -s ../../backlog/x crates/a/src/linked.rs
echo line >backlog/typechange.md
check "type change in crates" full
git mv tools/t/src/lib.rs backlog/tools.md
git mv lab/l.sh backlog/lab.md
check "rename from tools and lab into backlog" full
NL=$(printf 'crates/a/src/nl\nx.rs')
seed "$NL"
git rm -q -f -- "$NL"
check "deleted path with a newline under crates" full
NLD=$(printf 'backlog/nl\nx.md')
check "backlog path with a newline" skip "$NLD"
exit "$FAILS"
