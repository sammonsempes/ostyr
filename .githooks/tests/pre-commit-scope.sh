#!/usr/bin/env bash
set -euo pipefail
export ANDROID_GATE=/bin/true
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
SCRATCH=$(mktemp -d -p "${CARGO_TARGET_DIR:-$PWD/target}")
mkdir -p "$SCRATCH/tmp"
export TMPDIR="$SCRATCH/tmp"
unset CARGO_TARGET_DIR
trap 'rm -rf "$SCRATCH"' EXIT
export HOME="$SCRATCH/home"
mkdir -p "$HOME" "$SCRATCH/bin"
cat >"$SCRATCH/bin/cargo" <<'S'
#!/usr/bin/env bash
[[ " $* " != *" kernel-declared "* ]] || echo absent
echo "cargo $*" >>"$STUB_LOG"
if [ "${1:-}" = metadata ]; then
  if [[ "$PWD" == *lock-base* ]]; then
    [ -z "${STUB_BASE_FAIL:-}" ] || exit 1
    cat "${STUB_METADATA_BASE:-$STUB_METADATA}"
  else
    cat "$STUB_METADATA"
  fi
fi
S
cat >"$SCRATCH/bin/tool" <<'S'
#!/usr/bin/env bash
[[ " $* " != *" kernel-declared "* ]] || echo absent
echo "tool $*" >>"$STUB_LOG"
S
chmod +x "$SCRATCH/bin/cargo" "$SCRATCH/bin/tool"
export PATH="$SCRATCH/bin:$PATH"
export CUSTOM_LINT="$SCRATCH/bin/tool"
export COVERAGE_GATE="$SCRATCH/bin/tool"
export COVERAGE_EXPORT="$SCRATCH/cov.json"
export STUB_LOG="$SCRATCH/log"
export STUB_METADATA="$SCRATCH/metadata.json"
R="$SCRATCH/repo"
mkdir -p "$R/.githooks"
cp "${HOOK_UNDER_TEST:-$HERE/.githooks/pre-commit}" "$R/.githooks/pre-commit"
cd "$R"
R=$(pwd -P)
git init -q
for name in base leaf user; do
  mkdir -p "crates/$name/src"
  echo "fn a() {}" >"crates/$name/src/lib.rs"
done
echo "[workspace]" >Cargo.toml
echo "doc" >README.txt
echo "lock" >Cargo.lock
cat >"$STUB_METADATA" <<M
{
  "workspace_members": ["base 0.0.0", "leaf 0.0.0", "user 0.0.0"],
  "packages": [
    {"id": "base 0.0.0", "name": "base", "manifest_path": "$R/crates/base/Cargo.toml"},
    {"id": "leaf 0.0.0", "name": "leaf", "manifest_path": "$R/crates/leaf/Cargo.toml"},
    {"id": "user 0.0.0", "name": "user", "manifest_path": "$R/crates/user/Cargo.toml"},
    {"id": "outside 0.0.0", "name": "outside", "manifest_path": "/elsewhere/outside/Cargo.toml"}
  ],
  "resolve": {"nodes": [
    {"id": "base 0.0.0", "deps": [{"pkg": "outside 0.0.0"}]},
    {"id": "leaf 0.0.0", "deps": []},
    {"id": "user 0.0.0", "deps": [{"pkg": "base 0.0.0"}]},
    {"id": "outside 0.0.0", "deps": [{"pkg": "user 0.0.0"}]}
  ]}
}
M
cp "$STUB_METADATA" "$SCRATCH/new.json"
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m base
FAILS=0

check() {
  local label=$1 want=$2 env_scope=$3 path
  shift 3
  : >"$STUB_LOG"
  for path in "$@"; do
    echo "# line" >>"$path"
  done
  git add -A
  GATE_SCOPE=$env_scope git -c core.hooksPath=.githooks -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m "$label" >"$SCRATCH/out" 2>&1 || true
  if ! grep -qF -- "$want" "$SCRATCH/out"; then
    echo "FAIL: $label expected scope line containing: $want"
    cat "$SCRATCH/out"
    FAILS=$((FAILS + 1))
  fi
}

expect_log() {
  local label=$1 pattern=$2
  if ! grep -qE -- "$pattern" "$STUB_LOG"; then
    echo "FAIL: $label expected a cargo call matching: $pattern"
    cat "$STUB_LOG"
    FAILS=$((FAILS + 1))
  fi
}

expect_no_log() {
  local label=$1 pattern=$2
  if grep -qE -- "$pattern" "$STUB_LOG"; then
    echo "FAIL: $label expected no call matching: $pattern"
    cat "$STUB_LOG"
    FAILS=$((FAILS + 1))
  fi
}

check "leaf only" "scope 1 packages: leaf" "" crates/leaf/src/lib.rs
expect_log "leaf fmt" '^cargo \+nightly fmt --check -p leaf$'
expect_log "leaf clippy" '^cargo clippy --offline -p leaf --all-targets -- -D warnings$'
expect_log "leaf coverage run" '^cargo \+nightly llvm-cov --offline --branch -p leaf --no-report$'
expect_log "leaf coverage report" '^cargo \+nightly llvm-cov report --offline --branch -p leaf --fail-under-lines 100'
expect_log "leaf doc tests" '^cargo test --doc --offline -p leaf$'
expect_log "leaf gate" '^tool .*cov.json .* crates/leaf$'
expect_no_log "leaf only" '-p (base|user)'

check "base and its dependents" "scope 2 packages: base user" "" crates/base/src/lib.rs
expect_log "base fmt" '^cargo \+nightly fmt --check -p base -p user$'
expect_log "base doc tests" '^cargo test --doc --offline -p base -p user$'
expect_log "base gate" '^tool .*cov.json .* crates/base crates/user$'

check "dependent only" "scope 1 packages: user" "" crates/user/src/lib.rs
check "root manifest" "scope full workspace (Cargo.toml changes the whole workspace)" "" Cargo.toml
expect_no_log "root manifest" ' -p '
expect_log "root doc tests" '^cargo test --doc --offline$'
expect_log "root gate" '^tool .*cov.json [^ ]* --deps-dir=[^ ]*$'
check "member manifest" "scope full workspace (crates/leaf/Cargo.toml changes the whole workspace)" "" crates/leaf/Cargo.toml
mkdir -p crates/leaf/tests
echo '{}' >crates/leaf/tests/snap.json
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m snap
check "package fixture" "scope 1 packages: leaf" "" crates/leaf/tests/snap.json
expect_log "package fixture gate" '^tool .*cov.json .* crates/leaf$'
echo doc >crates/leaf/README.md
echo "echo hi" >crates/leaf/tests/live.sh
mkdir -p crates/user/tests crates/leaf/shared
echo 'const F: &str = include_str!("../../leaf/shared/x.yaml");' >crates/user/tests/read.rs
echo "a: 1" >crates/leaf/shared/x.yaml
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m more
check "package readme" "scope 1 packages: leaf" "" crates/leaf/README.md
check "package live script" "scope 1 packages: leaf" "" crates/leaf/tests/live.sh
check "fixture read by another package" "scope full workspace (crates/leaf/shared/x.yaml changes the whole workspace)" "" crates/leaf/shared/x.yaml
check "empty staged set" "scope full workspace (no staged path)" ""
check "forced full" "scope full workspace (GATE_SCOPE=full)" full crates/leaf/src/lib.rs
expect_no_log "forced full" ' -p '
check "outside every package" "scope full workspace (README.txt is outside every package)" "" README.txt
check "outside plus package" "scope full workspace (README.txt is outside every package)" "" README.txt crates/leaf/src/lib.rs
check "hook itself" "scope full workspace (.githooks/pre-commit changes the whole workspace)" "" .githooks/pre-commit
check "docs only" "documentation-only commit" "" crates/leaf/CL''AUDE.md
expect_no_log "docs only" '^cargo'
check "crate file beside a root notes file" "scope 1 packages: leaf" "" crates/leaf/src/lib.rs CL''AUDE.md
expect_no_log "crate file beside a root notes file" ' -p (base|user)'
mkdir -p backlog docs
check "crate file beside backlog and a top-level md" "scope 1 packages: leaf" "" crates/leaf/src/lib.rs backlog/x.md NOTES.md
check "docs md still outside every package" "scope full workspace (docs/x.md is outside every package)" "" docs/x.md
check "docs md beside a crate file" "scope full workspace (docs/x.md is outside every package)" "" docs/x.md crates/leaf/src/lib.rs
: >"$STUB_METADATA"
check "no metadata" "scope full workspace (no cargo metadata)" "" crates/leaf/src/lib.rs
cat >"$SCRATCH/dev.jq" <<'J'
.packages += [{"id": "devdep 1.0.0", "name": "devdep", "version": "1.0.0", "manifest_path": "/elsewhere/devdep/Cargo.toml"}]
| .resolve.nodes |= map(if .id == "base 0.0.0" then .deps += [{"pkg": "devdep 1.0.0"}] else . end)
| .resolve.nodes += [{"id": "devdep 1.0.0", "deps": []}]
J
lock_case() {
  local label=$1 want=$2
  shift 2
  cp "$SCRATCH/new.json" "$STUB_METADATA"
  check "$label" "$want" "" "$@"
}
jq -f "$SCRATCH/dev.jq" "$SCRATCH/new.json" >"$STUB_METADATA"
export STUB_METADATA_BASE="$SCRATCH/base.json"
cp "$SCRATCH/new.json" "$STUB_METADATA_BASE"
check "lock dev-dependency added" "scope 2 packages: base user" "" Cargo.lock
expect_log "lock dev-dependency gate" '^cargo clippy --offline -p base -p user --all-targets'
expect_no_log "lock dev-dependency" '-p leaf'
grep -qF "Cargo.lock changed the closure of base, user; plus reverse dependencies none" "$SCRATCH/out" || { echo "FAIL: lock message"; cat "$SCRATCH/out"; FAILS=$((FAILS + 1)); }
check "lock dev-dependency plus a source" "scope 3 packages: base leaf user" "" Cargo.lock crates/leaf/src/lib.rs
grep -qF "plus reverse dependencies leaf" "$SCRATCH/out" || { echo "FAIL: lock reverse message"; cat "$SCRATCH/out"; FAILS=$((FAILS + 1)); }

jq '.packages |= map(if .name == "outside" then .version = "1.0.0" else . end)' "$SCRATCH/new.json" >"$STUB_METADATA_BASE"
jq '.packages |= map(if .name == "outside" then .version = "1.1.0" else . end)' "$SCRATCH/new.json" >"$STUB_METADATA"
check "lock version bump of a shared crate" "scope 2 packages: base user" "" Cargo.lock

jq '.resolve.nodes |= map(if .id == "outside 0.0.0" then .features = [] else . end)' "$SCRATCH/new.json" >"$STUB_METADATA_BASE"
jq '.resolve.nodes |= map(if .id == "outside 0.0.0" then .features = ["extra"] else . end)' "$SCRATCH/new.json" >"$STUB_METADATA"
check "lock feature newly enabled" "scope 2 packages: base user" "" Cargo.lock

lock_case "lock plus root manifest" "scope full workspace (Cargo.toml changes the whole workspace)" Cargo.lock Cargo.toml
cp "$SCRATCH/new.json" "$STUB_METADATA_BASE"
lock_case "lock with an identical closure" "scope full workspace (no package resolved)" Cargo.lock

jq -f "$SCRATCH/dev.jq" "$SCRATCH/new.json" >"$STUB_METADATA"
STUB_BASE_FAIL=1 check "lock base metadata failing" "scope full workspace (Cargo.lock: cargo metadata failed or timed out on the base tree)" "" Cargo.lock
echo "not json" >"$STUB_METADATA_BASE"
check "lock base metadata unparsable" "scope full workspace (Cargo.lock: cargo metadata failed or timed out on the base tree)" "" Cargo.lock
cp "$SCRATCH/new.json" "$STUB_METADATA_BASE"
echo "not json" >"$STUB_METADATA"
check "lock new metadata unparsable" "scope full workspace (Cargo.lock: cargo metadata failed or timed out on the new tree)" "" Cargo.lock
exit "$FAILS"
