#!/usr/bin/env bash
set -euo pipefail
export ANDROID_GATE=/bin/true
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
HOOK_UNDER_TEST="${HOOK_UNDER_TEST:-$HERE/.githooks/pre-commit}"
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
  case "$PWD" in
    *lock-base*) cat "$STUB_METADATA_BASE" ;;
    *) cat "$STUB_METADATA" ;;
  esac
fi
if [ "${1:-}" = test ] && [ -n "${STUB_FAIL_TEST:-}" ]; then exit 1; fi
S
cat >"$SCRATCH/bin/tool" <<'S'
#!/usr/bin/env bash
[[ " $* " != *" kernel-declared "* ]] || echo absent
echo "tool $*" >>"$STUB_LOG"
S
cat >"$SCRATCH/bin/sccache" <<'S'
#!/usr/bin/env bash
echo "sccache $*" >>"$STUB_LOG"
S
chmod +x "$SCRATCH/bin/cargo" "$SCRATCH/bin/tool" "$SCRATCH/bin/sccache"
export PATH="$SCRATCH/bin:$PATH"
export CUSTOM_LINT="$SCRATCH/bin/tool"
export COVERAGE_GATE="$SCRATCH/bin/tool"
export COVERAGE_EXPORT="$SCRATCH/cov.json"
export STUB_LOG="$SCRATCH/log"
export STUB_METADATA="$SCRATCH/metadata.json"
export STUB_METADATA_BASE="$SCRATCH/metadata-base.json"
STUB_METADATA_BASE_FILE=$STUB_METADATA_BASE
R="$SCRATCH/repo"
mkdir -p "$R/.githooks"
cp "$HOOK_UNDER_TEST" "$R/.githooks/pre-commit"
chmod +x "$R/.githooks/pre-commit"
cd "$R"
R=$(pwd -P)
git init -q -b feat-probe
for name in base leaf user waf; do
  mkdir -p "crates/$name/src"
  echo "fn a() {}" >"crates/$name/src/lib.rs"
done
mkdir -p crates/web-ui/src
echo "fn a() {}" >crates/web-ui/src/pages.rs
echo "[workspace]" >Cargo.toml
cat >"$STUB_METADATA" <<M
{
  "workspace_members": ["base 0.0.0", "leaf 0.0.0", "user 0.0.0", "waf 0.0.0", "web-ui 0.0.0"],
  "packages": [
    {"id": "base 0.0.0", "name": "base", "manifest_path": "$R/crates/base/Cargo.toml"},
    {"id": "leaf 0.0.0", "name": "leaf", "manifest_path": "$R/crates/leaf/Cargo.toml"},
    {"id": "user 0.0.0", "name": "user", "manifest_path": "$R/crates/user/Cargo.toml"},
    {"id": "waf 0.0.0", "name": "waf", "manifest_path": "$R/crates/waf/Cargo.toml"},
    {"id": "web-ui 0.0.0", "name": "web-ui", "manifest_path": "$R/crates/web-ui/Cargo.toml"}
  ],
  "resolve": {"nodes": [
    {"id": "base 0.0.0", "deps": []},
    {"id": "leaf 0.0.0", "deps": []},
    {"id": "user 0.0.0", "deps": []},
    {"id": "waf 0.0.0", "deps": []},
    {"id": "web-ui 0.0.0", "deps": []}
  ]}
}
M
GIT=(git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com)
git add -A
"${GIT[@]}" commit -q -m base
BASE=$(git rev-parse HEAD)
FAILS=0

fail() {
  echo "FAIL: $1"
  echo "--- output"
  cat "$SCRATCH/out"
  echo "--- log"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
}

reset_repo() {
  git checkout -q -f feat-probe 2>/dev/null || git checkout -q -f -b feat-probe
  git reset -q --hard "$BASE"
  git clean -q -fdx -e target
  : >"$STUB_LOG"
}

edit() {
  local path
  for path in "$@"; do
    mkdir -p "$(dirname "$path")"
    printf 'x\n' >>"$path"
  done
  git add -A
}

run_hook() {
  RC=0
  .githooks/pre-commit >"$SCRATCH/out" 2>&1 || RC=$?
}

allowed() {
  local label=$1
  shift
  run_hook
  if [ "$RC" != 0 ]; then fail "$label: expected exit 0, got $RC"; fi
  if ! grep -qF -- "level light (no coverage)" "$SCRATCH/out"; then fail "$label: level line missing"; fi
  if ! grep -qE -- '^cargo test --offline' "$STUB_LOG"; then fail "$label: no cargo test"; fi
}

refused() {
  local label=$1 want=$2
  run_hook
  if [ "$RC" != 1 ]; then fail "$label: expected exit 1, got $RC"; fi
  if ! grep -qF -- "$want" "$SCRATCH/out"; then fail "$label: expected line containing: $want"; fi
  if [ -s "$STUB_LOG" ]; then fail "$label: a command ran before the refusal"; fi
}

LIGHT_ENTRIES=(
  crates/sys-windows/ crates/ebpf-probes/ crates/agent-linux/ crates/agent-windows/ crates/agent-macos/ crates/agent-channel/
  crates/agent-enrol/ crates/agent-command/ crates/agent-shell/ crates/command-issue/ crates/linux-fim/ crates/script-library/
  crates/patch-rollout/ crates/response-playbooks/ crates/mdm-android/ android/
  crates/core-auth/ crates/passkey-enrol/ crates/core-api/ crates/core-config/ crates/core-redact/ crates/waf/ crates/event-gateway/
  crates/relay/ crates/remote-desktop/ crates/remote-shell/ crates/connector-manifest/
  crates/web-ui/src/session.rs crates/web-ui/src/passkey.rs crates/web-ui/src/serve.rs crates/web-ui/src/server.rs crates/web-ui/src/client.rs
  crates/platform/src/merge.rs crates/platform/src/permits.rs crates/platform/src/serve.rs crates/platform/src/commands.rs
  crates/platform/src/commands_nats.rs crates/platform/src/command_approval.rs crates/platform/src/command_outcomes.rs
  crates/platform/src/command_requests.rs crates/platform/src/desktop_claim.rs crates/platform/src/remote_desktop.rs
  deploy/compose/compose.yaml deploy/compose/init.sh deploy/compose/install.sh deploy/compose/issue-agent.sh deploy/compose/image/
  deploy/agent-linux/ deploy/agent-windows/ deploy/rd-endpoint/ deploy/rd-endpoint-windows/ deploy/site/ packaging/
  .githooks/ .github/ tools/custom_lint/ tools/coverage_gate/ lab/
  Cargo.toml Cargo.lock rust-toolchain.toml rustfmt.toml clippy.toml
)

reset_repo
edit crates/leaf/src/lib.rs
export GATE_LEVEL=light
allowed "light on a free crate"
expect_light=(
  '^cargo \+nightly fmt --check -p leaf$'
  '^cargo clippy --offline -p leaf --all-targets -- -D warnings$'
  '^tool '
  '^cargo test --offline -p leaf$'
)
for pattern in "${expect_light[@]}"; do
  if ! grep -qE -- "$pattern" "$STUB_LOG"; then fail "light log lacks $pattern"; fi
done
if grep -qE -- 'llvm-cov|--deps-dir|--doc' "$STUB_LOG"; then fail "light ran coverage or doc tests separately"; fi
for step in "1/4 cargo +nightly fmt --check" "2/4 cargo clippy" "3/4 custom_lint" "4/4 cargo test"; do
  if ! grep -qF -- "pre-commit: $step" "$SCRATCH/out"; then fail "light step line missing: $step"; fi
done

reset_repo
edit crates/web-ui/src/pages.rs
allowed "light-allowed sibling of a boundary file"

reset_repo
edit crates/waf/src/lib.rs
refused "light on a boundary crate" "GATE_LEVEL=light refused: crates/waf/src/lib.rs is a security boundary"

reset_repo
edit crates/leaf/src/lib.rs
GATE_SCOPE=full run_hook
if [ "$RC" != 1 ] || ! grep -qF "GATE_LEVEL=light refused: GATE_SCOPE=full" "$SCRATCH/out" || [ -s "$STUB_LOG" ]; then fail "light with GATE_SCOPE=full"; fi

for branch in dev-internal main; do
  reset_repo
  git checkout -q -f -b "$branch"
  edit crates/leaf/src/lib.rs
  refused "light on $branch" "GATE_LEVEL=light refused: branch $branch"
done
reset_repo
git checkout -q -f -b dev-internal-x
edit crates/leaf/src/lib.rs
allowed "a branch that only starts with dev-internal"

reset_repo
git checkout -q --detach
edit crates/leaf/src/lib.rs
allowed "detached HEAD"

for entry in "${LIGHT_ENTRIES[@]}"; do
  reset_repo
  case "$entry" in
    */) path="${entry}probe.txt" ;;
    *) path=$entry ;;
  esac
  edit "$path"
  refused "entry $entry" "GATE_LEVEL=light refused: $path is a security boundary"
done

reset_repo
rm -rf crates/waf
git rm -q -r --cached crates/waf
touch crates/waf
git add crates/waf
refused "a file named like a directory entry" "GATE_LEVEL=light refused: crates/waf is a security boundary"

reset_repo
git mv crates/waf/src/lib.rs crates/leaf/src/moved.rs
refused "rename from a boundary path" "GATE_LEVEL=light refused: crates/waf/src/lib.rs is a security boundary"

reset_repo
git mv crates/leaf/src/lib.rs crates/waf/src/moved.rs
refused "rename into a boundary path" "crates/waf/src/moved.rs is a security boundary"

reset_repo
git rm -q crates/waf/src/lib.rs
refused "deletion of a boundary path" "crates/waf/src/lib.rs is a security boundary"

reset_repo
ln -s ../../base crates/leaf/src/link
git add -A
refused "symlink entry" "GATE_LEVEL=light refused: crates/leaf/src/link is a symlink or a gitlink"

reset_repo
git update-index --add --cacheinfo "160000,$BASE,crates/leaf/sub"
refused "gitlink entry" "GATE_LEVEL=light refused: crates/leaf/sub is a symlink or a gitlink"

reset_repo
edit "crates/waf/src/é.rs"
refused "non-ASCII boundary name" "crates/waf/src/é.rs is a security boundary"
reset_repo
edit "crates/waf/src/a b.rs"
refused "boundary name with a space" "crates/waf/src/a b.rs is a security boundary"
reset_repo
edit "crates/waf/src/a
b.rs"
refused "boundary name with a newline" "is a security boundary"

reset_repo
edit crates/leaf/src/lib.rs
"${GIT[@]}" commit -q -m leaf
edit crates/waf/src/lib.rs
"${GIT[@]}" commit -q -m waf
edit crates/leaf/src/lib.rs
"${GIT[@]}" commit -q -m leaf-again
GATE_SCOPE="diff:$BASE" run_hook
if [ "$RC" != 1 ] || ! grep -qF "crates/waf/src/lib.rs is a security boundary" "$SCRATCH/out" || [ -s "$STUB_LOG" ]; then fail "diff range holding an earlier boundary commit"; fi

reset_repo
edit crates/leaf/src/lib.rs
"${GIT[@]}" commit -q -m leaf
edit crates/user/src/lib.rs
"${GIT[@]}" commit -q -m user
GATE_SCOPE="diff:$BASE" run_hook
if [ "$RC" != 0 ] || ! grep -qF "scope (diff $BASE) 2 packages" "$SCRATCH/out"; then fail "clean diff range"; fi

reset_repo
edit crates/leaf/src/lib.rs
GATE_LEVEL=fast refused "unknown level" "GATE_LEVEL must be full, light, light-cov or unset"
GATE_LEVEL= refused "empty level" "GATE_LEVEL must be full, light, light-cov or unset"

reset_repo
edit crates/leaf/src/lib.rs
STUB_FAIL_TEST=1 run_hook
if [ "$RC" != 1 ] || ! grep -qF "FAILED at step: 4/4 cargo test" "$SCRATCH/out"; then fail "failing cargo test"; fi

reset_repo
edit crates/leaf/src/lib.rs
EXPECTED="cargo metadata --offline --format-version 1
cargo +nightly fmt --check -p leaf
cargo clippy --offline -p leaf --all-targets -- -D warnings
tool $R
cargo +nightly llvm-cov --offline --branch -p leaf --no-report
cargo +nightly llvm-cov report --offline --branch -p leaf --fail-under-lines 100 --json --output-path $SCRATCH/cov.json
tool $SCRATCH/cov.json $R --deps-dir=$R/target/gates/CKSUM/llvm-cov-target crates/leaf
cargo test --doc --offline -p leaf
tool kernel-declared $R"
KEY=$(printf %s "$R" | cksum | cut -d' ' -f1)
EXPECTED=${EXPECTED//CKSUM/$KEY}
for level in unset full; do
  : >"$STUB_LOG"
  if [ "$level" = unset ]; then
    (unset GATE_LEVEL && .githooks/pre-commit >"$SCRATCH/out" 2>&1) || fail "$level run failed"
  else
    GATE_LEVEL=full .githooks/pre-commit >"$SCRATCH/out" 2>&1 || fail "$level run failed"
  fi
  GOT=$(grep -v '^sccache' "$STUB_LOG")
  if [ "$GOT" != "$EXPECTED" ]; then
    fail "$level log differs from the recorded full gate"
    printf '%s\n' "--- expected" "$EXPECTED"
  fi
  if grep -qF "level light" "$SCRATCH/out" || ! grep -qF "pre-commit: 6/6 cargo test --doc" "$SCRATCH/out"; then fail "$level output changed"; fi
done

reset_repo
edit crates/leaf/CL''AUDE.md
run_hook
if [ "$RC" != 0 ] || ! grep -qF "documentation-only commit" "$SCRATCH/out"; then fail "docs-only commit under light"; fi

LEAF_DEP='{"id": "leaf 0.0.0", "deps": [{"pkg": "extdep 1.0.0"}]}'
cp "$STUB_METADATA" "$SCRATCH/metadata-plain.json"
sed "s|{\"id\": \"leaf 0.0.0\", \"deps\": \[\]}|$LEAF_DEP|" "$SCRATCH/metadata-plain.json" >"$STUB_METADATA_BASE_FILE"
sed 's|{"id": "user 0.0.0", "deps": \[\]}|{"id": "user 0.0.0", "deps": [{"pkg": "leaf 0.0.0"}]}|' "$SCRATCH/metadata-plain.json" >"$SCRATCH/metadata-dep.json"

cov_allowed() {
  local label=$1 want=$2
  run_hook
  if [ "$RC" != 0 ]; then fail "$label: expected exit 0, got $RC"; fi
  if ! grep -qF -- "pre-commit: level: light-cov ($want)" "$SCRATCH/out"; then fail "$label: level line lacks ($want)"; fi
  if ! grep -qE -- "^cargo \+nightly llvm-cov report --offline --branch $LAST_P--fail-under-lines 100" "$STUB_LOG" || ! grep -qE -- "^cargo \+nightly llvm-cov --offline --branch $LAST_P--no-report" "$STUB_LOG"; then fail "$label: llvm-cov call differs"; fi
  if ! grep -qE -- '^tool .*--deps-dir=' "$STUB_LOG"; then fail "$label: coverage_gate not run"; fi
  if grep -qE -- '^cargo test|--doc' "$STUB_LOG"; then fail "$label: a separate test run or doc tests"; fi
  for step in "1/5 cargo +nightly fmt --check" "2/5 cargo clippy" "3/5 custom_lint" "4/5 cargo llvm-cov" "5/5 coverage_gate"; do
    if ! grep -qF -- "pre-commit: $step" "$SCRATCH/out"; then fail "$label: step line missing: $step"; fi
  done
}

export GATE_LEVEL=light-cov

reset_repo
edit crates/waf/src/lib.rs
LAST_P="-p waf "
cov_allowed "light-cov on a boundary crate" "packages waf"
if grep -qE -- 'llvm-cov.* -p (leaf|user|base|web-ui)' "$STUB_LOG"; then fail "light-cov on waf covered another package"; fi

reset_repo
edit crates/waf/src/lib.rs crates/leaf/src/lib.rs
LAST_P="-p leaf -p waf "
cov_allowed "light-cov on two packages" "packages leaf, waf"

reset_repo
cp "$SCRATCH/metadata-dep.json" "$STUB_METADATA"
edit crates/leaf/src/lib.rs
LAST_P="-p leaf "
cov_allowed "light-cov takes no reverse dependency" "packages leaf"
if grep -qF -- "-p user" "$STUB_LOG"; then fail "light-cov added the reverse dependency user"; fi
cp "$SCRATCH/metadata-plain.json" "$STUB_METADATA"

reset_repo
edit crates/ebpf-probes/src/lib.rs
refused "light-cov on ebpf-probes" "GATE_LEVEL=light-cov refused: crates/ebpf-probes/src/lib.rs is a security boundary"

reset_repo
edit crates/ebpf-probes/ebpf/src/main.rs
refused "light-cov on the kernel crate" "GATE_LEVEL=light-cov refused: crates/ebpf-probes/ebpf/src/main.rs is a security boundary"

reset_repo
edit .githooks/pre-commit
refused "light-cov on .githooks" "GATE_LEVEL=light-cov refused: .githooks/pre-commit is a security boundary"

reset_repo
edit crates/leaf/src/lib.rs
GATE_SCOPE=full run_hook
if [ "$RC" != 1 ] || ! grep -qF "GATE_LEVEL=light-cov refused: GATE_SCOPE=full" "$SCRATCH/out" || [ -s "$STUB_LOG" ]; then fail "light-cov with GATE_SCOPE=full"; fi

reset_repo
git checkout -q -f -B dev-internal
edit crates/leaf/src/lib.rs
refused "light-cov on dev-internal" "GATE_LEVEL=light-cov refused: branch dev-internal"

reset_repo
ln -s ../../base crates/leaf/src/link
git add -A
refused "light-cov symlink" "GATE_LEVEL=light-cov refused: crates/leaf/src/link is a symlink or a gitlink"

reset_repo
edit Cargo.lock
LAST_P="-p leaf "
cov_allowed "light-cov with Cargo.lock uses the lock scope" "packages leaf"
if ! grep -qF "Cargo.lock changed the closure of leaf" "$SCRATCH/out"; then fail "light-cov lock scope line missing"; fi

reset_repo
edit Cargo.toml
run_hook
if [ "$RC" != 0 ] || ! grep -qF "level: light-cov (packages: whole workspace)" "$SCRATCH/out" || ! grep -qE '^cargo \+nightly llvm-cov report --offline --branch --fail-under-lines' "$STUB_LOG"; then fail "light-cov with root Cargo.toml keeps full scope"; fi

reset_repo
edit crates/waf/src/lib.rs
STUB_FAIL_TEST=1 run_hook
if [ "$RC" != 0 ]; then fail "light-cov must not run cargo test"; fi
exit "$FAILS"
