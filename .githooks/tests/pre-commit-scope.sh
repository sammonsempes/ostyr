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
if [ "${1:-}" = -vV ]; then echo "host: x86_64-unknown-linux-gnu"; fi
if [ "${1:-}" = tree ]; then
  if [[ "$PWD" == *lock-base* ]]; then
    [ -z "${STUB_TREE_FAIL_BASE:-}" ] || exit 1
    cat "${STUB_TREE_BASE:-$STUB_TREE}"
  else
    [ -z "${STUB_TREE_FAIL:-}" ] || exit 1
    cat "$STUB_TREE"
  fi
fi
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
check "docs file nobody reads" "scope: no package reads docs/x.md, Rust steps skipped" "" docs/x.md
expect_no_log "docs file nobody reads" '^cargo (\+nightly fmt|clippy|test|metadata)'
for stage in "custom_lint" "kernel crate" "android step"; do
  grep -qF "$stage" "$SCRATCH/out" || { echo "FAIL: a docs file nobody reads skipped: $stage"; cat "$SCRATCH/out"; FAILS=$((FAILS + 1)); }
done
check "docs file beside a crate file" "scope 1 packages: leaf" "" docs/x.md crates/leaf/src/lib.rs
mkdir -p crates/base/tests crates/leaf/tests deploy/compose/config deploy/site lab/tests/fixtures schemas .github/workflows
cat >crates/base/tests/reads.rs <<'E'
const SQL: &str = include_str!("../../../deploy/compose/config/clickhouse-schema.sql");
const README: &str = "../../deploy/compose/README.md";
E
cat >crates/leaf/tests/reads.rs <<'E'
const FIXTURES: &str = "lab/tests/fixtures";
const RUN: &str = "lab/tests/run.sh";
const SCHEMA_FILE: &str = "platform.schema.json";
fn dir() -> std::path::PathBuf { std::path::Path::new(".").join("..").join("..").join("schemas") }
E
mkdir -p lab/a lab/b lab/c lab/d
printf '#!/bin/sh\necho lab/a/common.sh\n' >lab/tests/run.sh
printf '#!/bin/sh\necho lab/b/second.sh\n' >lab/a/common.sh
printf '#!/bin/sh\necho lab/c/third.sh\n' >lab/b/second.sh
printf '#!/bin/sh\necho lab/d/fourth.sh\n' >lab/c/third.sh
printf '#!/bin/sh\n' >lab/d/fourth.sh
chmod +x lab/tests/run.sh lab/a/common.sh lab/b/second.sh lab/c/third.sh lab/d/fourth.sh
mkdir -p deploy/chain
for n in 1 2 3 4 5 6; do printf '#!/bin/sh\necho deploy/chain/s%s.sh\n' "$((n + 1))" >"deploy/chain/s$n.sh"; chmod +x "deploy/chain/s$n.sh"; done
mkdir -p deploy/other
printf '#!/bin/sh\nls deploy/chain\n' >deploy/other/z.sh
chmod +x deploy/other/z.sh
echo 'const Z: &str = "deploy/other/z.sh";' >crates/user/tests/z.rs
echo "select 1" >deploy/compose/config/clickhouse-schema.sql
echo "readme" >deploy/compose/README.md
echo "#!/bin/sh" >deploy/site/install.sh
echo "x" >lab/tests/fixtures/f.txt
echo "{}" >schemas/platform.schema.json
echo "n" >.gitattributes
echo "on: push" >.github/workflows/gate.yml
echo "#!/bin/sh" >lab/ebpf-build.sh
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m c10
check "deploy file read by a test" "scope 2 packages: base user" "" deploy/compose/config/clickhouse-schema.sql
check "deploy readme read by a test" "scope 2 packages: base user" "" deploy/compose/README.md
check "lab fixture read by a package" "scope 1 packages: leaf" "" lab/tests/fixtures/f.txt
check "schema named from pieces" "scope 1 packages: leaf" "" schemas/platform.schema.json
check "script followed to its reader" "scope 1 packages: leaf" "" lab/a/common.sh
check "script chain three levels deep" "scope 1 packages: leaf" "" lab/c/third.sh
check "script chain four levels deep" "scope full workspace (lab/d/fourth.sh: lab/tests/run.sh is a script more than 3 levels deep)" "" lab/d/fourth.sh
check "scripts of one directory naming each other" "scope: no package reads deploy/chain/s1.sh, Rust steps skipped" "" deploy/chain/s1.sh
check "deploy file nobody reads" "scope: no package reads deploy/site/install.sh, Rust steps skipped" "" deploy/site/install.sh
expect_no_log "deploy file nobody reads" '^cargo (\+nightly fmt|clippy|test|metadata)'
grep -qF "custom_lint" "$SCRATCH/out" || { echo "FAIL: no-package path skipped custom_lint"; FAILS=$((FAILS + 1)); }
grep -qF "kernel crate" "$SCRATCH/out" || { echo "FAIL: no-package path skipped the kernel stage"; cat "$SCRATCH/out"; FAILS=$((FAILS + 1)); }
printf '#!/usr/bin/env bash\n[[ " $* " != *" kernel-declared "* ]] || echo declared\n' >"$SCRATCH/bin/declared"
chmod +x "$SCRATCH/bin/declared"
COVERAGE_GATE="$SCRATCH/bin/declared" check "kernel script alone" "scope: no package reads lab/ebpf-build.sh" "" lab/ebpf-build.sh
grep -qF "kernel crate: fmt and clippy" "$SCRATCH/out" || { echo "FAIL: lab/ebpf-build.sh alone skipped the kernel checks"; cat "$SCRATCH/out"; FAILS=$((FAILS + 1)); }
check "workflow file" "scope full workspace (.github/workflows/gate.yml is outside every package)" "" .github/workflows/gate.yml
check "gitattributes" "scope full workspace (.gitattributes is outside every package)" "" .gitattributes
check "readme txt" "scope full workspace (README.txt is outside every package)" "" README.txt
check "githooks file" "scope full workspace (.githooks/x changes the whole workspace)" "" .githooks/x
commit_quietly() {
  git add -A
  git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m "$1"
}

mkdir -p docs/assets docs/tools docs/deep "docs/..crates" docsx nested/docs packaging lab/notes lab/steps deploy/noted crates/leaf/probe crates/user/probe
echo 'const GUIDE: &str = include_str!("../../../docs/guide.md");' >crates/base/tests/docs.rs
cat >crates/leaf/tests/docs.rs <<'E'
const ASSETS: &str = "../../docs/assets";
const NOTES: &str = "lab/notes/all.sh";
const TOOL: &str = "docs/tools/gen.sh";
E
printf '#!/bin/sh\n# see docs/comment.md\n \t # and docs/comment.md again\n' >lab/notes/comment.sh
printf '#!/bin/sh\ncat docs/code.md\n' >lab/notes/code.sh
printf '#!/bin/sh\n# see docs/both.md\ncat docs/both.md\n# again docs/both.md\n' >lab/notes/both.sh
printf '#!/bin/sh\ntrue # docs/trailing.md\n' >lab/notes/trailing.sh
printf '#!/bin/sh\n# reads deploy/noted/x.conf\n' >lab/notes/deploy.sh
printf '#!/bin/sh\ncat docs/deep.md\n' >lab/steps/inner.sh
printf '#!/bin/sh\n# runs lab/steps/inner.sh\n' >lab/notes/outer.sh
printf '#!/bin/sh\ncat docs/data.csv\n' >docs/tools/gen.sh
echo 'see docs/plain.md' >lab/notes/notes.txt
for n in guide comment code both trailing deep gone old plain; do echo "doc $n" >"docs/$n.md"; done
echo a >docs/assets/logo.png
echo a >docs/data.csv
echo a >deploy/noted/x.conf
echo a >crates/leaf/out.txt
commit_quietly docs
check "docs file read by full path" "scope 2 packages: base user" "" docs/guide.md
check "docs file read by its parent directory" "scope 1 packages: leaf" "" docs/assets/logo.png
check "docs file beside a deploy file" "scope 3 packages: base leaf user" "" docs/assets/logo.png deploy/compose/README.md
check "docs file beside a root file" "scope full workspace (README.txt is outside every package)" "" docs/x.md README.txt
check "docs file named in a comment only" "scope: no package reads docs/comment.md, Rust steps skipped" "" docs/comment.md
check "docs file named in code" "scope 1 packages: leaf" "" docs/code.md
check "docs file named in a comment and in code" "scope 1 packages: leaf" "" docs/both.md
check "docs file named in a comment after code" "scope 1 packages: leaf" "" docs/trailing.md
check "docs file named by a file that is no script" "scope: no package reads docs/plain.md, Rust steps skipped" "" docs/plain.md
mkdir -p "$SCRATCH/grepwrap"
printf '#!/bin/sh\ncase " $* " in *" -F -e docs/comment.md "*) exit 2 ;; esac\nexec %s "$@"\n' "$(command -v grep)" >"$SCRATCH/grepwrap/grep"
chmod +x "$SCRATCH/grepwrap/grep"
PATH="$SCRATCH/grepwrap:$PATH" check "script whose lines cannot be read is followed" "scope 1 packages: leaf" "" docs/comment.md
check "docs file read by a script of docs" "scope 1 packages: leaf" "" docs/data.csv
check "script behind a docs file named in a comment" "scope 1 packages: leaf" "" docs/deep.md
check "deploy file named in a comment only" "scope 1 packages: leaf" "" deploy/noted/x.conf
check "docs name starting with two dots" "scope: no package reads docs/..crates/leaf.md, Rust steps skipped" "" docs/..crates/leaf.md
check "docs name with a space" "scope: no package reads docs/a b.md, Rust steps skipped" "" "docs/a b.md"
check "docs name outside ASCII" 'scope full workspace ("docs/\303\251.md" is outside every package)' "" $'docs/\303\251.md'
check "directory starting with docs" "scope full workspace (docsx/a.txt is outside every package)" "" docsx/a.txt
check "docs directory below another root" "scope full workspace (nested/docs/a.txt is outside every package)" "" nested/docs/a.txt
check "packaging file" "scope full workspace (packaging/a.txt is outside every package)" "" packaging/a.txt
check "licence" "scope full workspace (LICENSE is outside every package)" "" LICENSE
check "docs file under a full scope" "scope full workspace (GATE_SCOPE=full)" full docs/x.md
git mv docs/guide.md docs/moved.md
check "docs file renamed, old name read" "scope 2 packages: base user" ""
git mv docs/moved.md docs/guide.md
check "docs file renamed, new name read" "scope 2 packages: base user" ""
git mv docs/old.md docs/new.md
check "docs file renamed, nobody reads" "scope: no package reads docs/new.md docs/old.md, Rust steps skipped" ""
git mv crates/leaf/out.txt docs/out.txt
check "crate file renamed into docs" "scope 1 packages: leaf" ""
git rm -q docs/gone.md
check "docs file deleted, nobody reads" "scope: no package reads docs/gone.md, Rust steps skipped" ""
git rm -q docs/guide.md
check "docs file deleted, still read" "scope 2 packages: base user" ""

diff_check() {
  local label=$1 want=$2
  GATE_SCOPE=diff:HEAD~1 bash .githooks/pre-commit >"$SCRATCH/out" 2>&1 || true
  if ! grep -qF -- "$want" "$SCRATCH/out"; then
    echo "FAIL: $label expected scope line containing: $want"
    cat "$SCRATCH/out"
    FAILS=$((FAILS + 1))
  fi
}
echo more >>docs/x.md
commit_quietly diff-unread
diff_check "diff scope, docs file nobody reads" "scope: no package reads docs/x.md, Rust steps skipped"
echo more >>docs/assets/logo.png
commit_quietly diff-read
diff_check "diff scope, docs file read" "1 packages: leaf"

echo "the script crates/leaf/probe/live.sh proves it" >docs/x.md
echo "so does crates/leaf/probe/live.sh" >docs/deep/y.md
echo "echo hi" >crates/leaf/probe/live.sh
commit_quietly probe
check "crate script named by docs Markdown only" "scope 1 packages: leaf" "" crates/leaf/probe/live.sh
echo "run crates/leaf/probe/live.sh" >docs/probe.yaml
commit_quietly probe-yaml
check "crate script named by another docs file" "scope full workspace (crates/leaf/probe/live.sh changes the whole workspace)" "" crates/leaf/probe/live.sh
git rm -q docs/probe.yaml
echo "run crates/leaf/probe/live.sh" >crates/user/probe/notes.md
commit_quietly probe-package
check "crate script named by another package" "scope full workspace (crates/leaf/probe/live.sh changes the whole workspace)" "" crates/leaf/probe/live.sh
echo 'fn d() -> std::path::PathBuf { std::path::Path::new("../..").join("docs").join(NAME) }' >crates/user/tests/pieces.rs
commit_quietly pieces
check "docs file read by pieces" "scope 1 packages: user" "" docs/x.md
mkdir -p "$SCRATCH/gitwrap"
REAL_GIT=$(command -v git)
printf '#!/bin/sh\ncase " $* " in *" grep -l "*) exit 2 ;; esac\nexec %s "$@"\n' "$REAL_GIT" >"$SCRATCH/gitwrap/git"
chmod +x "$SCRATCH/gitwrap/git"
echo "# line" >>deploy/compose/config/clickhouse-schema.sql
git add -A
PATH="$SCRATCH/gitwrap:$PATH" bash .githooks/pre-commit >"$SCRATCH/out" 2>&1 || true
grep -qF "scope full workspace (deploy/compose/config/clickhouse-schema.sql: git grep failed" "$SCRATCH/out" || { echo "FAIL: git grep error"; cat "$SCRATCH/out"; FAILS=$((FAILS + 1)); }
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m grep-error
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
cp "$SCRATCH/new.json" "$STUB_METADATA"
cp "$SCRATCH/new.json" "$STUB_METADATA_BASE"
export STUB_TREE="$SCRATCH/tree.txt"
export STUB_TREE_BASE="$SCRATCH/tree-base.txt"
printf 'base v0.0.0 (/x/base)\nuser v0.0.0 (/x/user) \noutside v1.0.0 default,std\n' >"$STUB_TREE_BASE"
cp "$STUB_TREE_BASE" "$STUB_TREE"
mkdir -p tools/custom_lint tools/coverage_gate crates/zz crates/ebpf-probes/ebpf
check "manifest of a leaf" "scope 1 packages: leaf" "" crates/leaf/Cargo.toml
expect_no_log "manifest of a leaf" '-p (base|user)'
check "manifest of a leaf, lock fixed" "scope 1 packages: leaf" "" crates/leaf/Cargo.toml
check "root manifest again" "scope full workspace (Cargo.toml changes the whole workspace)" "" Cargo.toml
check "kernel manifest" "scope full workspace (crates/ebpf-probes/ebpf/Cargo.toml changes the whole workspace)" "" crates/ebpf-probes/ebpf/Cargo.toml
check "custom_lint manifest" "scope full workspace (tools/custom_lint/Cargo.toml changes the whole workspace)" "" tools/custom_lint/Cargo.toml
check "coverage_gate manifest" "scope full workspace (tools/coverage_gate/Cargo.toml changes the whole workspace)" "" tools/coverage_gate/Cargo.toml
check "manifest of a non-member" "scope full workspace (crates/zz/Cargo.toml: not a workspace member)" "" crates/zz/Cargo.toml
printf 'base v0.0.0 (/y/base)\nuser v0.0.0 (/y/user) (*)\noutside v1.0.0 default,std,extra\n' >"$STUB_TREE"
check "manifest enabling a feature of a shared crate" "scope 3 packages: base leaf user" "" crates/leaf/Cargo.toml
expect_log "feature guard clippy" '^cargo clippy --offline -p base -p leaf -p user --all-targets'
cp "$STUB_TREE_BASE" "$STUB_TREE"
printf '[package]\nname = "leaf"\n[workspace]\n' >crates/leaf/Cargo.toml
check "manifest declaring a workspace" "scope full workspace (crates/leaf/Cargo.toml: declares its own workspace)" "" crates/leaf/Cargo.toml
printf '[package]\nname = "leaf"\nworkspace = "../.."\n' >crates/leaf/Cargo.toml
check "manifest pointing at another workspace" "scope full workspace (crates/leaf/Cargo.toml: declares its own workspace)" "" crates/leaf/Cargo.toml
printf '[package]\nname = "leaf"\n[lints]\nworkspace = true\n' >crates/leaf/Cargo.toml
check "manifest inheriting workspace lints" "scope 1 packages: leaf" "" crates/leaf/Cargo.toml
STUB_TREE_FAIL_BASE=1 check "cargo tree failing on the base" "scope full workspace (crates/leaf/Cargo.toml: cargo tree failed on the base tree)" "" crates/leaf/Cargo.toml
STUB_TREE_FAIL=1 check "cargo tree failing on the new tree" "scope full workspace (crates/leaf/Cargo.toml: cargo tree failed on the new tree)" "" crates/leaf/Cargo.toml
: >"$STUB_TREE"
check "cargo tree empty" "scope full workspace (crates/leaf/Cargo.toml: cargo tree failed on the new tree)" "" crates/leaf/Cargo.toml
cp "$STUB_TREE_BASE" "$STUB_TREE"
git rm -q crates/leaf/Cargo.toml
check "deleted member manifest" "scope full workspace (crates/leaf/Cargo.toml: the manifest is deleted)" ""
echo "[package]" >crates/leaf/Cargo.toml
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m restore

cat >"$SCRATCH/ext.jq" <<J
.packages += [
  {"id": "mid 1.0.0", "name": "mid", "version": "1.0.0", "manifest_path": "/elsewhere/mid/Cargo.toml"},
  {"id": "deep 1.0.0", "name": "deep", "version": "1.0.0", "manifest_path": "/elsewhere/deep/Cargo.toml"},
  {"id": "custom_lint 0.0.0", "name": "custom_lint", "manifest_path": "$R/tools/custom_lint/Cargo.toml"},
  {"id": "agent-channel 0.0.0", "name": "agent-channel", "manifest_path": "$R/crates/agent-channel/Cargo.toml"},
  {"id": "consumer 0.0.0", "name": "consumer", "manifest_path": "$R/crates/consumer/Cargo.toml"}
]
| .workspace_members += ["custom_lint 0.0.0", "agent-channel 0.0.0", "consumer 0.0.0"]
| .resolve.nodes |= map(if .id == "leaf 0.0.0" then .deps = [{"pkg": "mid 1.0.0"}] else . end)
| .resolve.nodes += [{"id": "mid 1.0.0", "deps": [{"pkg": "deep 1.0.0"}]}, {"id": "deep 1.0.0", "deps": []}, {"id": "custom_lint 0.0.0", "deps": []}, {"id": "agent-channel 0.0.0", "deps": []}, {"id": "consumer 0.0.0", "deps": [{"pkg": "custom_lint 0.0.0"}, {"pkg": "agent-channel 0.0.0"}]}]
J
jq -f "$SCRATCH/ext.jq" "$SCRATCH/new.json" >"$STUB_METADATA"
cp "$STUB_METADATA" "$STUB_METADATA_BASE"
printf 'deep v1.0.0 a\n' >"$STUB_TREE_BASE"
printf 'deep v1.0.0 a,b\n' >"$STUB_TREE"
check "manifest of a user, changed crate reached through a registry crate" "scope 4 packages: leaf user custom_lint agent-channel" "" crates/user/Cargo.toml
expect_no_log "readers without their dependants" "-p consumer"
check "manifest readers are in scope" "custom_lint agent-channel" "" crates/user/Cargo.toml

pin_offenders() {
  local repo=$1 file dir name
  git -C "$repo" grep -l -E 'args\(\["(metadata|tree)"' -- 'crates/*.rs' 'tools/*.rs' | while IFS= read -r file; do
    dir=$(cut -d/ -f1-2 <<<"$file")
    name=$(sed -n 's/^name = "\(.*\)"/\1/p' "$repo/$dir/Cargo.toml" | head -1)
    [ "$name" = coverage_gate ] || grep -qE "^MANIFEST_READERS=\(.*\b$name\b.*\)" "$repo/.githooks/pre-commit" || echo "$file ($name)"
  done
}
OFFENDERS=$(pin_offenders "$HERE")
if [ -n "$OFFENDERS" ]; then echo "FAIL: a test runs cargo metadata or tree outside MANIFEST_READERS: $OFFENDERS"; FAILS=$((FAILS + 1)); fi
PINREPO="$SCRATCH/pinrepo"
mkdir -p "$PINREPO/crates/zz/tests" "$PINREPO/.githooks"
cp "${HOOK_UNDER_TEST:-$HERE/.githooks/pre-commit}" "$PINREPO/.githooks/pre-commit"
printf '[package]\nname = "zz"\n' >"$PINREPO/crates/zz/Cargo.toml"
printf 'fn t() { Command::new("cargo").args(["metadata"]); }\n' >"$PINREPO/crates/zz/tests/x.rs"
git -C "$PINREPO" init -q
git -C "$PINREPO" add -A
if [ -z "$(pin_offenders "$PINREPO")" ]; then echo "FAIL: the MANIFEST_READERS pin accepted a scratch test outside the list"; FAILS=$((FAILS + 1)); fi
exit "$FAILS"
