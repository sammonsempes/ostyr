#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
HOOK_SOURCE="${HOOK_UNDER_TEST:-$HERE/.githooks/pre-commit}"
mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
SCRATCH=$(mktemp -d -p "${CARGO_TARGET_DIR:-$PWD/target}")
mkdir -p "$SCRATCH/tmp"
export TMPDIR="$SCRATCH/tmp"
unset CARGO_TARGET_DIR
trap 'rm -rf "$SCRATCH"' EXIT
export HOME="$SCRATCH/home"
mkdir -p "$HOME" "$SCRATCH/bin"
for tool in cargo custom_lint; do
  printf '#!/usr/bin/env bash\n[[ " $* " != *" kernel-declared "* ]] || echo absent\nexit 0\n' >"$SCRATCH/bin/$tool"
  chmod +x "$SCRATCH/bin/$tool"
done
export PATH="$SCRATCH/bin:$PATH"
export CUSTOM_LINT="$SCRATCH/bin/custom_lint"
export COVERAGE_GATE="$SCRATCH/bin/custom_lint"
export COVERAGE_EXPORT="$SCRATCH/cov.json"
R="$SCRATCH/repo"
OLD="crates/a/migrations/a_0001.sql"
mkdir -p "$R/.githooks" "$R/crates/a/migrations"
cp "$HOOK_SOURCE" "$R/.githooks/pre-commit"
cd "$R"
git init -q
echo "create table a (id int);" >"$OLD"
QUOTED="crates/a/migrations/$(printf '\303\251')_0001.sql"
TABBED="crates/a/migrations/$(printf 'x\ty\"z\\w')_0001.sql"
echo "create table q (id int);" >"$QUOTED"
echo "create table t (id int);" >"$TABBED"
echo base >README
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m base
FAILS=0

check() {
  git add -A
  verdict "$@"
}

verdict() {
  local label=$1 expect=$2 needle=$3 got=accepted
  if ! git -c core.hooksPath=.githooks -c user.name=t -c user.email=t@example.com commit -q -m "$label" >"$SCRATCH/out" 2>&1; then got=refused; fi
  if [ "$got" = refused ] && ! grep -qF -- "$needle" "$SCRATCH/out"; then got=refused-for-another-reason; fi
  if [ "$got" = accepted ] && ! grep -qF -- "$needle" "$SCRATCH/out"; then got=accepted-without-message; fi
  if [ "$got" != "$expect" ]; then
    echo "FAIL: $label expected $expect got $got"
    cat "$SCRATCH/out"
    FAILS=$((FAILS + 1))
  fi
  git reset -q --hard
}

echo "one" >>README
check "absent public/main warns and passes" accepted "WARNING refs/remotes/public/main is absent"
git update-ref refs/remotes/public/main HEAD
echo "two" >>README
check "unchanged published migration passes" accepted "pre-commit"
echo "create table b (id int);" >crates/a/migrations/a_0002.sql
check "new migration passes" accepted "pre-commit"
echo "alter table a add column x int;" >>"$OLD"
check "edited published migration is refused by name" refused "$OLD is a published migration"
echo "alter table q add column x int;" >>"$QUOTED"
check "edited published migration with a non-ASCII name is refused by name" refused "$QUOTED is a published migration"
echo "alter table t add column x int;" >>"$TABBED"
check "edited published migration with a tab quote and backslash name is refused" refused "is a published migration"
rm "$OLD"
check "deleted published migration is refused by name" refused "$OLD is a published migration"
echo "alter table a add column x int;" >>"$OLD"
git add -A
git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m edited
echo "three" >>README
check "an edit committed earlier is still refused" refused "$OLD is a published migration"
git branch public/main HEAD
git tag public/main HEAD
git reset -q --hard HEAD~1
echo "alter table a add column x int;" >>"$OLD"
check "a branch and a tag named public/main do not shadow the remote ref" refused "$OLD is a published migration"
staged() {
  local label=$1 got=accepted
  if ! git -c core.hooksPath=.githooks -c user.name=t -c user.email=t@example.com commit -q -m "$label" >"$SCRATCH/out" 2>&1; then got=refused; fi
  if [ "$got" != refused ] || ! grep -qF -- "$OLD is a published migration" "$SCRATCH/out"; then
    echo "FAIL: $label expected refused by name got $got"
    cat "$SCRATCH/out"
    FAILS=$((FAILS + 1))
  fi
  git reset -q --hard
}
git reset -q --hard
echo "six" >>README
echo "alter table a add column x int;" >>"$OLD"
git add -A
git show "HEAD:$OLD" >"$OLD"
staged "a staged edit with the working-tree file restored is refused"
echo "seven" >>README
git add -A
echo "alter table a add column x int;" >>"$OLD"
staged "an unstaged working-tree edit with the index unchanged is refused"
REAL_GIT=$(command -v git)
REAL_CAT=$(command -v cat)
export REAL_GIT REAL_CAT
mkdir -p "$SCRATCH/gitwrap"
cat >"$SCRATCH/gitwrap/git" <<'WRAP'
#!/usr/bin/env bash
[[ " $* " == *" ${FAILING:-ls-tree} "* ]] || exec "$REAL_GIT" "$@"
[ -z "${PARTIAL:-}" ] || printf '%s\0' "$PARTIAL"
exit "${STATUS:-1}"
WRAP
cat >"$SCRATCH/gitwrap/cat" <<'WRAP'
#!/usr/bin/env bash
[ "${FAILING:-}" = cat ] && [[ " $* " == *"MERGE_HEAD "* ]] && exit 1
exec "$REAL_CAT" "$@"
WRAP
chmod +x "$SCRATCH/gitwrap/git" "$SCRATCH/gitwrap/cat"
echo "five" >>README
direct() {
  local label=$1 needle=${2:-cannot list}
  git add -A
  if PATH="$SCRATCH/gitwrap:$PATH" bash .githooks/pre-commit >"$SCRATCH/out" 2>&1 || ! grep -qF -- "$needle" "$SCRATCH/out"; then
    echo "FAIL: $label"
    cat "$SCRATCH/out"
    FAILS=$((FAILS + 1))
  fi
  git reset -q --hard
}
PARTIAL="$OLD" direct "a listing that fails after part of its output is refused"
PARTIAL="" direct "a listing that fails with no output is refused"
plain_commit() {
  git add -A
  git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com commit -q -m "$1"
}

plain_merge() {
  git -c core.hooksPath=/dev/null -c user.name=t -c user.email=t@example.com merge -q "$@" >/dev/null 2>&1
}

start() {
  git checkout -q -f -B "case" "$1"
  git clean -q -f -d
  echo "$RANDOM$RANDOM" >>README
}

NEW="crates/a/migrations/a_0009.sql"
ODD="crates/a/migrations/$(printf 'n\t"\303\251')_0009.sql"
STAR="crates/a/migrations/s*_0009.sql"
YET="is a published migration not in this branch yet"
REFUSED="is a published migration and differs"
git branch older
git checkout -q -b publish
for name in "$NEW" "$ODD" "$STAR"; do echo "create table n (id int);" >"$name"; done
plain_commit publish
git update-ref refs/remotes/public/main publish
git checkout -q -b neighbour older
echo neighbour >neighbour
plain_commit neighbour

for name in "$NEW" "$ODD" "$STAR"; do
  start older
  check "an older branch without the migration is accepted and names it" accepted "$name $YET"
  start publish
  rm "$name"
  check "a staged deletion is refused" refused "$name $REFUSED"
  start publish
  rm "$name"
  plain_commit deleted
  echo later >>README
  check "a deletion by an earlier commit of the branch is refused" refused "$name $REFUSED"
  start older
  echo "create table own (id int);" >"$name"
  check "the branch's own file of that name is refused" refused "$name $REFUSED"
done
start older
echo "create table n (id int);" >"$NEW"
check "the branch's own file with the same bytes is accepted" accepted "$ODD $YET"
if grep -qF -- "$NEW" "$SCRATCH/out"; then
  echo "FAIL: a file with the published bytes is named"
  FAILS=$((FAILS + 1))
fi
start publish
git add README
rm "$NEW"
verdict "a deletion in the working tree only is refused" refused "$NEW $REFUSED"
start publish
git add README
git rm -q --cached "$NEW"
verdict "a deletion in the index only is refused" refused "$NEW $REFUSED"
start older
git add README
echo "create table n (id int);" >"$NEW"
verdict "a file in the working tree only is refused" refused "$NEW $REFUSED"
start older
ln -s nowhere "$NEW"
git add README
verdict "a dangling link in the working tree only is refused" refused "$NEW $REFUSED"
start older
echo "create table n (id int);" >"$NEW"
git add -A
rm "$NEW"
verdict "a file in the index only is refused" refused "$NEW $REFUSED"
start older
mkdir "$NEW"
echo "select 1;" >"$NEW/x"
git add -A
rm -r "$NEW"
verdict "a directory of that name in the index only is refused" refused "$NEW $REFUSED"
start older
echo "create table own (id int);" >"$NEW"
plain_commit added
rm "$NEW"
plain_commit removed
echo later >>README
check "a file added then deleted in the branch is refused" refused "$NEW $REFUSED"
start older
echo "create table own (id int);" >"$NEW"
plain_commit added
rm "$NEW"
plain_commit removed
git branch -f side
git checkout -q -f neighbour
git checkout -q -B "case"
plain_merge --no-ff -m merged -X ours side
echo later >>README
check "a file added then deleted in a merged side branch is refused" refused "$NEW $REFUSED"
start older
echo "create table own (id int);" >"crates/a/migrations/sx_0009.sql"
check "a neighbour that the star would match does not count as history" accepted "$STAR $YET"
echo later >>README
check "a committed neighbour that the star would match does not count as history" accepted "$STAR $YET"
start publish
rm "$NEW"
git add -A
GIT_LITERAL_PATHSPECS=1 verdict "a deletion under GIT_LITERAL_PATHSPECS is refused" refused "$NEW $REFUSED"

git checkout -q -f -B "case" neighbour
plain_merge --no-commit --no-ff publish
git rm -q -f "$NEW"
[ "$(wc -l <.git/MERGE_HEAD)" = 1 ]
check "a merge under way that drops the file of the other side is refused" refused "$NEW $REFUSED"
git checkout -q -f -B second older
echo second >second
plain_commit second
git checkout -q -f -B "case" neighbour
plain_merge --no-commit --no-ff second publish
git rm -q -f "$NEW"
[ "$(wc -l <.git/MERGE_HEAD)" = 2 ]
check "a merge of two branches that drops the file of the last one is refused" refused "$NEW $REFUSED"
for failing in --git-path cat; do
  git checkout -q -f -B "case" neighbour
  plain_merge --no-commit --no-ff publish
  git rm -q -f "$NEW"
  [ -s .git/MERGE_HEAD ]
  FAILING=$failing direct "a merge that drops the file while $failing fails is refused" "cannot read the history of $NEW"
done
git checkout -q -f -B evil neighbour
plain_merge --no-commit --no-ff second
echo "create table own (id int);" >"$NEW"
plain_commit evil
[ "$(git rev-list --count --no-walk --merges evil)" = 1 ]
git checkout -q -f -B "case" second
echo ours >ours
plain_commit ours
plain_merge --no-ff -s ours -m dropped evil
echo later >>README
check "a file added by a merge commit and dropped by an ours merge is refused" refused "$NEW $REFUSED"
git worktree add -q "$R/linked" -b linked neighbour
cd "$R/linked"
plain_merge --no-commit --no-ff publish
git rm -q -f "$NEW"
cp "$HOOK_SOURCE" "$SCRATCH/linked-hook"
if bash "$SCRATCH/linked-hook" >"$SCRATCH/out" 2>&1 || ! grep -qF -- "$NEW $REFUSED" "$SCRATCH/out"; then
  echo "FAIL: a merge under way in a linked worktree that drops the file is refused"
  cat "$SCRATCH/out"
  FAILS=$((FAILS + 1))
fi
cd "$R"
git worktree remove --force "$R/linked"

start older
FAILING=rev-list direct "a history that cannot be read is refused" "cannot read the history of $NEW"
for status in 128 137; do
  start publish
  rm "$NEW"
  FAILING="-q --verify HEAD" STATUS=$status direct "a deletion while HEAD cannot be read (status $status) is refused" "cannot read the history of $NEW"
done
start publish
rm "$NEW"
git add -A
git rm -r -q --cached .githooks
cp .git/refs/heads/case "$SCRATCH/case-ref"
echo junk >.git/refs/heads/case
if bash .githooks/pre-commit >"$SCRATCH/out" 2>&1 || ! grep -qF -- "cannot read the history of $NEW" "$SCRATCH/out"; then
  echo "FAIL: a deletion on a branch whose ref is junk is refused"
  cat "$SCRATCH/out"
  FAILS=$((FAILS + 1))
fi
cp "$SCRATCH/case-ref" .git/refs/heads/case
git reset -q --hard
start older
FAILING=ls-files direct "an index that cannot be read is refused" "$NEW $REFUSED"
start older
FAILING=--is-shallow-repository direct "a history whose depth cannot be read is refused" "$NEW $REFUSED"
start publish
rm "$NEW"
plain_commit deleted
echo boundary >>README
plain_commit boundary
git rev-parse HEAD >.git/shallow
echo later >>README
check "a shallow history cannot show the migration was never there" refused "cannot read the history of $NEW"
rm .git/shallow
git checkout -q -f older
git checkout -q --orphan unborn
git rm -r -q --cached .githooks
verdict "a first commit without the migration is accepted" accepted "$NEW $YET"

git checkout -q -f older
git update-ref refs/remotes/public/main older
git worktree add -q "$SCRATCH/outside" -b outside
echo "four" >>"$SCRATCH/outside/README"
git -C "$SCRATCH/outside" add -A
if (cd "$SCRATCH/outside" && git -c core.hooksPath="$R/.githooks" -c user.name=t -c user.email=t@example.com commit -q -m outside >"$SCRATCH/out" 2>&1); then
  echo "FAIL: a worktree outside the main checkout was accepted"
  FAILS=$((FAILS + 1))
elif ! grep -qF "is outside the main checkout" "$SCRATCH/out"; then
  echo "FAIL: a worktree outside the main checkout was refused for another reason"
  cat "$SCRATCH/out"
  FAILS=$((FAILS + 1))
fi
exit "$FAILS"
