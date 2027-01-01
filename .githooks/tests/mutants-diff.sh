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
unset CARGO_TARGET_DIR TEST_TIMEOUT_SECONDS JOBS STUB_LEFTOVERS STUB_HANG RUSTC_WRAPPER STUB_SCENE STUB_NO_PAUSE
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
if [[ -n "${STUB_SCENE:-}" ]]; then
    source "$STUB_SCENE"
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
# The pause between two looks: in a scene it lasts until the scene asks for a look, with STUB_NO_PAUSE it ends at once.
cat >"$HOME/.cargo/bin/sleep" <<'S'
#!/usr/bin/env bash
if [[ "$1" = 30 ]]; then
    echo pause >>"$STUB_LOG.pauses"
    [[ -z "${STUB_NO_PAUSE:-}" ]] || exit 0
    if [[ -n "${STUB_SCENE:-}" ]]; then
        mine=$(wc -l <"$STUB_LOG.pauses")
        for ((i = 0; i < 3000; i++)); do
            [[ "$(wc -l <"$STUB_LOG.asked")" -lt "$mine" ]] || exit 0
            /usr/bin/sleep 0.02
        done
    fi
fi
exec /usr/bin/sleep "$@"
S
chmod +x "$HOME/.cargo/bin/sleep"
cat >"$SCRATCH/scene-tools" <<'S'
# A group of its own for each background job, as cargo-mutants gives each cargo.
set -m
WAIT_STEPS=1500
wait_for() {
    local i
    for ((i = 0; i < WAIT_STEPS; i++)); do
        ! "$@" || return 0
        /usr/bin/sleep 0.02
    done
    echo "guard: $*" >>"$STUB_LOG"
    exit 99
}
logged() { grep -q -- "$1" "$STUB_LOG"; }
pid_of() { sed -n "s/^left=$1 //p" "$STUB_LOG"; }
lives() { [[ -r /proc/$1/stat ]] && [[ "$(sed 's/.*) //' "/proc/$1/stat")" != Z* ]]; }
gone() { ! lives "$1"; }
[[ -p "$STUB_LOG.wait" ]] || mkfifo "$STUB_LOG.wait"
# Exactly one look: the script is in its next pause when this returns. Builtins only: a child of this stub would pass for a running cargo.
look() {
    local i asked pauses
    echo asked >>"$STUB_LOG.asked"
    mapfile -t asked <"$STUB_LOG.asked"
    for ((i = 0; i < WAIT_STEPS; i++)); do
        mapfile -t pauses <"$STUB_LOG.pauses"
        [[ ${#pauses[@]} -le ${#asked[@]} ]] || return 0
        read -rt 0.02 <>"$STUB_LOG.wait" || true
    done
    echo "guard: look ${#asked[@]}" >>"$STUB_LOG"
    exit 99
}
# Leaves a process that ignores TERM; "detach" also ends its parent at once.
leave() {
    local name=$1
    shift
    env --ignore-signal=TERM "$@" &
    echo "$!" >>"$STARTED"
    echo "left=$name $!" >>"$STUB_LOG"
}
detach() { (leave "$@"); }
# Starts a cargo, a direct child of cargo-mutants, whose test runs the given function.
cargo_runs() {
    (
        set +m
        "$@"
        echo "cargo-ready=$BASHPID" >>"$STUB_LOG"
        exec /usr/bin/sleep 300
    ) &
    CARGO=$!
    echo "$CARGO" >>"$STARTED"
    wait_for logged "^cargo-ready=$CARGO\$"
}
ends() {
    kill -KILL "$1"
    wait_for gone "$1"
}
# Like says, once each named process has ended or a guard of 5 s has passed: SIGKILL takes effect after the look.
says_ended() {
    local name i
    for name in "${@:2}"; do
        for ((i = 0; i < 250; i++)); do
            lives "$(pid_of "$name")" || break
            /usr/bin/sleep 0.02
        done
    done
    says "$@"
}
says() {
    local name state
    for name in "${@:2}"; do
        state=gone
        ! lives "$(pid_of "$name")" || state=alive
        echo "state=$1 $name $state" >>"$STUB_LOG"
    done
}
S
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
  : >"$STUB_LOG.pauses"
  : >"$STUB_LOG.asked"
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

# expect <scene> <when> <state> <name ...>: what the scene saw at that moment.
expect() {
  local name
  for name in "${@:4}"; do
    grep -qx "state=$2 $name $3" "$STUB_LOG" || fail "$1: $name is not $3 at $2"
  done
}
# scene <name> <processes ended> [setting ...]: the scene on stdin plays cargo-mutants and the cargos it starts.
scene() {
  local pid
  {
    echo "source '$SCRATCH/scene-tools'"
    cat
  } >"$SCRATCH/scene"
  run HEAD~1 STUB_CAUGHT=1 "STUB_SCENE=$SCRATCH/scene" "${@:3}"
  [[ $STATUS -eq 0 ]] || fail "$1: exit $STATUS, expected 0"
  [[ "$(summary)" = "mutants-diff: 1 mutants tested (1 caught, 0 missed, 0 timed out, 0 unviable)" ]] || fail "$1: the verdict changed"
  for pid in $(sed -n 's/^left=.* //p' "$STUB_LOG"); do
    ! alive "$pid" || fail "$1: process $pid is still alive"
  done
  [[ "$(last_line)" = "mutants-diff: ended $2 leftover process(es)" ]] || fail "$1: wrong last line"
  alive "$ORPHAN_BYSTANDER" || fail "$1: an orphan started before the series, in the same session, was ended"
}
(
  sleep 300 &
  echo "$!" >"$SCRATCH/orphan"
)
ORPHAN_BYSTANDER=$(cat "$SCRATCH/orphan")
echo "$ORPHAN_BYSTANDER" >>"$STARTED"

# "older" runs all along (JOBS=2), so only the group of the finished cargo tells what that one left.
scene "finished group" 6 <<'S'
family() {
    trap '' TERM
    leave family-child setsid sleep 300
    wait
}
test_of_first() {
    leave survivor sleep 300
    detach detached sleep 300
    detach server setsid sleep 300
    family &
    echo "$!" >>"$STARTED"
    echo "left=family $!" >>"$STUB_LOG"
}
cargo_runs detach older-detached sleep 300
older=$CARGO
cargo_runs test_of_first
wait_for logged "^left=family-child "
look
look
look
says while-running survivor detached server family family-child older-detached
ends "$CARGO"
look
says first-look survivor family family-child
look
says_ended second-look survivor detached family family-child
says second-look server older-detached
look
says last-look server older-detached
ends "$older"
S
expect "finished group" while-running alive survivor detached server family family-child older-detached
expect "finished group" first-look alive survivor family family-child
expect "finished group" second-look gone survivor detached family family-child
expect "finished group" second-look alive server older-detached
expect "finished group" last-look alive server older-detached

# A cargo that started and ended between two looks: its leftover is ended once every running cargo is younger.
scene "unseen cargo" 2 <<'S'
cargo_runs true
older=$CARGO
cargo_runs leave survivor sleep 300
ends "$CARGO"
/usr/bin/sleep 0.05
cargo_runs detach detached sleep 300
look
look
look
says older-runs survivor detached
ends "$older"
look
look
says_ended older-ended survivor
says older-ended detached
ends "$CARGO"
S
expect "unseen cargo" older-runs alive survivor detached
expect "unseen cargo" older-ended gone survivor
expect "unseen cargo" older-ended alive detached

# Between two mutants no cargo runs, so none can own an orphan; a server the series started is spared by its own session alone.
scene "no cargo" 2 <<'S'
test_of_first() {
    leave survivor sleep 300
    detach server setsid sleep 300
}
cargo_runs test_of_first
ends "$CARGO"
look
says first-look survivor
look
says_ended second-look survivor
look
says third-look server
S
expect "no cargo" first-look alive survivor
expect "no cargo" second-look gone survivor
expect "no cargo" third-look alive server

# Between two looks an orphan ends and its pid goes to another process, which has then been seen only once.
cat >"$SCRATCH/with-pid.pl" <<'S'
use strict;
use warnings;
my ($pid, @command) = @ARGV;
my $wanted = pack('l', $pid);
my $arguments = pack('Q10', 0, 0, 0, 0, 17, 0, 0, 0, unpack('Q', pack('P', $wanted)), 1);
my $clone3 = 435;
my $made = syscall($clone3, $arguments, length $arguments);
die "clone3: $!" if $made < 0;
exec @command if $made == 0;
S
scene "reused pid" 1 "WITH_PID=$SCRATCH/with-pid.pl" <<'S'
cargo_runs detach first sleep 300
look
reused=$(pid_of first)
ends "$CARGO"
ends "$reused"
wait_for test ! -e "/proc/$reused"
perl "$WITH_PID" "$reused" sleep 300
echo "left=second $reused" >>"$STUB_LOG"
says before-look second
look
says first-look second
look
says_ended second-look second
S
expect "reused pid" before-look alive second
expect "reused pid" first-look alive second
expect "reused pid" second-look gone second

# Past the last look the series goes on, the script says so once, and what is left is ended with the series. Played on a copy with 3 looks.
[[ "$(grep -cx 'readonly LOOKS=2880' "$SCRIPT")" -eq 1 ]] || fail "last look: the cap is not 2880 looks"
sed 's/^readonly LOOKS=.*/readonly LOOKS=3/' "$SCRIPT" >"$SCRATCH/three-looks"
chmod +x "$SCRATCH/three-looks"
WHOLE="$SCRIPT"
SCRIPT="$SCRATCH/three-looks"
scene "last look" 1 STUB_NO_PAUSE=1 "STUB_OUT=$SCRATCH/out" <<'S'
unwatched() { grep -q "goes on unwatched" "$STUB_OUT"; }
detach server setsid sleep 300
wait_for unwatched
says unwatched server
S
SCRIPT="$WHOLE"
expect "last look" unwatched alive server
[[ "$(wc -l <"$STUB_LOG.pauses")" -eq 3 ]] || fail "last look: $(wc -l <"$STUB_LOG.pauses") looks, expected 3"
[[ "$(grep -c "3 looks done: the series goes on unwatched" "$SCRATCH/out")" -eq 1 ]] || fail "last look: not said once"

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
