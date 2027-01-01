#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
HOOK="${HOOK_UNDER_TEST:-$HERE/.githooks/pre-commit}"
WRAPPER="$(dirname "$HOOK")/sccache-wrapper.sh"
GUARD_SECONDS=60
mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
SCRATCH=$(mktemp -d -p "${CARGO_TARGET_DIR:-$PWD/target}")
mkdir -p "$SCRATCH/tmp"
export TMPDIR="$SCRATCH/tmp"
unset CARGO_TARGET_DIR
trap 'rm -rf "$SCRATCH"' EXIT
export HOME="$SCRATCH/home"
mkdir -p "$HOME" "$SCRATCH/bin" "$SCRATCH/nobin"
cat >"$SCRATCH/bin/cargo" <<'S'
#!/usr/bin/env bash
[[ " $* " != *" kernel-declared "* ]] || echo absent
[[ " $* " != *" llvm-cov "* ]] || : >"$SCCACHE_AFTER_COV"
echo "cargo args=$*" >>"$STUB_ARGS"
echo "cargo wrapper=${RUSTC_WRAPPER:-none} dir=${SCCACHE_DIR:-none} size=${SCCACHE_CACHE_SIZE:-none} inc=${CARGO_INCREMENTAL} uds=${SCCACHE_SERVER_UDS:-none} debug=${CARGO_PROFILE_DEV_DEBUG:-none}" >>"$STUB_LOG"
S
cat >"$SCRATCH/bin/sccache" <<'S'
#!/usr/bin/env bash
if [ "${1:-}" != rustc ]; then echo "sccache $*" >>"$SCCACHE_LOG"; fi
if [ "${1:-}" = rustc ]; then
  echo "probe tmpdir=${TMPDIR:-none}" >>"$SCCACHE_PROBE_LOG"
  count=$(wc -l <"$SCCACHE_PROBE_LOG")
  read -ra modes <<<"${SCCACHE_PROBES:-}"
  mode=${modes[count - 1]:-}
  if [ -n "${SCCACHE_AFTER_COV_MODE:-}" ] && [ -e "$SCCACHE_AFTER_COV" ]; then mode=$SCCACHE_AFTER_COV_MODE; fi
  case "$mode" in
    hang) exec sleep 300 ;;
    temp)
      printf 'sccache: error: failed to execute compile\nsccache: caused by: one\nsccache: caused by: two\nsccache: caused by: Failed to create temp dir\n' >&2
      exit 2
      ;;
    boom)
      echo "sccache: error: boom" >&2
      exit 3
      ;;
  esac
fi
exit 0
S
cat >"$SCRATCH/bin/ss" <<'S'
#!/usr/bin/env bash
echo "ss $*" >>"$SS_LOG"
case "${STUB_SS:-}" in
  fail) exit 1 ;;
  empty) exit 0 ;;
esac
printf 'u_str LISTEN 0 4096 %s 38 * 0 users:(("sccache",pid=4242,fd=11),("sccache",pid=4343,fd=3))\n' "${!#}"
S
cat >"$SCRATCH/bin/timeout" <<'S'
#!/usr/bin/env bash
echo "timeout $1 $2 $3 $4" >>"$TIMEOUT_LOG"
if [ -n "${STUB_TIMEOUT_STATUS:-}" ]; then exit "$STUB_TIMEOUT_STATUS"; fi
exec /usr/bin/timeout "$@"
S
cat >"$SCRATCH/bin/date" <<'S'
#!/usr/bin/env bash
if [ "$*" != +%s ] || [ -z "${STUB_CLOCK_STEP:-}" ]; then exec /usr/bin/date "$@"; fi
now=$(($(cat "$STUB_CLOCK" 2>/dev/null || echo 1000) + STUB_CLOCK_STEP))
echo "$now" >"$STUB_CLOCK"
echo "$now"
S
chmod +x "$SCRATCH/bin/"*
cp "$SCRATCH/bin/cargo" "$SCRATCH/nobin/"
for tool in bash env git dirname mkdir rm cksum cut realpath flock find; do
  ln -s "$(command -v "$tool")" "$SCRATCH/nobin/$tool"
done
export STUB_LOG="$SCRATCH/log"
export SCCACHE_LOG="$SCRATCH/sccache-log"
export SCCACHE_PROBE_LOG="$SCRATCH/probe-log"
export SCCACHE_AFTER_COV="$SCRATCH/after-cov"
export STUB_ARGS="$SCRATCH/args-log"
export SS_LOG="$SCRATCH/ss-log"
export TIMEOUT_LOG="$SCRATCH/timeout-log"
export STUB_CLOCK="$SCRATCH/clock"
unset SCCACHE_DIR SCCACHE_SERVER_UDS SCCACHE_CACHE_SIZE SCCACHE_PROBE_DEADLINE CARGO_PROFILE_DEV_DEBUG RUSTC_WRAPPER
export SCCACHE_PROBE_PAUSE=0
export COVERAGE_EXPORT="$SCRATCH/cov.json"
R="$SCRATCH/repo"
mkdir -p "$R"
cd "$R"
git init -q
echo x >f.rs
git add -A
FAILS=0

hook_failed() {
  echo "FAIL: the hook exits $? (line ${BASH_LINENO[0]}), expected 0"
  FAILS=$((FAILS + 1))
}

: >"$STUB_LOG"
/usr/bin/timeout "$GUARD_SECONDS" env PATH="$SCRATCH/bin:/usr/bin:/bin" "$HOOK" >/dev/null 2>&1 || hook_failed
if grep -qv "wrapper=$WRAPPER dir=$HOME/.cache/sccache-v022 size=200G inc=0 uds=/tmp/sccache-v022-$(id -u).sock debug=0" "$STUB_LOG"; then
  echo "FAIL: wrapper missing with sccache present"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi

: >"$STUB_LOG"
/usr/bin/timeout "$GUARD_SECONDS" env PATH="$SCRATCH/nobin" "$HOOK" >/dev/null 2>&1 || hook_failed
if grep -qv "wrapper=none dir=none size=none inc=0 uds=none debug=0" "$STUB_LOG"; then
  echo "FAIL: wrapper set without sccache"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi
: >"$STUB_LOG"
/usr/bin/timeout "$GUARD_SECONDS" env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_SERVER_UDS=/run/custom.sock "$HOOK" >/dev/null 2>&1 || hook_failed
if grep -qv "uds=/run/custom.sock" "$STUB_LOG"; then
  echo "FAIL: existing SCCACHE_SERVER_UDS not kept"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi

: >"$STUB_LOG"
/usr/bin/timeout "$GUARD_SECONDS" env PATH="$SCRATCH/bin:/usr/bin:/bin" CARGO_PROFILE_DEV_DEBUG=line-tables-only "$HOOK" >/dev/null 2>&1 || hook_failed
if [ ! -s "$STUB_LOG" ] || grep -qv "debug=line-tables-only" "$STUB_LOG"; then
  echo "FAIL: an exported CARGO_PROFILE_DEV_DEBUG is not kept"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi

reset_stub_state() {
  : >"$STUB_LOG"
  : >"$SCCACHE_LOG"
  : >"$SCCACHE_PROBE_LOG"
  : >"$STUB_ARGS"
  : >"$SS_LOG"
  : >"$TIMEOUT_LOG"
  rm -f "$SCCACHE_AFTER_COV" "$STUB_CLOCK"
}

reset_stub_state
/usr/bin/timeout "$GUARD_SECONDS" env PATH="$SCRATCH/bin:/usr/bin:/bin" TMPDIR="$SCRATCH/runtmp" "$HOOK" >/dev/null 2>&1 || hook_failed
if [ -s "$SCCACHE_LOG" ]; then
  echo "FAIL: a healthy server was started again"
  cat "$SCCACHE_LOG"
  FAILS=$((FAILS + 1))
fi
if [ "$(cat "$SCCACHE_PROBE_LOG")" != "$(printf 'probe tmpdir=%s\nprobe tmpdir=%s' "$HOME/.cache/sccache-v022-tmp" "$HOME/.cache/sccache-v022-tmp")" ]; then
  echo "FAIL: probe not run before step 1 and again before step 6 under the stable TMPDIR"
  cat "$SCCACHE_PROBE_LOG"
  FAILS=$((FAILS + 1))
fi
if [ "$(stat -c %a "$HOME/.cache/sccache-v022-tmp")" != 700 ]; then
  echo "FAIL: stable sccache tmp not 0700"
  FAILS=$((FAILS + 1))
fi

reset_stub_state
/usr/bin/timeout "$GUARD_SECONDS" env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_PROBES=boom "$HOOK" >/dev/null 2>&1 || hook_failed
if [ -s "$SCCACHE_LOG" ] || [ "$(wc -l <"$SCCACHE_PROBE_LOG")" != 3 ] || [ ! -s "$STUB_LOG" ]; then
  echo "FAIL: one transient probe failure not retried without a restart"
  cat "$SCCACHE_PROBE_LOG"
  FAILS=$((FAILS + 1))
fi

reset_stub_state
if OUT=$(/usr/bin/timeout "$GUARD_SECONDS" env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_PROBES="boom boom" "$HOOK" 2>&1); then
  echo "FAIL: other probe failure not refused"
  FAILS=$((FAILS + 1))
fi
case "$OUT" in *"sccache probe compile failed: sccache: error: boom"*) ;; *)
  echo "FAIL: other probe failure not named"
  FAILS=$((FAILS + 1)) ;;
esac
if [ -s "$STUB_LOG" ] || [ -s "$SCCACHE_LOG" ]; then
  echo "FAIL: cargo or a server start after a repeated probe failure"
  FAILS=$((FAILS + 1))
fi
mkdir -p "$SCRATCH/copy"
cp "$HOOK" "$SCRATCH/copy/pre-commit"
: >"$STUB_LOG"
/usr/bin/timeout "$GUARD_SECONDS" env PATH="$SCRATCH/bin:/usr/bin:/bin" "$SCRATCH/copy/pre-commit" >/dev/null 2>&1 || hook_failed
if [ ! -s "$STUB_LOG" ] || grep -qv "wrapper=sccache dir=" "$STUB_LOG"; then
  echo "FAIL: a hook without the wrapper file next to it does not fall back to plain sccache"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi

mkdir -p "$SCRATCH/wrapbin"
cat >"$SCRATCH/wrapbin/sccache" <<'S'
#!/usr/bin/env bash
echo "args=$* target=${CARGO_TARGET_DIR:-unset} covtarget=${CARGO_LLVM_COV_TARGET_DIR:-unset} covbuild=${CARGO_LLVM_COV_BUILD_DIR:-unset} keep=${CARGO_PKG_NAME:-unset}"
S
chmod +x "$SCRATCH/wrapbin/sccache"
WRAPPED=$(env PATH="$SCRATCH/wrapbin:/usr/bin:/bin" CARGO_TARGET_DIR=/a CARGO_LLVM_COV_TARGET_DIR=/b CARGO_LLVM_COV_BUILD_DIR=/c CARGO_PKG_NAME=kept "$WRAPPER" rustc --crate-name x)
if [ "$WRAPPED" != "args=rustc --crate-name x target=unset covtarget=unset covbuild=unset keep=kept" ]; then
  echo "FAIL: the sccache wrapper must drop the three target directory variables and keep the rest: $WRAPPED"
  FAILS=$((FAILS + 1))
fi

fail() {
  echo "FAIL: $1"
  cat "$SCRATCH/out" "$STUB_LOG" "$SCCACHE_PROBE_LOG" "$SCCACHE_LOG"
  FAILS=$((FAILS + 1))
}

run_hook() {
  reset_stub_state
  STATUS=0
  /usr/bin/timeout "$GUARD_SECONDS" env "$@" PATH="$SCRATCH/bin:/usr/bin:/bin" "$HOOK" >"$SCRATCH/out" 2>&1 || STATUS=$?
}

SOCKET="/tmp/sccache-v022-$(id -u).sock"
NO_CACHE="this gate goes on without the compile cache"

# $1 name, $2 the exact line, $3 the number of probes; every cargo line after the line is without the wrapper.
left_the_cache() {
  [ "$STATUS" = 0 ] || fail "$1: exit $STATUS, expected 0"
  [ "$(grep -cxF -- "$2" "$SCRATCH/out")" = 1 ] || fail "$1: not said exactly once: $2"
  [ "$(grep -cF -- "$NO_CACHE" "$SCRATCH/out")" = 1 ] || fail "$1: more than one line about the cache"
  [ "$(wc -l <"$SCCACHE_PROBE_LOG")" = "$3" ] || fail "$1: expected $3 probes"
  [ ! -s "$SCCACHE_LOG" ] || fail "$1: a server was started, stopped or asked"
  grep -qF "all steps passed" "$SCRATCH/out" || fail "$1: the gate did not finish"
}

never_wrapped() {
  if [ ! -s "$STUB_LOG" ] || grep -qv '^cargo wrapper=none ' "$STUB_LOG"; then fail "$1: a cargo step still had the wrapper"; fi
}

wrapped_until_doc() {
  local doc
  doc=$(grep -n -- ' --doc ' "$STUB_ARGS" | cut -d: -f1)
  [ "$(sed -n "${doc:-1}p" "$STUB_LOG" | cut -d' ' -f2)" = wrapper=none ] || fail "$1: the doc step still had the wrapper"
  if [ "${doc:-1}" -le 1 ] || head -n "$((${doc:-1} - 1))" "$STUB_LOG" | grep -qvF "wrapper=$WRAPPER "; then fail "$1: a step before the loss had no wrapper"; fi
}

run_hook SCCACHE_PROBES=hang SCCACHE_PROBE_DEADLINE=1
left_the_cache "stuck server" "pre-commit: sccache server on $SOCKET (pid 4242,4343) gave no answer in 1 s: $NO_CACHE" 1
never_wrapped "stuck server"
[ "$(cat "$SS_LOG")" = "ss -xlpH src $SOCKET" ] || fail "stuck server: ss was not asked about the socket"

run_hook SCCACHE_PROBES=hang SCCACHE_PROBE_DEADLINE=1 SCCACHE_SERVER_UDS=/run/custom.sock
left_the_cache "stuck server, exported socket" "pre-commit: sccache server on /run/custom.sock (pid 4242,4343) gave no answer in 1 s: $NO_CACHE" 1

for ss_state in fail empty; do
  run_hook SCCACHE_PROBES=hang SCCACHE_PROBE_DEADLINE=1 "STUB_SS=$ss_state"
  left_the_cache "ss $ss_state" "pre-commit: sccache server on $SOCKET (pid unknown) gave no answer in 1 s: $NO_CACHE" 1
done

run_hook SCCACHE_AFTER_COV_MODE=hang SCCACHE_PROBE_DEADLINE=1
left_the_cache "stuck after llvm-cov" "pre-commit: sccache server on $SOCKET (pid 4242,4343) gave no answer in 1 s: $NO_CACHE" 2
wrapped_until_doc "stuck after llvm-cov"

git symbolic-ref HEAD refs/heads/work
run_hook GATE_LEVEL=light SCCACHE_PROBES="ok hang" SCCACHE_PROBE_DEADLINE=1
left_the_cache "stuck before the light tests" "pre-commit: sccache server on $SOCKET (pid 4242,4343) gave no answer in 1 s: $NO_CACHE" 2
grep -qF "wrapper=$WRAPPER " "$STUB_LOG" && [[ "$(tail -n 1 "$STUB_LOG")" = "cargo wrapper=none "* ]] || fail "stuck before the light tests: wrong steps without the wrapper"

run_hook STUB_CLOCK_STEP=10
[ "$STATUS" = 0 ] || fail "healthy server: exit $STATUS"
[ "$(sort -u "$TIMEOUT_LOG")" = "timeout --kill-after=5 120 sccache rustc" ] || fail "the default deadline is not --kill-after=5 120: $(cat "$TIMEOUT_LOG")"
! grep -qF "sccache probe took" "$SCRATCH/out" || fail "a probe of 10 s is reported as slow"
run_hook STUB_CLOCK_STEP=11
[ "$(grep -cxF "pre-commit: the sccache probe took 11 s" "$SCRATCH/out")" = 2 ] || fail "a probe of 11 s is not reported each time"

for refused in 0 -1 1s 99999; do
  run_hook "SCCACHE_PROBE_DEADLINE=$refused"
  [ "$STATUS" = 1 ] || fail "deadline '$refused': exit $STATUS, expected 1"
  grep -qxF "pre-commit: SCCACHE_PROBE_DEADLINE must be 1 to 9999 seconds (refused)" "$SCRATCH/out" || fail "deadline '$refused' is not refused by name"
  [ ! -s "$STUB_LOG" ] && [ ! -s "$SCCACHE_PROBE_LOG" ] || fail "deadline '$refused': something ran"
done
for accepted in :120 1:1 9999:9999; do
  run_hook "SCCACHE_PROBE_DEADLINE=${accepted%:*}"
  [ "$STATUS" = 0 ] || fail "deadline '${accepted%:*}': exit $STATUS, expected 0"
  [ "$(sort -u "$TIMEOUT_LOG")" = "timeout --kill-after=5 ${accepted#*:} sccache rustc" ] || fail "deadline '${accepted%:*}' does not give ${accepted#*:}"
done

run_hook SCCACHE_PROBES=temp
left_the_cache "temp directory lost" "pre-commit: sccache server on $SOCKET (pid 4242,4343) has lost its temp directory: $NO_CACHE" 1
never_wrapped "temp directory lost"
run_hook SCCACHE_AFTER_COV_MODE=temp
left_the_cache "temp directory lost after llvm-cov" "pre-commit: sccache server on $SOCKET (pid 4242,4343) has lost its temp directory: $NO_CACHE" 2
wrapped_until_doc "temp directory lost after llvm-cov"

run_hook SCCACHE_PROBES="boom hang" SCCACHE_PROBE_DEADLINE=1
left_the_cache "retry stuck" "pre-commit: sccache server on $SOCKET (pid 4242,4343) gave no answer in 1 s: $NO_CACHE" 2
never_wrapped "retry stuck"
run_hook SCCACHE_PROBES="boom temp"
left_the_cache "retry without temp directory" "pre-commit: sccache server on $SOCKET (pid 4242,4343) has lost its temp directory: $NO_CACHE" 2
never_wrapped "retry without temp directory"

for expired in 124 137; do
  run_hook "STUB_TIMEOUT_STATUS=$expired"
  left_the_cache "timeout exit $expired" "pre-commit: sccache server on $SOCKET (pid 4242,4343) gave no answer in 120 s: $NO_CACHE" 0
  never_wrapped "timeout exit $expired"
done

mkdir -p "$SCRATCH/cache" "$SCRATCH/cache-tmp/rustc-of-another-gate"
echo entry >"$SCRATCH/cache/entry"
echo object >"$SCRATCH/cache-tmp/rustc-of-another-gate/object"
run_hook "SCCACHE_DIR=$SCRATCH/cache/"
[ "$(sort -u "$SCCACHE_PROBE_LOG")" = "probe tmpdir=$SCRATCH/cache-tmp" ] || fail "the temp directory is not beside an exported cache directory"
[ "$(cd "$SCRATCH" && grep -r . cache cache-tmp)" = "$(printf 'cache/entry:entry\ncache-tmp/rustc-of-another-gate/object:object')" ] || fail "the cache or another gate's temporary files changed"

cat >"$SCRATCH/wrapbin/sccache" <<'S'
#!/usr/bin/env bash
echo "${TMPDIR:-unset}"
S
wrapper_tmpdir() {
  local got
  got=$(env -u SCCACHE_DIR PATH="$SCRATCH/wrapbin:/usr/bin:/bin" TMPDIR=/caller "${@:3}" "$WRAPPER" rustc)
  if [ "$got" != "$2" ]; then
    echo "FAIL: wrapper, $1: TMPDIR is $got, expected $2"
    FAILS=$((FAILS + 1))
  fi
}
wrapper_tmpdir "temp directory present" "$SCRATCH/cache-tmp" "SCCACHE_DIR=$SCRATCH/cache"
wrapper_tmpdir "trailing slash" "$SCRATCH/cache-tmp" "SCCACHE_DIR=$SCRATCH/cache/"
wrapper_tmpdir "temp directory absent" /caller "SCCACHE_DIR=$SCRATCH/other"
wrapper_tmpdir "no SCCACHE_DIR" /caller
mkdir -p "$SCRATCH/beside/-tmp"
cd "$SCRATCH/beside"
wrapper_tmpdir "empty SCCACHE_DIR" /caller SCCACHE_DIR=
cd "$R"

if [ "$FAILS" -ne 0 ]; then
  echo "pre-commit-sccache: $FAILS failures"
  exit 1
fi
echo "pre-commit-sccache: ok"
