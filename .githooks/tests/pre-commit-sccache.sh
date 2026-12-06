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
mkdir -p "$HOME" "$SCRATCH/bin" "$SCRATCH/nobin"
cat >"$SCRATCH/bin/cargo" <<'S'
#!/usr/bin/env bash
[[ " $* " != *" kernel-declared "* ]] || echo absent
[[ " $* " != *" llvm-cov "* ]] || [ -z "${SCCACHE_POISON_ON:-}" ] || : >"$SCCACHE_POISONED"
echo "cargo wrapper=${RUSTC_WRAPPER:-none} dir=${SCCACHE_DIR:-none} size=${SCCACHE_CACHE_SIZE:-none} inc=${CARGO_INCREMENTAL} uds=${SCCACHE_SERVER_UDS:-none} debug=${CARGO_PROFILE_DEV_DEBUG:-none}" >>"$STUB_LOG"
S
cat >"$SCRATCH/bin/sccache" <<'S'
#!/usr/bin/env bash
if [ "${1:-}" = "--start-server" ]; then
  echo "start tmpdir=${TMPDIR:-none}" >>"$SCCACHE_LOG"
  : >"$SCCACHE_STARTED"
fi
if [ "${1:-}" = "rustc" ]; then
  echo "probe tmpdir=${TMPDIR:-none}" >>"$SCCACHE_PROBE_LOG"
  if [[ " $* " == *" --out-dir "* ]] && [ -n "${SCCACHE_FAIL_TEMP:-}" ] && { [ "$SCCACHE_FAIL_TEMP" = always ] || [ ! -e "$SCCACHE_STARTED" ]; }; then
    echo "sccache: error: Failed to create temp dir /gone" >&2
    exit 2
  fi
  if [ -e "${SCCACHE_POISONED:-/nonexistent}" ] && [ ! -e "$SCCACHE_STARTED" ]; then
    echo "sccache: error: Failed to create temp dir /gone" >&2
    exit 2
  fi
  failed=$(cat "$SCCACHE_FAILED" 2>/dev/null || echo 0)
  if [ "$failed" -lt "${SCCACHE_FAIL_OTHER:-0}" ]; then
    echo $((failed + 1)) >"$SCCACHE_FAILED"
    echo "sccache: error: boom" >&2
    exit 3
  fi
fi
exit 0
S
chmod +x "$SCRATCH/bin/"*
cp "$SCRATCH/bin/cargo" "$SCRATCH/nobin/"
for tool in bash env git dirname mkdir rm cksum cut realpath flock find; do
  ln -s "$(command -v "$tool")" "$SCRATCH/nobin/$tool"
done
export STUB_LOG="$SCRATCH/log"
export SCCACHE_LOG="$SCRATCH/sccache-log"
export SCCACHE_PROBE_LOG="$SCRATCH/probe-log"
export SCCACHE_STARTED="$SCRATCH/started"
export SCCACHE_FAILED="$SCRATCH/failed"
export SCCACHE_POISONED="$SCRATCH/poisoned"
export SCCACHE_PROBE_PAUSE=0
export COVERAGE_EXPORT="$SCRATCH/cov.json"
R="$SCRATCH/repo"
mkdir -p "$R"
cd "$R"
git init -q
echo x >f.rs
git add -A
FAILS=0

: >"$STUB_LOG"
env PATH="$SCRATCH/bin:/usr/bin:/bin" "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if grep -qv "wrapper=$HERE/.githooks/sccache-wrapper.sh dir=$HOME/.cache/sccache size=200G inc=0 uds=/tmp/sccache-$(id -u).sock debug=0" "$STUB_LOG"; then
  echo "FAIL: wrapper missing with sccache present"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi

: >"$STUB_LOG"
env PATH="$SCRATCH/nobin" "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if grep -qv "wrapper=none dir=none size=none inc=0 uds=none debug=0" "$STUB_LOG"; then
  echo "FAIL: wrapper set without sccache"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi
: >"$STUB_LOG"
env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_SERVER_UDS=/run/custom.sock "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if grep -qv "uds=/run/custom.sock" "$STUB_LOG"; then
  echo "FAIL: existing SCCACHE_SERVER_UDS not kept"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi

: >"$STUB_LOG"
env PATH="$SCRATCH/bin:/usr/bin:/bin" CARGO_PROFILE_DEV_DEBUG=line-tables-only "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if [ ! -s "$STUB_LOG" ] || grep -qv "debug=line-tables-only" "$STUB_LOG"; then
  echo "FAIL: an exported CARGO_PROFILE_DEV_DEBUG is not kept"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi

reset_stub_state() {
  : >"$STUB_LOG"
  : >"$SCCACHE_LOG"
  : >"$SCCACHE_PROBE_LOG"
  rm -f "$SCCACHE_STARTED" "$SCCACHE_FAILED" "$SCCACHE_POISONED"
}

reset_stub_state
env PATH="$SCRATCH/bin:/usr/bin:/bin" TMPDIR="$SCRATCH/runtmp" "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if [ -s "$SCCACHE_LOG" ]; then
  echo "FAIL: a healthy server was started again"
  cat "$SCCACHE_LOG"
  FAILS=$((FAILS + 1))
fi
if [ "$(cat "$SCCACHE_PROBE_LOG")" != "$(printf 'probe tmpdir=%s\nprobe tmpdir=%s' "$HOME/.cache/sccache/tmp" "$HOME/.cache/sccache/tmp")" ]; then
  echo "FAIL: probe not run before step 1 and again before step 6 under the stable TMPDIR"
  cat "$SCCACHE_PROBE_LOG"
  FAILS=$((FAILS + 1))
fi
if [ "$(stat -c %a "$HOME/.cache/sccache/tmp")" != 700 ]; then
  echo "FAIL: stable sccache tmp not 0700"
  FAILS=$((FAILS + 1))
fi

reset_stub_state
env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_FAIL_TEMP=once "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if [ "$(cat "$SCCACHE_LOG")" != "start tmpdir=$HOME/.cache/sccache/tmp" ]; then
  echo "FAIL: broken server not restarted once under the stable TMPDIR"
  cat "$SCCACHE_LOG"
  FAILS=$((FAILS + 1))
fi
if [ ! -s "$STUB_LOG" ]; then
  echo "FAIL: no cargo step after the server repair"
  FAILS=$((FAILS + 1))
fi

reset_stub_state
if OUT=$(env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_FAIL_TEMP=always "$HERE/.githooks/pre-commit" 2>&1); then
  echo "FAIL: missing server temp dir not refused"
  FAILS=$((FAILS + 1))
fi
case "$OUT" in *"sccache server temp directory missing, restart it: sccache --stop-server"*) ;; *)
  echo "FAIL: missing server temp dir not named"
  FAILS=$((FAILS + 1)) ;;
esac
if [ -s "$STUB_LOG" ]; then
  echo "FAIL: a cargo step ran after the sccache refusal"
  FAILS=$((FAILS + 1))
fi
if [ "$(wc -l <"$SCCACHE_LOG")" != 1 ]; then
  echo "FAIL: --start-server not called exactly once"
  FAILS=$((FAILS + 1))
fi

reset_stub_state
env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_FAIL_OTHER=1 "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if [ -s "$SCCACHE_LOG" ] || [ "$(wc -l <"$SCCACHE_PROBE_LOG")" != 3 ] || [ ! -s "$STUB_LOG" ]; then
  echo "FAIL: one transient probe failure not retried without a restart"
  cat "$SCCACHE_PROBE_LOG"
  FAILS=$((FAILS + 1))
fi

reset_stub_state
if OUT=$(env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_FAIL_OTHER=2 "$HERE/.githooks/pre-commit" 2>&1); then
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
cp "$HERE/.githooks/pre-commit" "$SCRATCH/copy/pre-commit"
: >"$STUB_LOG"
env PATH="$SCRATCH/bin:/usr/bin:/bin" "$SCRATCH/copy/pre-commit" >/dev/null 2>&1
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
WRAPPED=$(env PATH="$SCRATCH/wrapbin:/usr/bin:/bin" CARGO_TARGET_DIR=/a CARGO_LLVM_COV_TARGET_DIR=/b CARGO_LLVM_COV_BUILD_DIR=/c CARGO_PKG_NAME=kept "$HERE/.githooks/sccache-wrapper.sh" rustc --crate-name x)
if [ "$WRAPPED" != "args=rustc --crate-name x target=unset covtarget=unset covbuild=unset keep=kept" ]; then
  echo "FAIL: the sccache wrapper must drop the three target directory variables and keep the rest: $WRAPPED"
  FAILS=$((FAILS + 1))
fi

reset_stub_state
env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_POISON_ON=1 "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if [ "$(cat "$SCCACHE_LOG")" != "start tmpdir=$HOME/.cache/sccache/tmp" ]; then
  echo "FAIL: a server whose temp dir vanished during step 4 not restarted before step 6"
  cat "$SCCACHE_LOG"
  FAILS=$((FAILS + 1))
fi
exit "$FAILS"
