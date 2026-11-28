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
echo "cargo wrapper=${RUSTC_WRAPPER:-none} dir=${SCCACHE_DIR:-none} size=${SCCACHE_CACHE_SIZE:-none} inc=${CARGO_INCREMENTAL} uds=${SCCACHE_SERVER_UDS:-none}" >>"$STUB_LOG"
S
cat >"$SCRATCH/bin/sccache" <<'S'
#!/usr/bin/env bash
[ "${1:-}" != "--start-server" ] || echo "start tmpdir=${TMPDIR:-none}" >>"$SCCACHE_LOG"
if [ "${1:-}" = "rustc" ] && [ -n "${SCCACHE_FAIL_TEMP:-}" ] && [[ " $* " == *" --out-dir "* ]]; then
  echo "sccache: error: Failed to create temp dir /gone" >&2
  exit 2
fi
if [ "${1:-}" = "rustc" ] && [ -n "${SCCACHE_FAIL_OTHER:-}" ]; then
  echo "sccache: error: boom" >&2
  exit 3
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
if grep -qv "wrapper=sccache dir=$HOME/.cache/sccache size=20G inc=0 uds=/tmp/sccache-$(id -u).sock" "$STUB_LOG"; then
  echo "FAIL: wrapper missing with sccache present"
  cat "$STUB_LOG"
  FAILS=$((FAILS + 1))
fi

: >"$STUB_LOG"
env PATH="$SCRATCH/nobin" "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if grep -qv "wrapper=none dir=none size=none inc=0 uds=none" "$STUB_LOG"; then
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

: >"$SCCACHE_LOG"
env PATH="$SCRATCH/bin:/usr/bin:/bin" TMPDIR="$SCRATCH/runtmp" "$HERE/.githooks/pre-commit" >/dev/null 2>&1
if [ "$(cat "$SCCACHE_LOG")" != "start tmpdir=$HOME/.cache/sccache/tmp" ]; then
  echo "FAIL: sccache server not started under the stable TMPDIR"
  cat "$SCCACHE_LOG"
  FAILS=$((FAILS + 1))
fi
if [ "$(stat -c %a "$HOME/.cache/sccache/tmp")" != 700 ]; then
  echo "FAIL: stable sccache tmp not 0700"
  FAILS=$((FAILS + 1))
fi

: >"$STUB_LOG"
if OUT=$(env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_FAIL_TEMP=1 "$HERE/.githooks/pre-commit" 2>&1); then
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
: >"$STUB_LOG"
if OUT=$(env PATH="$SCRATCH/bin:/usr/bin:/bin" SCCACHE_FAIL_OTHER=1 "$HERE/.githooks/pre-commit" 2>&1); then
  echo "FAIL: other probe failure not refused"
  FAILS=$((FAILS + 1))
fi
case "$OUT" in *"sccache probe compile failed: sccache: error: boom"*) ;; *)
  echo "FAIL: other probe failure not named"
  FAILS=$((FAILS + 1)) ;;
esac
exit "$FAILS"
