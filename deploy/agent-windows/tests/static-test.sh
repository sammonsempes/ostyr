#!/bin/bash -p
# Usage: deploy/agent-windows/tests/static-test.sh [--built <stage dir> <digest file>]      (by hand, as root; it is not part of the gate)
# Checks of the Windows agent release recipe (W14A1) by behaviour: the refusals of build.sh that run before any cargo call, shellcheck, and the pins
# of the recipe's text. With --built, also checks a stage made by the real build.sh (usage: --built <stage> <file holding the printed digest>).
# FILE_BUILD points the checks at a mutated copy, which must fail named checks.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_BUILD="${FILE_BUILD:-$AGENT_DIR/build.sh}"
export PATH="$HOME/.cargo/bin:$PATH"
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        if [ -f "$HARNESS/last.out" ]; then tail -n 3 "$HARNESS/last.out" | sed 's/^/     last: /'; fi
        failures=$((failures + 1))
    fi
}

refused_naming() {
    local needle="$1"
    shift
    ! "$@" >"$HARNESS/last.out" 2>&1 && grep -Fq -- "$needle" "$HARNESS/last.out"
}

has() {
    grep -Fq -- "$1" "$FILE_BUILD"
}

[ "$(id -u)" -eq 0 ] || { echo "static-test.sh needs root (build.sh checks owners)" >&2; exit 1; }
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-windows-static.XXXXXX")"
readonly HARNESS
readonly COPY="$AGENT_DIR/build-under-test.sh"
trap 'rm -rf "$HARNESS" "$COPY" "$REPO_DIR/.cargo/config.toml"; rmdir "$REPO_DIR/.cargo" 2>/dev/null || true' EXIT
chmod 755 "$HARNESS"
cp "$FILE_BUILD" "$COPY"
chmod 755 "$COPY"

expect "shellcheck -x -S warning" shellcheck -x -S warning "$COPY"
expect "interpreter is /bin/bash -p" test "$(head -n 1 "$FILE_BUILD")" = '#!/bin/bash -p'
expect "release, locked, windows target" has 'build --release --locked --target "$WINDOWS_TARGET"'
expect "target constant is x86_64-pc-windows-gnu" has 'readonly WINDOWS_TARGET=x86_64-pc-windows-gnu'
expect "cargo runs under env -i" has 'env -i PATH="$FIXED_PATH"'
expect "fresh target directory" has '--target-dir "$CARGO_TARGET"'
expect "exe path from cargo json" has 'compiler-artifact'
expect "stage made with mkdir -m 0700" has 'mkdir -m 0700 "$STAGE"'
expect "stdout digest is hex only" has "sha256sum <\"\$STAGE/SHA256SUMS\" | cut -d' ' -f1"

mkdir "$HARNESS/existing"
expect "an existing stage is refused" refused_naming "already exists" "$COPY" "$HARNESS/existing"
ln -s "$HARNESS/existing" "$HARNESS/link"
expect "a symlink stage is refused" refused_naming "already exists" "$COPY" "$HARNESS/link"
ln -s "$HARNESS/nowhere" "$HARNESS/dangling"
expect "a dangling symlink stage is refused" refused_naming "already exists" "$COPY" "$HARNESS/dangling"
expect "a stage that only resolves to an existing path is refused" refused_naming "already exists" "$COPY" "$HARNESS/missing/../existing"
mkdir -m 0777 "$HARNESS/open"
chmod 0777 "$HARNESS/open"
expect "a stage under a world-writable parent is refused" refused_naming "group- or other-writable" "$COPY" "$HARNESS/open/s6"
mkdir -m 0755 "$HARNESS/open/inner"
expect "a stage under a world-writable ancestor is refused" refused_naming "group- or other-writable" "$COPY" "$HARNESS/open/inner/s7"
mkdir -m 0755 "$HARNESS/foreign"
chown 12345 "$HARNESS/foreign"
expect "a stage under a parent owned by another user is refused" refused_naming "owned by uid 12345" "$COPY" "$HARNESS/foreign/s8"
expect "RUSTFLAGS is refused" refused_naming "RUSTFLAGS is set" env RUSTFLAGS=-Cdebuginfo=2 "$COPY" "$HARNESS/s1"
expect "CARGO_TARGET_DIR is refused" refused_naming "CARGO_TARGET_DIR is set" env CARGO_TARGET_DIR="$HARNESS/t" "$COPY" "$HARNESS/s2"
expect "RUSTC_WRAPPER is refused" refused_naming "RUSTC_WRAPPER is set" env RUSTC_WRAPPER=/bin/true "$COPY" "$HARNESS/s3"
expect "a differing CARGO_HOME is refused" refused_naming "CARGO_HOME differs" env CARGO_HOME="$HARNESS/h" "$COPY" "$HARNESS/s4"
mkdir "$REPO_DIR/.cargo"
printf '[build]\ntarget-dir = "/tmp/x"\n' >"$REPO_DIR/.cargo/config.toml"
expect "a cargo config in reach is refused" refused_naming "a cargo config file exists" "$COPY" "$HARNESS/s5"
rm -f "$REPO_DIR/.cargo/config.toml"
rmdir "$REPO_DIR/.cargo"
expect "no stage was made by a refused run" test ! -e "$HARNESS/s1" -a ! -e "$HARNESS/s5" -a ! -e "$HARNESS/open/s6" -a ! -e "$HARNESS/foreign/s8"

check_built() {
    local stage="$1"
    local digest="$2"
    [ "$(stat -c %a "$stage")" = 700 ] && [ "$(ls -A "$stage" | sort | tr '\n' ' ')" = 'SHA256SUMS ostyr-agent-windows.exe ' ] &&
        [ "$(head -c 2 "$stage/ostyr-agent-windows.exe")" = MZ ] && [ "$(wc -l <"$stage/SHA256SUMS")" -eq 1 ] &&
        (cd "$stage" && sha256sum --strict -c SHA256SUMS >/dev/null) &&
        [[ "$digest" =~ ^[0-9a-f]{64}$ ]] && [ "$(sha256sum <"$stage/SHA256SUMS" | cut -d' ' -f1)" = "$digest" ]
}
if [ "${1:-}" = --built ]; then
    expect "built stage: mode 0700, exe and SHA256SUMS only, MZ, one line, strict digest, printed digest" check_built "${2:?stage}" "$(cat "${3:?digest file}")"
fi

if [ "$failures" -ne 0 ]; then
    echo "static-test: $failures check(s) failed" >&2
    exit 1
fi
echo "static-test: all checks passed"
