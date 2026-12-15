#!/usr/bin/env bash
# Usage: lab/tests/v0-stage-key-test.sh
# Checks v0-stage-key.sh on a scratch repository: the key is stable, changes with a committed or an uncommitted edit of a stage source (a stale cached stage is
# never reused, F186), and ignores a file the stage is not built from. No VM, no network.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly TESTS_DIR
readonly KEY_SCRIPT="${V0_STAGE_KEY_SCRIPT:-$TESTS_DIR/v0-stage-key.sh}"
readonly SCRATCH_PARENT="$TESTS_DIR/../../target"
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

same() { [[ "$1" == "$2" ]]; }
differs() { [[ "$1" != "$2" ]]; }

mkdir -p "$SCRATCH_PARENT"
scratch="$(mktemp -d "$SCRATCH_PARENT/v0-stage-key.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
cd "$scratch"
git init -q .
mkdir -p crates/agent-linux docs
printf 'one\n' >crates/agent-linux/lib.rs
printf 'lock\n' >Cargo.lock
printf 'doc\n' >docs/readme.md
git add -A
git -c user.name=t -c user.email=t@example.test commit -q -m base

first="$("$KEY_SCRIPT" "$scratch")"
expect "the key is stable" same "$first" "$("$KEY_SCRIPT" "$scratch")"
expect "the key is 16 hex characters" grep -qE '^[0-9a-f]{16}$' <<<"$first"
printf 'two\n' >crates/agent-linux/lib.rs
edited="$("$KEY_SCRIPT" "$scratch")"
expect "an uncommitted edit of a crate changes the key" differs "$first" "$edited"
git -c user.name=t -c user.email=t@example.test commit -q -am edit
expect "committing the edit keeps the key" same "$edited" "$("$KEY_SCRIPT" "$scratch")"
printf 'doc2\n' >docs/readme.md
expect "a file outside the stage sources keeps the key" same "$edited" "$("$KEY_SCRIPT" "$scratch")"
printf 'lock2\n' >Cargo.lock
expect "an edit of Cargo.lock changes the key" differs "$edited" "$("$KEY_SCRIPT" "$scratch")"

[[ "$failures" == 0 ]] || { printf 'v0-stage-key-test: %s failures\n' "$failures"; exit 1; }
printf 'v0-stage-key-test: all checks passed\n'
