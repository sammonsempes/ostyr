#!/usr/bin/env bash
# Usage: deploy/agent-linux/build.sh <stage dir>
# The one release recipe of the Linux agent (T982): the musl ostyr-agent-linux built with --features ebpf and the kernel object built by
# lab/ebpf-build.sh, staged as <stage>/usr/local/bin/ostyr-agent-linux, <stage>/usr/lib/ostyr/ebpf/exec.o, the object's licence file and SHA256SUMS.
# The gate keeps building the agent without the feature; the feature is given to this one invocation only.
# Every cargo call (and lab/ebpf-build.sh, which runs cargo) runs under env -i with a fixed environment, into a fresh target directory made here,
# and the staged binary is the executable path cargo reports for the bin, so no redirection (an environment variable, a config file) can stage a
# binary this run did not build. Any cargo config file in reach is refused by name instead of being trusted.
set -euo pipefail

readonly MUSL_TARGET=x86_64-unknown-linux-musl
readonly PINNED_NIGHTLY=nightly-2026-11-08
readonly MAX_OBJECT_BYTES=1048576
readonly LICENSE_STRING='Dual MIT/GPL'
readonly LOADER_SYMBOL=run_exec_probe
readonly KERNEL_MANIFEST=crates/ebpf-probes/ebpf/Cargo.toml
readonly WORK_PARENT=target/agent-linux-release
readonly OBJECT_DIR=usr/lib/ostyr/ebpf
readonly STAGE_MARKER=.ostyr-agent-linux-stage
readonly FIXED_PATH_SUFFIX=/usr/local/bin:/usr/bin:/bin

fail() {
    echo "agent-linux-build: $1" >&2
    exit 1
}

STAGE_ARG="${1:?usage: deploy/agent-linux/build.sh <stage dir>}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly REPO_DIR
CALLER_DIR="$(pwd)"
readonly CALLER_DIR
readonly CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
readonly RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
readonly FIXED_PATH="$CARGO_HOME_DIR/bin:$FIXED_PATH_SUFFIX"

case "$STAGE_ARG" in
/*) STAGE="$(realpath -m "$STAGE_ARG")" ;;
*) STAGE="$(realpath -m "$CALLER_DIR/$STAGE_ARG")" ;;
esac
readonly STAGE
[ ! -L "$STAGE_ARG" ] || fail "the stage $STAGE_ARG is a symbolic link"
if [ -e "$STAGE" ]; then
    [ -d "$STAGE" ] || fail "the stage $STAGE exists and is not a directory"
    [ -f "$STAGE/$STAGE_MARKER" ] || [ -z "$(ls -A "$STAGE")" ] || fail "the stage $STAGE is not empty and is not a previous stage of this recipe"
fi
case "$REPO_DIR/" in
"$STAGE"/*) fail "the stage $STAGE holds the repository checkout" ;;
esac

cd "$REPO_DIR"
[ -f "$KERNEL_MANIFEST" ] || fail "run from a repository checkout ($KERNEL_MANIFEST is missing)"
for variable in EBPF_LLVM_BIN EBPF_NO_PANIC EBPF_UNLOCKED EBPF_OFFLINE RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER CARGO_TARGET_DIR; do
    [ -z "${!variable:-}" ] || fail "$variable is set: a release build never runs with it"
done
[ "${EBPF_NIGHTLY:-$PINNED_NIGHTLY}" = "$PINNED_NIGHTLY" ] || fail "EBPF_NIGHTLY differs from the pinned $PINNED_NIGHTLY"

refuse_cargo_configs() {
    local directory="$REPO_DIR"
    local candidate
    for candidate in "$CARGO_HOME_DIR/config" "$CARGO_HOME_DIR/config.toml"; do
        [ ! -e "$candidate" ] && [ ! -L "$candidate" ] || fail "a cargo config file exists: $candidate"
    done
    while :; do
        for candidate in "$directory/.cargo/config" "$directory/.cargo/config.toml"; do
            [ ! -e "$candidate" ] && [ ! -L "$candidate" ] || fail "a cargo config file exists: $candidate"
        done
        [ "$directory" != / ] || break
        directory="$(dirname "$directory")"
    done
}
refuse_cargo_configs

clean_env() {
    env -i PATH="$FIXED_PATH" HOME="$HOME" CARGO_HOME="$CARGO_HOME_DIR" RUSTUP_HOME="$RUSTUP_HOME_DIR" "$@"
}

if [ -e "$STAGE" ]; then rm -rf "$STAGE"; fi
install -d -m 0755 "$STAGE"
: >"$STAGE/$STAGE_MARKER"
install -d -m 0755 "$STAGE/usr" "$STAGE/usr/local" "$STAGE/usr/local/bin" "$STAGE/usr/lib" "$STAGE/usr/lib/ostyr" "$STAGE/$OBJECT_DIR"

install -d -m 0755 "$WORK_PARENT"
WORK_DIR="$(mktemp -d "$REPO_DIR/$WORK_PARENT/build.XXXXXX")"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
readonly CARGO_TARGET="$WORK_DIR/cargo-target"
readonly KERNEL_TARGET="$WORK_DIR/ebpf"
readonly KERNEL_OBJECT="$KERNEL_TARGET/bpfel-unknown-none/release/ebpf-probes-kernel"
mkdir "$CARGO_TARGET"

MESSAGES="$(clean_env cargo build --release --locked --target "$MUSL_TARGET" --target-dir "$CARGO_TARGET" \
    -p agent-linux --bin ostyr-agent-linux --features ebpf --message-format=json-render-diagnostics)" || fail "the agent build failed"
BUILT_BINARY="$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "ostyr-agent-linux" and (.target.kind | index("bin"))) | .executable // empty' \
    <<<"$MESSAGES")" || fail "cannot read the cargo build messages"
readonly BUILT_BINARY
[ -n "$BUILT_BINARY" ] && [ "$(wc -l <<<"$BUILT_BINARY")" -eq 1 ] || fail "cargo did not report exactly one ostyr-agent-linux executable"
case "$BUILT_BINARY" in
"$CARGO_TARGET"/*) ;;
*) fail "cargo reported an executable outside the fresh target directory: $BUILT_BINARY" ;;
esac
[ -f "$BUILT_BINARY" ] && [ ! -L "$BUILT_BINARY" ] || fail "the reported executable is not a regular file"
install -m 0755 "$BUILT_BINARY" "$STAGE/usr/local/bin/ostyr-agent-linux"
grep -aq "$LOADER_SYMBOL" "$STAGE/usr/local/bin/ostyr-agent-linux" || fail "the staged binary lacks $LOADER_SYMBOL: built without the ebpf feature, or stripped"

clean_env lab/ebpf-build.sh "$KERNEL_MANIFEST" "$KERNEL_TARGET" >&2 || fail "lab/ebpf-build.sh failed"
[ -f "$KERNEL_OBJECT" ] || fail "lab/ebpf-build.sh left no object at $KERNEL_OBJECT"
install -m 0644 "$KERNEL_OBJECT" "$STAGE/$OBJECT_DIR/exec.o"
STAGED_OBJECT="$STAGE/$OBJECT_DIR/exec.o"
readonly STAGED_OBJECT

OBJECT_BYTES="$(stat -c %s "$STAGED_OBJECT")"
[ "$OBJECT_BYTES" -le "$MAX_OBJECT_BYTES" ] || fail "the object is $OBJECT_BYTES bytes, over $MAX_OBJECT_BYTES"
clean_env lab/ebpf-no-panic.sh "$STAGED_OBJECT" >&2 || fail "the no-panic check refused the staged object"
LLVM_BIN="$(clean_env rustc "+$PINNED_NIGHTLY" --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin"
[ -x "$LLVM_BIN/llvm-objcopy" ] || fail "llvm-objcopy is missing from the pinned toolchain"
SECTION_FILE="$WORK_DIR/license-section"
"$LLVM_BIN/llvm-objcopy" --dump-section "license=$SECTION_FILE" "$STAGED_OBJECT" "$WORK_DIR/objcopy-out" || fail "the object has no license section"
printf '%s\0' "$LICENSE_STRING" | cmp -s - "$SECTION_FILE" || fail "the license section of the object is not exactly '$LICENSE_STRING' plus one NUL"

KERNEL_LICENSE="$(sed -n 's/^license = "\(.*\)"$/\1/p' crates/ebpf-probes/ebpf/Cargo.toml)"
[ "$KERNEL_LICENSE" = "MIT OR GPL-2.0-only" ] || fail "the kernel crate licence is not MIT OR GPL-2.0-only"
printf 'SPDX-License-Identifier: %s\nThe kernel object exec.o is built from crates/ebpf-probes/ebpf under this licence; its license section reads "%s".\n' \
    "$KERNEL_LICENSE" "$LICENSE_STRING" >"$STAGE/$OBJECT_DIR/LICENSE-exec.o"
chmod 0644 "$STAGE/$OBJECT_DIR/LICENSE-exec.o"

(cd "$STAGE" && sha256sum usr/local/bin/ostyr-agent-linux "$OBJECT_DIR/exec.o" "$OBJECT_DIR/LICENSE-exec.o" >SHA256SUMS)
echo "agent-linux-build: staged in $STAGE"
