#!/usr/bin/env bash
# Usage: deploy/agent-linux/build.sh <stage dir>
# The one release recipe of the Linux agent (T982): the musl ostyr-agent-linux built with --features ebpf and the kernel object built by
# lab/ebpf-build.sh, staged as <stage>/usr/local/bin/ostyr-agent-linux, <stage>/usr/lib/ostyr/ebpf/exec.o, the object's licence file and SHA256SUMS.
# Run from a repository checkout. The gate keeps building the agent without the feature; the feature is given to this one invocation only.
set -euo pipefail

readonly MUSL_TARGET=x86_64-unknown-linux-musl
readonly PINNED_NIGHTLY=nightly-2026-11-08
readonly MAX_OBJECT_BYTES=1048576
readonly LICENSE_STRING='Dual MIT/GPL'
readonly LOADER_SYMBOL=run_exec_probe
readonly KERNEL_MANIFEST=crates/ebpf-probes/ebpf/Cargo.toml
readonly KERNEL_TARGET=target/agent-linux-release/ebpf
readonly KERNEL_OBJECT="$KERNEL_TARGET/bpfel-unknown-none/release/ebpf-probes-kernel"
readonly OBJECT_DIR=usr/lib/ostyr/ebpf

fail() {
    echo "agent-linux-build: $1" >&2
    exit 1
}

STAGE_ARG="${1:?usage: deploy/agent-linux/build.sh <stage dir>}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly REPO_DIR
export PATH="$HOME/.cargo/bin:$PATH"
cd "$REPO_DIR"
[ -f "$KERNEL_MANIFEST" ] || fail "run from a repository checkout ($KERNEL_MANIFEST is missing)"
for variable in EBPF_LLVM_BIN EBPF_NO_PANIC EBPF_UNLOCKED RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER CARGO_TARGET_DIR; do
    [ -z "${!variable:-}" ] || fail "$variable is set: a release build never runs with it"
done
[ "${EBPF_NIGHTLY:-$PINNED_NIGHTLY}" = "$PINNED_NIGHTLY" ] || fail "EBPF_NIGHTLY differs from the pinned $PINNED_NIGHTLY"

STAGE="$(realpath -m "$STAGE_ARG")"
readonly STAGE
rm -rf "$STAGE"
install -d -m 0755 "$STAGE/usr" "$STAGE/usr/local" "$STAGE/usr/local/bin" "$STAGE/usr/lib" "$STAGE/usr/lib/ostyr" "$STAGE/$OBJECT_DIR"

cargo build --release --locked --target "$MUSL_TARGET" -p agent-linux --bin ostyr-agent-linux --features ebpf >&2
install -m 0755 "target/$MUSL_TARGET/release/ostyr-agent-linux" "$STAGE/usr/local/bin/ostyr-agent-linux"
grep -aq "$LOADER_SYMBOL" "$STAGE/usr/local/bin/ostyr-agent-linux" || fail "the staged binary lacks $LOADER_SYMBOL: built without the ebpf feature, or stripped"

rm -f "$KERNEL_OBJECT"
lab/ebpf-build.sh "$KERNEL_MANIFEST" "$KERNEL_TARGET" >&2
[ -f "$KERNEL_OBJECT" ] || fail "lab/ebpf-build.sh left no object at $KERNEL_OBJECT"
install -m 0644 "$KERNEL_OBJECT" "$STAGE/$OBJECT_DIR/exec.o"
STAGED_OBJECT="$STAGE/$OBJECT_DIR/exec.o"
readonly STAGED_OBJECT

OBJECT_BYTES="$(stat -c %s "$STAGED_OBJECT")"
[ "$OBJECT_BYTES" -le "$MAX_OBJECT_BYTES" ] || fail "the object is $OBJECT_BYTES bytes, over $MAX_OBJECT_BYTES"
lab/ebpf-no-panic.sh "$STAGED_OBJECT" >&2 || fail "the no-panic check refused the staged object"
LLVM_BIN="$(rustc "+$PINNED_NIGHTLY" --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin"
[ -x "$LLVM_BIN/llvm-objcopy" ] || fail "llvm-objcopy is missing from the pinned toolchain"
SECTION_FILE="$STAGE/license-section.tmp"
"$LLVM_BIN/llvm-objcopy" --dump-section "license=$SECTION_FILE" "$STAGED_OBJECT" "$STAGE/objcopy-out.tmp" || fail "the object has no license section"
printf '%s\0' "$LICENSE_STRING" | cmp -s - "$SECTION_FILE" || fail "the license section of the object is not exactly '$LICENSE_STRING' plus one NUL"
rm -f "$SECTION_FILE" "$STAGE/objcopy-out.tmp"

KERNEL_LICENSE="$(sed -n 's/^license = "\(.*\)"$/\1/p' crates/ebpf-probes/ebpf/Cargo.toml)"
[ "$KERNEL_LICENSE" = "MIT OR GPL-2.0-only" ] || fail "the kernel crate licence is not MIT OR GPL-2.0-only"
printf 'SPDX-License-Identifier: %s\nThe kernel object exec.o is built from crates/ebpf-probes/ebpf under this licence; its license section reads "%s".\n' \
    "$KERNEL_LICENSE" "$LICENSE_STRING" >"$STAGE/$OBJECT_DIR/LICENSE-exec.o"
chmod 0644 "$STAGE/$OBJECT_DIR/LICENSE-exec.o"

(cd "$STAGE" && sha256sum usr/local/bin/ostyr-agent-linux "$OBJECT_DIR/exec.o" "$OBJECT_DIR/LICENSE-exec.o" >SHA256SUMS)
echo "agent-linux-build: staged in $STAGE"
