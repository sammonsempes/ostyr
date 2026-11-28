#!/bin/bash -p
# Usage: deploy/agent-linux/build.sh <stage dir>
# The one release recipe of the Linux agent (T982): the musl ostyr-agent-linux built with --features ebpf and the kernel object built by
# lab/ebpf-build.sh, staged as <stage>/usr/local/bin/ostyr-agent-linux, <stage>/usr/lib/ostyr/ebpf/exec.o, the object's licence file and SHA256SUMS.
# The gate keeps building the agent without the feature; the feature is given to this one invocation only.
# Every cargo call (and lab/ebpf-build.sh, which runs cargo) runs under env -i with a fixed environment, into a fresh target directory made here,
# and the staged binary is the executable path cargo reports for the bin, so no redirection (an environment variable, a config file) can stage a
# binary this run did not build. Any cargo config file in reach is refused by name instead of being trusted.
# The interpreter is /bin/bash -p (BASH_ENV, imported functions, SHELLOPTS and CDPATH ignored) and PATH is fixed first. The cargo and rustup homes are
# the builder's passwd home, never HOME, CARGO_HOME or RUSTUP_HOME (a different one is refused by name), checked for owner and mode; the agent is
# built with remapped paths so two builds of one tree from two paths are byte-identical. RESIDUAL: the builder's home is trusted.
set -euo pipefail
PATH=/usr/bin:/bin
umask 022
LC_ALL=C

readonly MUSL_TARGET=x86_64-unknown-linux-musl
readonly PINNED_NIGHTLY=nightly-2026-11-08
readonly MAX_OBJECT_BYTES=1048576
readonly LICENSE_STRING='Dual MIT/GPL'
readonly LOADER_SYMBOL=run_exec_probe
readonly KERNEL_MANIFEST=crates/ebpf-probes/ebpf/Cargo.toml
readonly WORK_PARENT=target/agent-linux-release
readonly OBJECT_DIR=usr/lib/ostyr/ebpf
readonly STAGE_MARKER=.ostyr-agent-linux-stage
readonly FIXED_PATH_SUFFIX=/usr/bin:/bin
readonly WORK_REMAP_TARGET=/ostyr-build
readonly REGISTRY_REMAP_TARGET=/cargo-registry
readonly UNIT_SEPARATOR=$'\x1f'
readonly MODE_UNSAFE_WRITE=022

fail() {
    echo "agent-linux-build: $1" >&2
    exit 1
}

STAGE_ARG="${1:?usage: deploy/agent-linux/build.sh <stage dir>}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
readonly REPO_DIR
CALLER_DIR="$(pwd)"
readonly CALLER_DIR

BUILDER_UID="$(id -u)"
readonly BUILDER_UID
PASSWD_ENTRY="$(getent passwd "$BUILDER_UID")" || fail "no passwd entry for uid $BUILDER_UID"
BUILDER_HOME="$(cut -d: -f6 <<<"$PASSWD_ENTRY")"
readonly BUILDER_HOME
case "$BUILDER_HOME" in
/ | *:* | *$'\n'* | *' '*) fail "the passwd home of uid $BUILDER_UID is not a usable absolute path" ;;
/*) ;;
*) fail "the passwd home of uid $BUILDER_UID is not an absolute path" ;;
esac
readonly CARGO_HOME_DIR="$BUILDER_HOME/.cargo"
readonly RUSTUP_HOME_DIR="$BUILDER_HOME/.rustup"
readonly CARGO_BIN="$CARGO_HOME_DIR/bin/cargo"
readonly RUSTUP_BIN="$CARGO_HOME_DIR/bin/rustup"
readonly RUSTC_BIN="$CARGO_HOME_DIR/bin/rustc"
readonly FIXED_PATH="$CARGO_HOME_DIR/bin:$FIXED_PATH_SUFFIX"
[ -z "${CARGO_HOME:-}" ] || [ "$CARGO_HOME" = "$CARGO_HOME_DIR" ] || fail "CARGO_HOME differs from the builder's $CARGO_HOME_DIR"
[ -z "${RUSTUP_HOME:-}" ] || [ "$RUSTUP_HOME" = "$RUSTUP_HOME_DIR" ] || fail "RUSTUP_HOME differs from the builder's $RUSTUP_HOME_DIR"

refuse_untrusted_dir() {
    local path="$1"
    local owner mode
    [ -d "$path" ] && [ ! -L "$path" ] || fail "$path is missing or is a symbolic link"
    owner="$(stat -c %u "$path")"
    mode="$(stat -c %a "$path")"
    [ "$owner" -eq 0 ] || [ "$owner" -eq "$BUILDER_UID" ] || fail "$path is owned by uid $owner, neither root nor the builder"
    [ $((8#$mode & 8#$MODE_UNSAFE_WRITE)) -eq 0 ] || fail "$path is group- or other-writable (mode $mode)"
}
for trusted in "$BUILDER_HOME" "$CARGO_HOME_DIR" "$CARGO_HOME_DIR/bin" "$RUSTUP_HOME_DIR" "$RUSTUP_HOME_DIR/toolchains"; do
    refuse_untrusted_dir "$trusted"
done
RUSTUP_SETTINGS="$RUSTUP_HOME_DIR/settings.toml"
readonly RUSTUP_SETTINGS
if [ -e "$RUSTUP_SETTINGS" ] || [ -L "$RUSTUP_SETTINGS" ]; then
    [ -f "$RUSTUP_SETTINGS" ] && [ ! -L "$RUSTUP_SETTINGS" ] || fail "$RUSTUP_SETTINGS is not a regular file"
    SETTINGS_OWNER="$(stat -c %u "$RUSTUP_SETTINGS")"
    SETTINGS_MODE="$(stat -c %a "$RUSTUP_SETTINGS")"
    [ "$SETTINGS_OWNER" -eq 0 ] || [ "$SETTINGS_OWNER" -eq "$BUILDER_UID" ] || fail "$RUSTUP_SETTINGS is owned by uid $SETTINGS_OWNER, neither root nor the builder"
    [ $((8#$SETTINGS_MODE & 8#$MODE_UNSAFE_WRITE)) -eq 0 ] || fail "$RUSTUP_SETTINGS is group- or other-writable (mode $SETTINGS_MODE)"
fi

ancestors_of() {
    local directory="$1"
    case "$directory" in
    /*) ;;
    *) fail "$directory is not an absolute path" ;;
    esac
    printf '%s\n' "$directory"
    while [ "$directory" != / ]; do
        directory="${directory%/*}"
        directory="${directory:-/}"
        printf '%s\n' "$directory"
    done
}

mapfile -t REPO_ANCESTORS < <(ancestors_of "$REPO_DIR" | uniq)
readonly REPO_ANCESTORS

refuse_untrusted_walk() {
    local directory owner mode
    case "$1" in
    /*) ;;
    *) fail "$1 is not an absolute path" ;;
    esac
    while IFS= read -r directory; do
        [ -d "$directory" ] && [ ! -L "$directory" ] || fail "$directory is missing or is a symbolic link"
        owner="$(stat -c %u "$directory")"
        mode="$(stat -c %a "$directory")"
        [ "$owner" -eq 0 ] || [ "$owner" -eq "$BUILDER_UID" ] || fail "$directory is owned by uid $owner, neither root nor the builder"
        [ $((8#$mode & 8#$MODE_UNSAFE_WRITE)) -eq 0 ] || { [ "$owner" -eq 0 ] && [ -k "$directory" ]; } ||
            fail "$directory is group- or other-writable (mode $mode) and is not a root-owned sticky directory"
    done < <(ancestors_of "$1" | uniq)
}

refuse_untrusted_tree() {
    local offender
    offender="$(find "$2" "$1" \( \( ! -user 0 ! -user "$BUILDER_UID" \) -o \( ! -type l -perm "/$MODE_UNSAFE_WRITE" \) \) -print -quit)" || fail "cannot read $1"
    [ -z "$offender" ] || fail "$offender is owned by another user or is group- or other-writable"
}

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
case "$REPO_DIR$STAGE" in
*[![:print:]]*) fail "the checkout or stage path holds a byte outside printable ASCII" ;;
esac
STAGE_PARENT="$(dirname "$STAGE")"
readonly STAGE_PARENT
[ -d "$STAGE_PARENT" ] || fail "the parent $STAGE_PARENT of the stage does not exist"
refuse_untrusted_walk "$REPO_DIR"
refuse_untrusted_walk "$STAGE_PARENT"
if [ -e "$STAGE" ]; then refuse_untrusted_walk "$STAGE"; fi

cd "$REPO_DIR"
[ -f "$KERNEL_MANIFEST" ] || fail "run from a repository checkout ($KERNEL_MANIFEST is missing)"
for variable in EBPF_LLVM_BIN EBPF_NO_PANIC EBPF_UNLOCKED EBPF_OFFLINE RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER CARGO_TARGET_DIR; do
    [ -z "${!variable:-}" ] || fail "$variable is set: a release build never runs with it"
done
[ "${EBPF_NIGHTLY:-$PINNED_NIGHTLY}" = "$PINNED_NIGHTLY" ] || fail "EBPF_NIGHTLY differs from the pinned $PINNED_NIGHTLY"

refuse_cargo_configs() {
    local directory candidate
    for candidate in "$CARGO_HOME_DIR/config" "$CARGO_HOME_DIR/config.toml"; do
        [ ! -e "$candidate" ] && [ ! -L "$candidate" ] || fail "a cargo config file exists: $candidate"
    done
    for directory in "${REPO_ANCESTORS[@]}"; do
        for candidate in "$directory/.cargo/config" "$directory/.cargo/config.toml"; do
            [ ! -e "$candidate" ] && [ ! -L "$candidate" ] || fail "a cargo config file exists: $candidate"
        done
    done
}
refuse_cargo_configs

clean_env() {
    env -i PATH="$FIXED_PATH" HOME="$BUILDER_HOME" CARGO_HOME="$CARGO_HOME_DIR" RUSTUP_HOME="$RUSTUP_HOME_DIR" "$@"
}

refuse_rustup_overrides() {
    local listing directory
    listing="$(clean_env "$RUSTUP_BIN" override list 2>/dev/null)" || fail "rustup override list failed"
    for directory in "${REPO_ANCESTORS[@]}"; do
        ! OVERRIDE_DIRECTORY="$directory" awk '{ key = $0; sub(/\t.*/, "", key); sub(/ +$/, "", key); wanted = ENVIRON["OVERRIDE_DIRECTORY"]
            sub(/ +$/, "", wanted); if (key == wanted) found = 1 } END { exit !found }' <<<"$listing" ||
            fail "$RUSTUP_HOME_DIR/settings.toml overrides the toolchain of $directory"
    done
}
refuse_untrusted_tree "$CARGO_HOME_DIR/bin" -L
refuse_rustup_overrides

CHANNEL="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
readonly CHANNEL
[ -n "$CHANNEL" ] || fail "rust-toolchain.toml names no channel"
for toolchain in "$RUSTUP_HOME_DIR/toolchains/$CHANNEL"-* "$RUSTUP_HOME_DIR/toolchains/$PINNED_NIGHTLY"-*; do
    [ ! -L "$toolchain" ] || fail "the pinned toolchain $toolchain is a symbolic link"
    [ -d "$toolchain" ] || fail "no installed toolchain matches $toolchain"
    refuse_untrusted_tree "$toolchain" -P
done
case "$(clean_env "$CARGO_BIN" --version)" in
"cargo $CHANNEL "*) ;;
*) fail "cargo is not the pinned $CHANNEL" ;;
esac
case "$(clean_env "$RUSTC_BIN" --version)" in
"rustc $CHANNEL "*) ;;
*) fail "rustc is not the pinned $CHANNEL" ;;
esac
NIGHTLY_SYSROOT="$(clean_env "$RUSTC_BIN" "+$PINNED_NIGHTLY" --print sysroot)" || fail "the pinned $PINNED_NIGHTLY toolchain is not installed"
readonly NIGHTLY_SYSROOT
case "$(basename "$NIGHTLY_SYSROOT")" in
"$PINNED_NIGHTLY"-*) ;;
*) fail "the nightly toolchain is not the pinned $PINNED_NIGHTLY" ;;
esac

install -d -m 0755 "$WORK_PARENT"
for trusted in "$REPO_DIR" "$REPO_DIR/target" "$REPO_DIR/$WORK_PARENT"; do
    refuse_untrusted_dir "$trusted"
done

if [ -e "$STAGE" ]; then rm -rf "$STAGE"; fi
mkdir -m 0755 "$STAGE"
refuse_untrusted_walk "$STAGE"
install -m 0644 /dev/null "$STAGE/$STAGE_MARKER"
install -d -m 0755 "$STAGE/usr" "$STAGE/usr/local" "$STAGE/usr/local/bin" "$STAGE/usr/lib" "$STAGE/usr/lib/ostyr" "$STAGE/$OBJECT_DIR"

WORK_DIR="$(mktemp -d "$REPO_DIR/$WORK_PARENT/build.XXXXXX")"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
readonly CARGO_TARGET="$WORK_DIR/cargo-target"
readonly KERNEL_TARGET="$WORK_DIR/ebpf"
readonly KERNEL_OBJECT="$KERNEL_TARGET/bpfel-unknown-none/release/ebpf-probes-kernel"
mkdir "$CARGO_TARGET"

REMAP_FLAGS="--remap-path-prefix=$WORK_DIR=$WORK_REMAP_TARGET$UNIT_SEPARATOR--remap-path-prefix=$CARGO_HOME_DIR/registry/src=$REGISTRY_REMAP_TARGET"
readonly REMAP_FLAGS
MESSAGES="$(clean_env CARGO_ENCODED_RUSTFLAGS="$REMAP_FLAGS" "$CARGO_BIN" build --release --locked --target "$MUSL_TARGET" --target-dir "$CARGO_TARGET" \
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
LLVM_BIN="$NIGHTLY_SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin"
[ -x "$LLVM_BIN/llvm-objcopy" ] || fail "llvm-objcopy is missing from the pinned toolchain"
SECTION_FILE="$WORK_DIR/license-section"
"$LLVM_BIN/llvm-objcopy" --dump-section "license=$SECTION_FILE" "$STAGED_OBJECT" "$WORK_DIR/objcopy-out" || fail "the object has no license section"
printf '%s\0' "$LICENSE_STRING" | cmp -s - "$SECTION_FILE" || fail "the license section of the object is not exactly '$LICENSE_STRING' plus one NUL"

KERNEL_LICENSE="$(sed -n 's/^license = "\(.*\)"$/\1/p' crates/ebpf-probes/ebpf/Cargo.toml)"
[ "$KERNEL_LICENSE" = "MIT OR GPL-2.0-only" ] || fail "the kernel crate licence is not MIT OR GPL-2.0-only"
printf 'SPDX-License-Identifier: %s\nThe kernel object exec.o is built from crates/ebpf-probes/ebpf under this licence; its license section reads "%s".\n' \
    "$KERNEL_LICENSE" "$LICENSE_STRING" >"$WORK_DIR/LICENSE-exec.o"
install -m 0644 "$WORK_DIR/LICENSE-exec.o" "$STAGE/$OBJECT_DIR/LICENSE-exec.o"

(cd "$STAGE" && sha256sum usr/local/bin/ostyr-agent-linux "$OBJECT_DIR/exec.o" "$OBJECT_DIR/LICENSE-exec.o" >"$WORK_DIR/SHA256SUMS")
install -m 0644 "$WORK_DIR/SHA256SUMS" "$STAGE/SHA256SUMS"
echo "agent-linux-build: staged in $STAGE"
