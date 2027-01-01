#!/bin/bash -p
# Usage: deploy/agent-windows/build.sh <stage dir>
# The release recipe of the Windows agent (W14A1): ostyr-agent-windows built for x86_64-pc-windows-gnu on the Linux host, staged as
# <stage>/ostyr-agent-windows.exe and <stage>/SHA256SUMS. The stage is made here with mkdir -m 0700 (an existing path, a link included, is refused).
# Same trust model as deploy/agent-linux/build.sh: interpreter /bin/bash -p, fixed PATH, cargo under env -i with the builder's passwd-home cargo and
# rustup, a fresh target directory, any cargo config in reach refused, the staged exe is the executable path cargo reports. Never signed (V2).
# stdout is the SHA-256 of SHA256SUMS as lowercase hex and nothing else (the -StageDigest the installer takes); every message goes to stderr.
set -euo pipefail
PATH=/usr/bin:/bin
umask 022
LC_ALL=C

readonly WINDOWS_TARGET=x86_64-pc-windows-gnu
readonly PACKAGE=agent-windows
readonly BINARY=ostyr-agent-windows
readonly EXE_NAME=ostyr-agent-windows.exe
readonly WORK_PARENT=target/agent-windows-release
readonly FIXED_PATH_SUFFIX=/usr/bin:/bin
readonly WORK_REMAP_TARGET=/ostyr-build
readonly REGISTRY_REMAP_TARGET=/cargo-registry
readonly STRIP_FLAG=-Cstrip=symbols
readonly NO_DATE_FLAG=-Clink-arg=-Wl,--no-insert-timestamp
readonly MAX_EXECUTABLE_BYTES=67108864
readonly UNIT_SEPARATOR=$'\x1f'
readonly MODE_UNSAFE_WRITE=022

fail() {
    echo "agent-windows-build: $1" >&2
    exit 1
}

STAGE_ARG="${1:?usage: deploy/agent-windows/build.sh <stage dir>}"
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
[ ! -e "$STAGE_ARG" ] && [ ! -L "$STAGE_ARG" ] || fail "the stage $STAGE_ARG already exists"
[ ! -e "$STAGE" ] && [ ! -L "$STAGE" ] || fail "the stage $STAGE already exists"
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

cd "$REPO_DIR"
[ -f crates/agent-windows/Cargo.toml ] || fail "run from a repository checkout (crates/agent-windows/Cargo.toml is missing)"
for variable in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER CARGO_TARGET_DIR; do
    [ -z "${!variable:-}" ] || fail "$variable is set: a release build never runs with it"
done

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
for toolchain in "$RUSTUP_HOME_DIR/toolchains/$CHANNEL"-*; do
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
TARGET_LIST="$(clean_env "$RUSTC_BIN" --print target-list)"
grep -qx "$WINDOWS_TARGET" <<<"$TARGET_LIST" || fail "rustc does not know the $WINDOWS_TARGET target"
[ -d "$(clean_env "$RUSTC_BIN" --print sysroot)/lib/rustlib/$WINDOWS_TARGET/lib" ] || fail "the $WINDOWS_TARGET standard library is not installed"

install -d -m 0755 "$WORK_PARENT"
for trusted in "$REPO_DIR" "$REPO_DIR/target" "$REPO_DIR/$WORK_PARENT"; do
    refuse_untrusted_dir "$trusted"
done

WORK_DIR="$(mktemp -d "$REPO_DIR/$WORK_PARENT/build.XXXXXX")"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
readonly CARGO_TARGET="$WORK_DIR/cargo-target"
mkdir "$CARGO_TARGET"

REMAP_FLAGS="--remap-path-prefix=$WORK_DIR=$WORK_REMAP_TARGET$UNIT_SEPARATOR--remap-path-prefix=$CARGO_HOME_DIR/registry/src=$REGISTRY_REMAP_TARGET$UNIT_SEPARATOR$NO_DATE_FLAG$UNIT_SEPARATOR$STRIP_FLAG"
readonly REMAP_FLAGS
MESSAGES="$(clean_env CARGO_ENCODED_RUSTFLAGS="$REMAP_FLAGS" "$CARGO_BIN" build --release --locked --target "$WINDOWS_TARGET" --target-dir "$CARGO_TARGET" \
    -p "$PACKAGE" --bin "$BINARY" --message-format=json-render-diagnostics)" || fail "the agent build failed"
BUILT_BINARY="$(jq -r --arg name "$BINARY" 'select(.reason == "compiler-artifact" and .target.name == $name and (.target.kind | index("bin"))) | .executable // empty' \
    <<<"$MESSAGES")" || fail "cannot read the cargo build messages"
readonly BUILT_BINARY
[ -n "$BUILT_BINARY" ] && [ "$(wc -l <<<"$BUILT_BINARY")" -eq 1 ] || fail "cargo did not report exactly one $BINARY executable"
case "$BUILT_BINARY" in
"$CARGO_TARGET"/*) ;;
*) fail "cargo reported an executable outside the fresh target directory: $BUILT_BINARY" ;;
esac
[ -f "$BUILT_BINARY" ] && [ ! -L "$BUILT_BINARY" ] || fail "the reported executable is not a regular file"
[ "$(head -c 2 "$BUILT_BINARY")" = MZ ] || fail "the reported executable is not a Windows PE file"
[ "$(stat -c %s "$BUILT_BINARY")" -le "$MAX_EXECUTABLE_BYTES" ] || fail "the reported executable is larger than the $MAX_EXECUTABLE_BYTES bytes the installer reads"

mkdir -m 0700 "$STAGE" || fail "cannot create the stage $STAGE"
refuse_untrusted_walk "$STAGE"
install -m 0700 "$BUILT_BINARY" "$STAGE/$EXE_NAME"
(cd "$STAGE" && sha256sum "$EXE_NAME" >"$WORK_DIR/SHA256SUMS")
install -m 0600 "$WORK_DIR/SHA256SUMS" "$STAGE/SHA256SUMS"
echo "agent-windows-build: staged in $STAGE" >&2
sha256sum <"$STAGE/SHA256SUMS" | cut -d' ' -f1
