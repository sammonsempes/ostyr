#!/bin/bash -p
# Usage: deploy/agent-linux/install.sh <stage dir>      (as root, on the endpoint; the stage is the output of deploy/agent-linux/build.sh)
# SHA256SUMS must name exactly the three installed files, one line each (checked on the copy before sha256sum -c, which ignores lines it cannot read).
# The stage must be owned by root and writable by root only at every level, itself and every ancestor included; it is refused by name otherwise.
# It is first copied into a fresh root-owned 0700 directory; the copy is checked (entry types, owners, modes, links, sizes, SHA256SUMS) and the
# installation reads only the copy. Files are written beside their name and moved over it, root:root 0644 or 0755, then the owner and mode of every
# path the agent checks is printed. The interpreter is /bin/bash -p and PATH is fixed first (no BASH_ENV, imported function or caller PATH reaches it). AGENT_INSTALL_ROOT (default empty) prefixes every destination, for the static test only.
set -euo pipefail
PATH=/usr/bin:/bin
umask 022

readonly STAGE_ARG="${1:?usage: install.sh <stage dir>}"
readonly DEST="${AGENT_INSTALL_ROOT:-}"
readonly WORK_PARENT=/run
readonly MAX_ENTRY_BYTES=134217728
readonly OBJECT_DIR=/usr/lib/ostyr/ebpf
readonly BINARY=/usr/local/bin/ostyr-agent-linux
readonly SUMS_LINE='[0-9a-f]{64}  usr/[A-Za-z0-9._/-]+'
readonly EXPECTED_SUMS='usr/lib/ostyr/ebpf/LICENSE-exec.o
usr/lib/ostyr/ebpf/exec.o
usr/local/bin/ostyr-agent-linux'

fail() {
    echo "agent-linux-install: $1" >&2
    exit 1
}

refuse_unsafe_ancestors() {
    local directory="$1"
    local owner mode
    while :; do
        owner="$(stat -c %u "$directory")"
        mode="$(stat -c %a "$directory")"
        [ "$owner" -eq 0 ] || fail "$directory is not owned by root"
        [ $((8#$mode & 8#022)) -eq 0 ] || fail "$directory is group- or other-writable (mode $mode)"
        [ "$directory" != / ] || break
        directory="$(dirname "$directory")"
    done
}

refuse_unsafe_entries() {
    local root="$1"
    local offender
    offender="$(find "$root" ! -type f ! -type d -print -quit)"
    [ -z "$offender" ] || fail "$offender is a symbolic link or not a regular file or directory"
    offender="$(find "$root" ! -user 0 -print -quit)"
    [ -z "$offender" ] || fail "$offender is not owned by root"
    offender="$(find "$root" -perm /022 -print -quit)"
    [ -z "$offender" ] || fail "$offender is group- or other-writable"
    offender="$(find "$root" -type f -size +"$MAX_ENTRY_BYTES"c -print -quit)"
    [ -z "$offender" ] || fail "$offender is larger than $MAX_ENTRY_BYTES bytes"
    offender="$(find "$root" -type f -links +1 -print -quit)"
    [ -z "$offender" ] || fail "$offender has more than one hard link"
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
[ ! -L "$STAGE_ARG" ] || fail "the stage $STAGE_ARG is a symbolic link"
[ -d "$STAGE_ARG" ] || fail "the stage $STAGE_ARG is not a directory"
SOURCE="$(realpath "$STAGE_ARG")"
readonly SOURCE
refuse_unsafe_ancestors "$SOURCE"
refuse_unsafe_entries "$SOURCE"

COPY="$(mktemp -d "$WORK_PARENT/ostyr-agent-install.XXXXXX")"
readonly COPY
trap 'rm -rf "$COPY"' EXIT
chmod 0700 "$COPY"
cp -a "$SOURCE/." "$COPY/"
refuse_unsafe_entries "$COPY"
! LC_ALL=C grep -qvxE "$SUMS_LINE" "$COPY/SHA256SUMS" || fail "SHA256SUMS holds a line that is not '<64 hex>  <path>'"
[ "$(sed -E 's/^[0-9a-f]{64}  //' "$COPY/SHA256SUMS" | LC_ALL=C sort)" = "$EXPECTED_SUMS" ] || fail "SHA256SUMS does not name exactly the three installed files"
(cd "$COPY" && sha256sum -c --strict --quiet SHA256SUMS) || fail "the stage does not match its SHA256SUMS"

install -d -o root -g root -m 0755 "$DEST/usr/lib/ostyr"
install -d -o root -g root -m 0755 "$DEST$OBJECT_DIR"
install -o root -g root -m 0644 "$COPY/usr/lib/ostyr/ebpf/exec.o" "$DEST$OBJECT_DIR/.exec.o.new"
mv -f "$DEST$OBJECT_DIR/.exec.o.new" "$DEST$OBJECT_DIR/exec.o"
install -o root -g root -m 0644 "$COPY/usr/lib/ostyr/ebpf/LICENSE-exec.o" "$DEST$OBJECT_DIR/.LICENSE-exec.o.new"
mv -f "$DEST$OBJECT_DIR/.LICENSE-exec.o.new" "$DEST$OBJECT_DIR/LICENSE-exec.o"
[ -d "$DEST/usr/local/bin" ] || install -d -o root -g root -m 0755 "$DEST/usr/local/bin"
install -o root -g root -m 0755 "$COPY/usr/local/bin/ostyr-agent-linux" "$DEST/usr/local/bin/.ostyr-agent-linux.new"
mv -f "$DEST/usr/local/bin/.ostyr-agent-linux.new" "$DEST$BINARY"
(cd "$COPY" && sed -e "s# usr/# $DEST/usr/#" SHA256SUMS | sha256sum -c --strict --quiet) || fail "an installed file does not match the stage copy"
stat -c '%n %U:%G %a' "$DEST/usr" "$DEST/usr/lib" "$DEST/usr/lib/ostyr" "$DEST$OBJECT_DIR" "$DEST$OBJECT_DIR/exec.o" "$DEST$BINARY"
