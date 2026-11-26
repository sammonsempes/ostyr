#!/usr/bin/env bash
# Usage: deploy/agent-linux/install.sh <stage dir>      (as root, on the endpoint; the stage is the output of deploy/agent-linux/build.sh)
# Installs the agent binary and the kernel object from the stage with root:root owners and modes, each file written beside its name and moved
# over it, after sha256sum -c of the stage; then prints the owner and mode of every path the agent checks.
set -euo pipefail

STAGE="${1:?usage: install.sh <stage dir>}"
readonly OBJECT_DIR=/usr/lib/ostyr/ebpf
readonly BINARY=/usr/local/bin/ostyr-agent-linux

fail() {
    echo "agent-linux-install: $1" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
(cd "$STAGE" && sha256sum -c --quiet SHA256SUMS) || fail "the stage does not match its SHA256SUMS"
install -d -o root -g root -m 0755 /usr/lib/ostyr
install -d -o root -g root -m 0755 "$OBJECT_DIR"
install -o root -g root -m 0644 "$STAGE/usr/lib/ostyr/ebpf/exec.o" "$OBJECT_DIR/.exec.o.new"
mv -f "$OBJECT_DIR/.exec.o.new" "$OBJECT_DIR/exec.o"
install -o root -g root -m 0644 "$STAGE/usr/lib/ostyr/ebpf/LICENSE-exec.o" "$OBJECT_DIR/.LICENSE-exec.o.new"
mv -f "$OBJECT_DIR/.LICENSE-exec.o.new" "$OBJECT_DIR/LICENSE-exec.o"
install -d -o root -g root -m 0755 /usr/local/bin
install -o root -g root -m 0755 "$STAGE/usr/local/bin/ostyr-agent-linux" "/usr/local/bin/.ostyr-agent-linux.new"
mv -f /usr/local/bin/.ostyr-agent-linux.new "$BINARY"
(cd "$STAGE" && sed -e 's# usr/# /usr/#' SHA256SUMS | sha256sum -c --quiet) || fail "an installed file does not match the stage"
stat -c '%n %U:%G %a' /usr /usr/lib /usr/lib/ostyr "$OBJECT_DIR" "$OBJECT_DIR/exec.o" "$BINARY"
