#!/bin/bash -p
# Usage: deploy/agent-linux/docker-logs.sh [--containers-dir <abs path>]      (as root, on the endpoint, after install.sh with a bundle)
# R01CL5: turns the agent's `docker_logs` section on in /etc/ostyr/linux.yaml when Docker's json-file directory exists (default /var/lib/docker/containers).
# The message of every container is then collected as an event: the script says so on every run. An operator's existing docker_logs section is kept as it is.
# It never touches /etc/docker/daemon.json and never switches a log driver. The agent applies the change by live reload, so no restart is needed.
# One flock, in a root-only 0700 directory under /run, serialises runs. A rerun changes nothing. AGENT_INSTALL_ROOT (default empty) prefixes every destination, for the test only.
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 022

readonly USAGE="usage: docker-logs.sh [--containers-dir <absolute path of [A-Za-z0-9._/-], no .. and no component starting with ->]"
readonly DEST="${AGENT_INSTALL_ROOT:-}"
readonly DEFAULT_CONTAINERS_DIR=/var/lib/docker/containers
readonly FLOCK_PROGRAM=/usr/bin/flock
readonly AGENT_CONF="$DEST/etc/ostyr/linux.yaml"
readonly LOCK_DIR="$DEST/run/ostyr-docker-logs"
readonly LOCK_FILE="$LOCK_DIR/lock"
readonly PATH_RE='^/[A-Za-z0-9._/-]+$'
readonly DOTDOT_RE='(^|/)\.\.(/|$)'
readonly MAX_PATH_BYTES=200
temporary_files=()
MADE_TEMPORARY=""

fail() {
    echo "agent-linux-docker-logs: $1" >&2
    exit 1
}

cleanup() {
    local file
    for file in "${temporary_files[@]}"; do rm -f -- "$file"; done
}
trap cleanup EXIT

containers_dir="$DEFAULT_CONTAINERS_DIR"
if [ "$#" -eq 2 ] && [ "$1" = "--containers-dir" ]; then containers_dir="$2"; elif [ "$#" -ne 0 ]; then fail "$USAGE"; fi

path_is_valid() {
    [ "${#1}" -le "$MAX_PATH_BYTES" ] && [[ "$1" =~ $PATH_RE ]] && ! [[ "$1" =~ $DOTDOT_RE ]] && [[ "$1" != *"/-"* ]]
}
path_is_valid "$containers_dir" || fail "the containers directory is outside the grammar: $USAGE"
[ "$(id -u)" -eq 0 ] || fail "run as root"

refuse_link() {
    if [ -L "$1" ]; then fail "$1 is a symbolic link"; fi
}

check_root_file() {
    refuse_link "$1"
    { [ -f "$1" ] && [ "$(stat -c '%u %h' "$1")" = "0 1" ] && [ $((8#$(stat -c %a "$1") & 8#022)) -eq 0 ]; } ||
        fail "$1 is not a regular root-owned file with one link, closed to group and other writes"
}

check_root_dir() {
    refuse_link "$1"
    { [ -d "$1" ] && [ "$(stat -c %u "$1")" -eq 0 ] && [ $((8#$(stat -c %a "$1") & 8#022)) -eq 0 ]; } ||
        fail "$1 is not a root directory closed to group and other writes"
}

make_temporary() {
    local created
    created="$(mktemp "$1/.$2.XXXXXX")"
    temporary_files+=("$created")
    MADE_TEMPORARY="$created"
}

[ -d "$DEST$containers_dir" ] || fail "$containers_dir does not exist: Docker is not installed or uses another data root (pass --containers-dir), nothing was written"

check_root_dir "$(dirname "$AGENT_CONF")"
refuse_link "$LOCK_DIR"
if [ ! -e "$LOCK_DIR" ]; then mkdir -m 0700 -- "$LOCK_DIR"; fi
{ [ -d "$LOCK_DIR" ] && [ "$(stat -c %u:%a "$LOCK_DIR")" = "0:700" ]; } ||
    fail "$LOCK_DIR is not a directory owned by root with mode 700, another user could take the lock: remove it and run again"
refuse_link "$LOCK_FILE"
if [ ! -e "$LOCK_FILE" ]; then (umask 077 && : >"$LOCK_FILE"); fi
{ [ -f "$LOCK_FILE" ] && [ "$(stat -c %u:%a "$LOCK_FILE")" = "0:600" ]; } || fail "$LOCK_FILE is not a regular file owned by root with mode 600"
exec 9>>"$LOCK_FILE"
"$FLOCK_PROGRAM" -n 9 || fail "another docker-logs.sh run holds the lock $LOCK_FILE"
check_root_file "$AGENT_CONF"

if grep -Eq "^[\"']?docker_logs[\"']? *:" "$AGENT_CONF"; then
    echo "agent settings: the existing docker_logs section of $AGENT_CONF was kept (check its enabled and containers_dir)"
else
    agent_owner="$(stat -c %u:%g "$AGENT_CONF")"
    agent_mode="$(stat -c %a "$AGENT_CONF")"
    make_temporary "$(dirname "$AGENT_CONF")" linux.yaml
    new_agent_conf="$MADE_TEMPORARY"
    { cat "$AGENT_CONF"; if [ -n "$(tail -c 1 "$AGENT_CONF")" ]; then echo; fi; printf 'docker_logs:\n  enabled: true\n  containers_dir: %s\n' "$containers_dir"; } >"$new_agent_conf"
    chmod "$agent_mode" "$new_agent_conf"
    chown "$agent_owner" "$new_agent_conf"
    mv -fT "$new_agent_conf" "$AGENT_CONF"
    echo "agent settings: docker_logs section added to $AGENT_CONF (the agent applies it by live reload)"
fi

echo "docker-logs: the message of every container under $containers_dir is collected as an event; to switch it off set docker_logs.enabled: false in $AGENT_CONF (applied by live reload)"
echo "docker-logs: to leave one service out, set docker_logs.exclude_names: [<Compose service>] in $AGENT_CONF (applied by live reload)"
