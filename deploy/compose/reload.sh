#!/bin/bash -p
# Usage: sudo deploy/compose/reload.sh <service>...     (root, on the compose host)
# Makes each named service read its settings again: SIGHUP to its own process. The state of the container is read before and after.
# Never "docker kill" or "docker compose kill": Docker then counts the container as stopped by hand and starts it again neither after a crash nor after a reboot. `docker compose restart <service>` repairs that.
set -euo pipefail
PATH=/usr/bin:/bin
SELF="$(/usr/bin/readlink -f -- "${BASH_SOURCE[0]}")"
readonly SELF
if [ "${OSTYR_RELOAD_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_RELOAD_CLEAN=1 /bin/bash -p "$SELF" "$@"
fi
export LC_ALL=C

readonly COMPOSE_DIR="${SELF%/*}"
readonly DOCKER=/usr/bin/docker
readonly TIMEOUT=/usr/bin/timeout
readonly PROC_DIR=/proc
readonly DOCKER_SECONDS=15
readonly SETTLE_SECONDS=2
readonly CGROUP_LINES=64
readonly CONTAINER_ID_RE='^[0-9a-f]{64}$'
readonly PID_RE='^[1-9][0-9]{0,9}$'
readonly NAME_RE='^[a-z][a-z0-9]{0,63}$'
readonly STATE_FORMAT='{{.State.Status}} {{.State.Pid}} {{.State.StartedAt}} {{.RestartCount}}'
readonly RELOADABLE=(
    attackpaths
    certs
    crowdsec
    detection
    gateway
    grc
    hunt
    intel
    metricalerts
    metrics
    oncall
    passkeyenrol
    platform
    playbooks
    relay
    siem
    sla
    statuspage
    synthetic
    vuln
    wafapply
    web
)

say() {
    printf 'reload: %s\n' "$*"
}

complain() {
    printf 'reload: error: %s\n' "$*" >&2
}

docker_bounded() {
    "$TIMEOUT" -s KILL "$DOCKER_SECONDS" "$DOCKER" "$@" </dev/null
}

is_reloadable() {
    local entry unlisted=1
    for entry in "${RELOADABLE[@]}"; do
        [[ "$entry" != "$1" ]] || unlisted=0
    done
    return "$unlisted"
}

check_name() {
    [[ "$1" =~ $NAME_RE ]] || { complain "an argument is not a service name: nothing was reloaded"; return 1; }
    is_reloadable "$1" || { complain "$1 is not a service that reloads on SIGHUP: nothing was reloaded (known: ${RELOADABLE[*]})"; return 1; }
}

container_state() {
    docker_bounded inspect --type container --format "$STATE_FORMAT" "$1"
}

process_is_in_container() {
    local lines
    mapfile -t -n "$CGROUP_LINES" lines 2>/dev/null <"$PROC_DIR/$1/cgroup" || return 1
    [[ "${lines[*]}" == *"$2"* ]]
}

reload_service() {
    local service="$1" id before after status pid
    id="$(docker_bounded compose --profile passkey ps -q "$service")" || { complain "$service: docker compose gave no answer: no signal was sent"; return 1; }
    [[ -n "$id" ]] || { complain "$service has no running container: no signal was sent"; return 1; }
    [[ "$id" =~ $CONTAINER_ID_RE ]] || { complain "$service has no single container: no signal was sent"; return 1; }
    before="$(container_state "$id")" || { complain "$service: its container cannot be read: no signal was sent"; return 1; }
    read -r status pid _ <<<"$before"
    [[ "$status" == running ]] || { complain "$service is not running (${status:-no state}): no signal was sent"; return 1; }
    [[ "$pid" =~ $PID_RE ]] && (( pid > 1 )) || { complain "$service has no usable process id: no signal was sent"; return 1; }
    process_is_in_container "$pid" "$id" || { complain "$service: process $pid is not in its container: no signal was sent"; return 1; }
    kill -HUP "$pid" || { complain "$service: SIGHUP could not be sent to process $pid"; return 1; }
    sleep "$SETTLE_SECONDS"
    after="$(container_state "$id")" || { complain "$service: SIGHUP was sent, but its container cannot be read any more: see its log"; return 1; }
    [[ "$after" == "$before" ]] || { complain "$service stopped or started again after the SIGHUP (before: $before, after: $after): see its log"; return 1; }
    say "SIGHUP sent to $service, still running: its log and its audit say whether the new settings were accepted"
}

[ "$(id -u)" -eq 0 ] || { complain "run as root"; exit 1; }
[ $# -ge 1 ] || { complain "usage: reload.sh <service>... (known: ${RELOADABLE[*]})"; exit 1; }
for name in "$@"; do
    check_name "$name" || exit 1
done
cd -- "$COMPOSE_DIR"
[ -f compose.yaml ] || { complain "no compose.yaml beside $SELF"; exit 1; }
failures=0
for name in "$@"; do
    reload_service "$name" || failures=1
done
exit "$failures"
