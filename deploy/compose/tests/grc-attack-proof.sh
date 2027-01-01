#!/usr/bin/env bash
# Usage: grc-attack-proof.sh <ca-file> <grc-container> <attackpaths-container>   (as root in the compose directory inside the lab VM, after lab-enrol.sh enrolled the test users)
# Prints "name value" lines: the reports read back through the platform API as lab-analyst, the round lines in each container log, the mounts of each container
# (destinations, sorted, on one line) and the exit code and stop timeout of each container after a docker stop (SIGTERM), then restarts both.
set -uo pipefail
umask 077

readonly CA="${1:?usage: grc-attack-proof.sh <ca-file> <grc-container> <attackpaths-container>}"
readonly GRC_CONTAINER="${2:?usage: grc-attack-proof.sh <ca-file> <grc-container> <attackpaths-container>}"
readonly ATTACK_CONTAINER="${3:?usage: grc-attack-proof.sh <ca-file> <grc-container> <attackpaths-container>}"
readonly BASE=https://localhost:18443
readonly PAGE_LIMIT=100
readonly ROUND_ATTEMPTS=60
readonly ROUND_PAUSE=2
WORK_DIR="$(mktemp -d)"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

wait_for_log_line() {
    local container="$1" pattern="$2"
    for _ in $(seq 1 "$ROUND_ATTEMPTS"); do
        if docker logs "$container" 2>&1 | grep -q -e "$pattern"; then
            return 0
        fi
        sleep "$ROUND_PAUSE"
    done
    return 1
}

wait_for_log_line "$GRC_CONTAINER" 'grc round done' && printf 'grc_round_logged 1\n' || printf 'grc_round_logged 0\n'
wait_for_log_line "$ATTACK_CONTAINER" 'attack path report failed' && printf 'attack_round_logged 1\n' || printf 'attack_round_logged 0\n'
lab_login_header lab-analyst "$CA" "$BASE" "$WORK_DIR/header"
grc_status="$(curl --silent --cacert "$CA" -H "@$WORK_DIR/header" -o "$WORK_DIR/grc.json" -w '%{http_code}' "$BASE/grc/reports?limit=$PAGE_LIMIT")"
printf 'grc_status %s\n' "$grc_status"
printf 'grc_items %s\n' "$(jq '.items | length' "$WORK_DIR/grc.json")"
printf 'grc_framework %s\n' "$(jq -r '.items[0].framework // "none"' "$WORK_DIR/grc.json")"
grc_id="$(jq -r '.items[0].id // empty' "$WORK_DIR/grc.json")"
if [[ "$grc_id" =~ ^[0-9]+$ ]]; then
    printf 'grc_body_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/header" -o /dev/null -w '%{http_code}' "$BASE/grc/reports/$grc_id")"
else
    printf 'grc_body_status none\n'
fi
attack_status="$(curl --silent --cacert "$CA" -H "@$WORK_DIR/header" -o "$WORK_DIR/attack.json" -w '%{http_code}' "$BASE/attack-paths/reports?limit=$PAGE_LIMIT")"
printf 'attack_status %s\n' "$attack_status"
printf 'attack_items %s\n' "$(jq '.items | length' "$WORK_DIR/attack.json")"
printf 'attack_failed_lines %s\n' "$(docker logs "$ATTACK_CONTAINER" 2>&1 | grep -c 'attack path report failed')"
printf 'attack_failed_tenant_class %s\n' "$(docker logs "$ATTACK_CONTAINER" 2>&1 | grep 'attack path report failed' | grep -c -E 'tenant="?default"? class="?tenant_failed')"
printf 'grc_migration_errors %s\n' "$(docker logs "$GRC_CONTAINER" 2>&1 | grep -c -i -e 'panick' -e 'migration failed' -e 'cannot')"
for label in grc attack; do
    if [[ "$label" == grc ]]; then container="$GRC_CONTAINER"; else container="$ATTACK_CONTAINER"; fi
    printf '%s_mounts %s\n' "$label" "$(docker inspect --format '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}' "$container" | sort | xargs)"
    printf '%s_restarts %s\n' "$label" "$(docker inspect --format '{{.RestartCount}}' "$container")"
done
for label in grc attack; do
    if [[ "$label" == grc ]]; then container="$GRC_CONTAINER"; else container="$ATTACK_CONTAINER"; fi
    printf '%s_stop_timeout %s\n' "$label" "$(docker inspect --format '{{.Config.StopTimeout}}' "$container")"
    docker stop "$container" >/dev/null
    printf '%s_exit_code %s\n' "$label" "$(docker inspect --format '{{.State.ExitCode}}' "$container")"
    printf '%s_stopped_by_signal %s\n' "$label" "$(docker inspect --format '{{.State.OOMKilled}} {{.State.Error}}' "$container" | grep -c -x 'false ')"
    docker start "$container" >/dev/null
done
