#!/usr/bin/env bash
# Usage: reload-proof.sh <nats-box image>   (as root in the compose directory inside the lab VM, with the stack up; never on the host: it kills a service and restarts Docker twice)
# Live proof of reload.sh (R01RL1): an edit of config/intel-feeds.yaml, which only a SIGHUP applies, is taken with one audit record; the service comes back after a crash and after a restart of Docker.
# The control sends the same signal through Docker and must show the fault: the service stays down both times. Prints "name value" lines for the caller to compare. Every wait is a capped poll.
set -uo pipefail

readonly IMAGE="${1:?usage: reload-proof.sh <nats-box image>}"
readonly SERVICE=intel
readonly REFERENCE=sla
readonly STATE_VOLUME=ostyr_intelstate
readonly FEEDS_FILE=config/intel-feeds.yaml
readonly ATTEMPTS=90
readonly PAUSE=2
readonly STEADY_ROUNDS=5
KEEP="$(mktemp)"
readonly KEEP
cp -p "$FEEDS_FILE" "$KEEP"

compose() {
    docker compose --profile passkey "$@" </dev/null
}

put_back() {
    cat "$KEEP" >"$FEEDS_FILE"
    rm -f "$KEEP"
    compose restart "$SERVICE" >/dev/null 2>&1
}
trap put_back EXIT

fact() {
    docker inspect --format "$2" "ostyr-$1-1" 2>/dev/null
}

audits() {
    docker run --rm -v "$STATE_VOLUME:/s:ro" "$IMAGE" cat /s/audit.log | grep -c 'config.reload'
}

# wait_steady <service>: "running" once it runs with one start time for STEADY_ROUNDS looks in a row, else its last state.
wait_steady() {
    local seen="" now same=0
    for _ in $(seq 1 "$ATTEMPTS"); do
        now="$(fact "$1" '{{.State.Status}} {{.State.StartedAt}}')"
        if [[ "$now" == "running "* && "$now" == "$seen" ]]; then same=$((same + 1)); else same=0; fi
        [[ "$same" -lt "$STEADY_ROUNDS" ]] || break
        seen="$now"
        sleep "$PAUSE"
    done
    printf '%s' "${now%% *}"
}

crash() {
    kill -KILL "$(fact "$SERVICE" '{{.State.Pid}}')"
    sleep "$((PAUSE * STEADY_ROUNDS))"
}

restart_docker() {
    systemctl restart docker
    printf '%s_docker %s reference %s\n' "$1" "$(systemctl is-active docker)" "$(wait_steady "$REFERENCE")"
}

compose restart "$REFERENCE" "$SERVICE" >/dev/null 2>&1
printf 'start %s %s\n' "$(wait_steady "$REFERENCE")" "$(wait_steady "$SERVICE")"

printf '== reload.sh\n'
before="$(audits)"
sed -i 's/^    ttl_seconds: 604800$/    ttl_seconds: 604000/' "$FEEDS_FILE"
printf 'edited_lines %s\n' "$(diff "$KEEP" "$FEEDS_FILE" | grep -c '^>')"
same_run="$(fact "$SERVICE" '{{.Id}} {{.State.StartedAt}} {{.State.Pid}}')"
sleep "$((PAUSE * STEADY_ROUNDS))"
printf 'audits_without_a_signal %s\n' "$(($(audits) - before))"
./reload.sh "$SERVICE"
printf 'reload_exit %s\n' "$?"
sleep "$PAUSE"
printf 'reload_audits %s\n' "$(($(audits) - before))"
printf 'reload_same_run %s\n' "$([[ "$same_run" == "$(fact "$SERVICE" '{{.Id}} {{.State.StartedAt}} {{.State.Pid}}')" ]] && printf yes || printf no)"
crash
printf 'reload_then_crash %s\n' "$(wait_steady "$SERVICE")"
./reload.sh "$SERVICE" >/dev/null
restart_docker reload
printf 'reload_then_docker_restart %s\n' "$(wait_steady "$SERVICE")"

printf '== control: the signal through Docker\n'
docker compose kill -s HUP "$SERVICE" >/dev/null 2>&1 </dev/null
crash
printf 'control_then_crash %s\n' "$(fact "$SERVICE" '{{.State.Status}}')"
./reload.sh "$SERVICE" >/dev/null 2>&1
printf 'reload_of_a_stopped_service_exit %s\n' "$?"
compose up -d --no-deps "$SERVICE" >/dev/null 2>&1
printf 'control_started %s\n' "$(wait_steady "$SERVICE")"
docker compose kill -s HUP "$SERVICE" >/dev/null 2>&1 </dev/null
restart_docker control
printf 'control_then_docker_restart %s\n' "$(fact "$SERVICE" '{{.State.Status}}')"

printf '== the repair of the README: restart, then a crash\n'
compose up -d --no-deps "$SERVICE" >/dev/null 2>&1
wait_steady "$SERVICE" >/dev/null
docker compose kill -s HUP "$SERVICE" >/dev/null 2>&1 </dev/null
compose restart "$SERVICE" >/dev/null 2>&1
wait_steady "$SERVICE" >/dev/null
crash
printf 'repaired_then_crash %s\n' "$(wait_steady "$SERVICE")"
./reload.sh postgres >/dev/null 2>&1
printf 'reload_of_postgres_exit %s\n' "$?"
printf 'reload_proof_end 1\n'
