#!/usr/bin/env bash
# Usage: bus-heartbeat-proof.sh   (as root in the compose directory inside the lab VM, with the whole stack up and healthy)
# Proves the five file-age healthchecks of siem, metrics, detection, gateway and relay against the real containers and prints "key value" lines: health, the tmpfs
# options read from /proc/<pid>/mountinfo, a frozen process (SIGSTOP, backdated file, SIGCONT) read back as `stale`, `unhealthy` and healthy again, a restart read back
# as `starting` then healthy, and the new refused handshakes in the gateway and relay logs since it started. Every wait is a capped poll on a state.
set -uo pipefail
umask 077

readonly SERVICES="siem:179:65529 metrics:179:65528 detection:262:65526 gateway:125:65534 relay:121:65531"
readonly POLL_ATTEMPTS=120
readonly POLL_PAUSE=5
readonly BACKDATE_SECONDS=10
readonly DIRECTORY=/run/ostyr-heartbeat
readonly PROBE=/usr/local/bin/ostyr-healthcheck

container_of() {
    docker compose --profile passkey ps -q "$1"
}

health_of() {
    docker inspect --format '{{.State.Health.Status}}' "$(container_of "$1")"
}

output_of() {
    docker inspect "$(container_of "$1")" | jq -r '.[0].State.Health.Log[-1].Output // "none"' | tr -d '\n'
}

pid_of() {
    docker inspect --format '{{.State.Pid}}' "$(container_of "$1")"
}

heartbeat_path() {
    printf '/proc/%s/root%s/%s' "$(pid_of "$1")" "$DIRECTORY" "$1"
}

wait_until() {
    for _ in $(seq 1 "$POLL_ATTEMPTS"); do
        if "$@"; then
            return 0
        fi
        sleep "$POLL_PAUSE"
    done
    return 1
}

readonly PROBE_ENDED_TEXT='handshake failed: the connection failed'
readonly PROBE_INTERVAL_SECONDS=30
readonly PROBE_SLACK=2

gateway_refusals() {
    docker logs "$(container_of gateway)" 2>&1 | grep -i -e 'handshake failed' | grep -v -c -i -e "$PROBE_ENDED_TEXT" || true
}

gateway_probe_endings() {
    docker logs "$(container_of gateway)" 2>&1 | grep -c -i -e "$PROBE_ENDED_TEXT" || true
}

relay_refusals() {
    docker logs "$(container_of relay)" 2>&1 | grep -c -E 'refused_total: [1-9]|refused_source: [1-9]|header_failed: [1-9]|connect_failed: [1-9]' || true
}

gateway_refusals_before="$(gateway_refusals)"
gateway_probe_endings_before="$(gateway_probe_endings)"
started_seconds="$(date +%s)"
readonly gateway_probe_endings_before started_seconds
relay_refusals_before="$(relay_refusals)"
readonly gateway_refusals_before relay_refusals_before

is_health() {
    [[ "$(health_of "$1")" == "$2" ]]
}

for triple in $SERVICES; do
    service="${triple%%:*}"
    uid="${triple##*:}"
    age="$(cut -d: -f2 <<<"$triple")"
    wait_until is_health "$service" healthy && printf 'healthy_%s 1\n' "$service" || printf 'healthy_%s 0\n' "$service"
    mount_line="$(awk '$5 == "'"$DIRECTORY"'" {print $6, $(NF-2), $NF}' "/proc/$(pid_of "$service")/mountinfo")"
    printf 'tmpfs_%s %s uid=%s\n' "$service" "$mount_line" "$(docker inspect --format '{{.Config.User}}' "$(container_of "$service")" | cut -d: -f1)"
    printf 'file_%s %s\n' "$service" "$(stat -c '%F %a %u:%g' "$(heartbeat_path "$service")")"
    printf 'probe_%s %s\n' "$service" "$(docker exec "$(container_of "$service")" "$PROBE" file-age "$DIRECTORY/$service" "$age" >/dev/null && echo ok)"
    printf 'uid_%s %s\n' "$service" "$uid"
done

for triple in $SERVICES; do
    service="${triple%%:*}"
    age="$(cut -d: -f2 <<<"$triple")"
    docker kill --signal STOP "$(container_of "$service")" >/dev/null
    touch -d "@$(($(date +%s) - age - BACKDATE_SECONDS))" "$(heartbeat_path "$service")"
done
for triple in $SERVICES; do
    service="${triple%%:*}"
    wait_until is_health "$service" unhealthy && printf 'frozen_unhealthy_%s 1\n' "$service" || printf 'frozen_unhealthy_%s 0\n' "$service"
    printf 'frozen_output_%s %s\n' "$service" "$(output_of "$service")"
    printf 'frozen_running_%s %s\n' "$service" "$(docker inspect --format '{{.State.Running}}' "$(container_of "$service")")"
done
for triple in $SERVICES; do
    service="${triple%%:*}"
    docker kill --signal CONT "$(container_of "$service")" >/dev/null
done
for triple in $SERVICES; do
    service="${triple%%:*}"
    wait_until is_health "$service" healthy && printf 'thawed_healthy_%s 1\n' "$service" || printf 'thawed_healthy_%s 0\n' "$service"
done

for triple in $SERVICES; do
    service="${triple%%:*}"
    docker restart "$(container_of "$service")" >/dev/null
    printf 'restart_health_%s %s\n' "$service" "$(health_of "$service")"
    wait_until is_health "$service" healthy && printf 'restart_healthy_%s 1\n' "$service" || printf 'restart_healthy_%s 0\n' "$service"
done

printf 'gateway_refused_handshakes %s\n' "$(($(gateway_refusals) - gateway_refusals_before))"
probe_bound=$((($(date +%s) - started_seconds) / PROBE_INTERVAL_SECONDS + PROBE_SLACK))
[[ "$(($(gateway_probe_endings) - gateway_probe_endings_before))" -le "$probe_bound" ]] && printf 'gateway_probe_endings_within_bound 1\n' || printf 'gateway_probe_endings_within_bound 0\n'
printf 'relay_refused_connections %s\n' "$(($(relay_refusals) - relay_refusals_before))"

readonly FLOOD_CONNECTIONS=30
readonly FLOOD_HOLD_SECONDS=15
readonly RELAY_PORT=7443
flood_relay() {
    for _ in $(seq 1 "$FLOOD_CONNECTIONS"); do
        (exec 3<>"/dev/tcp/127.0.0.1/$RELAY_PORT" && sleep "$FLOOD_HOLD_SECONDS") 2>/dev/null &
    done
    wait
}

relay_counted_more() {
    [[ "$(relay_refusals)" -gt "$1" ]]
}

relay_refusals_after_probes="$(relay_refusals)"
readonly relay_refusals_after_probes
flood_relay
wait_until relay_counted_more "$relay_refusals_after_probes" && printf 'relay_counter_fires 1\n' || printf 'relay_counter_fires 0\n'
