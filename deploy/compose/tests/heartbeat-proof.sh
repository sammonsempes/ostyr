#!/usr/bin/env bash
# Usage: heartbeat-proof.sh <scratch-dir>   (as root in the compose directory inside the lab VM, with the whole stack up and healthy)
# Proves the seven heartbeat healthchecks against the real containers and prints "key value" lines: health, the tmpfs options read from /proc/<pid>/mountinfo,
# a frozen process (SIGSTOP, then SIGCONT) read back as `stale` and `unhealthy`, a FIFO and a symlink planted in the tmpfs, a restart with PostgreSQL down
# (`missing`, never healthy before the first touch), and a heartbeat path aimed at the settings, pg or audit file. Every wait is a capped poll on a state.
set -uo pipefail
umask 077

readonly SCRATCH="${1:?usage: heartbeat-proof.sh <scratch-dir>}"
mkdir -p "$SCRATCH"
readonly SERVICES="playbooks:645 certs:905 grc:845 attackpaths:150 hunt:5165 oncall:2875 metricalerts:1200"
readonly POLL_ATTEMPTS=240
readonly POLL_PAUSE=5
readonly BACKDATE_SECONDS=10
readonly DIRECTORY=/run/ostyr-heartbeat
readonly PROBE=/usr/local/bin/ostyr-healthcheck
readonly STOP_GRACE=60
readonly LOCK_HOLD_SECONDS=3000
readonly FAST_ATTEMPTS=60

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

uid_of() {
    docker inspect --format '{{.Config.User}}' "$(container_of "$1")" | cut -d: -f1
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

is_health() {
    [[ "$(health_of "$1")" == "$2" ]]
}

is_output() {
    [[ "$(output_of "$1")" == "$2" ]]
}

log_count() {
    docker logs "$(container_of "$1")" 2>&1 | grep -c -F "$2"
}

has_log() {
    [[ "$(log_count "$1" "$2")" -ge "$3" ]]
}

for pair in $SERVICES; do
    service="${pair%%:*}"
    wait_until is_health "$service" healthy && printf 'healthy_%s 1\n' "$service" || printf 'healthy_%s 0\n' "$service"
    uid="$(uid_of "$service")"
    mount_line="$(awk '$5 == "'"$DIRECTORY"'" {print $6, $(NF-2), $NF}' "/proc/$(pid_of "$service")/mountinfo")"
    printf 'tmpfs_%s %s uid=%s\n' "$service" "$mount_line" "$uid"
    printf 'file_%s %s\n' "$service" "$(stat -c '%F %a %u:%g' "$(heartbeat_path "$service")")"
    printf 'probe_%s %s\n' "$service" "$(docker exec "$(container_of "$service")" "$PROBE" file-age "$DIRECTORY/$service" "${pair##*:}")"
done

for pair in $SERVICES; do
    service="${pair%%:*}"
    age="${pair##*:}"
    docker kill --signal STOP "$(container_of "$service")" >/dev/null
    if [[ "$service" != attackpaths ]]; then
        touch -d "@$(($(date +%s) - age - BACKDATE_SECONDS))" "$(heartbeat_path "$service")"
    fi
done
for pair in $SERVICES; do
    service="${pair%%:*}"
    wait_until is_health "$service" unhealthy && printf 'frozen_unhealthy_%s 1\n' "$service" || printf 'frozen_unhealthy_%s 0\n' "$service"
    printf 'frozen_output_%s %s\n' "$service" "$(output_of "$service")"
    printf 'frozen_running_%s %s\n' "$service" "$(docker inspect --format '{{.State.Running}}' "$(container_of "$service")")"
done
for pair in $SERVICES; do
    service="${pair%%:*}"
    docker kill --signal CONT "$(container_of "$service")" >/dev/null
done
for pair in $SERVICES; do
    service="${pair%%:*}"
    wait_until is_health "$service" healthy && printf 'thawed_healthy_%s 1\n' "$service" || printf 'thawed_healthy_%s 0\n' "$service"
done

plant_and_check() {
    local kind="$1" service path restarts_before restarts_after decoy decoy_before decoy_after
    for pair in $SERVICES; do
        service="${pair%%:*}"
        path="$(heartbeat_path "$service")"
        restarts_before="$(docker inspect --format '{{.RestartCount}}' "$(container_of "$service")")"
        printf '%s' "$restarts_before" >"$SCRATCH/restarts-$kind-$service"
        printf '%s' "$(log_count "$service" 'heartbeat touch failing')" >"$SCRATCH/failing-$kind-$service"
        printf '%s' "$(log_count "$service" 'heartbeat touch recovered')" >"$SCRATCH/recovered-$kind-$service"
        docker kill --signal STOP "$(container_of "$service")" >/dev/null
        rm -f "$path"
        if [[ "$kind" == fifo ]]; then
            mkfifo "$path"
        else
            decoy="$(dirname "$path")/decoy-$service"
            : >"$decoy"
            touch -d '@1000000000' "$decoy"
            stat -c '%Y' "$decoy" >"$SCRATCH/decoy-$service"
            ln -s "decoy-$service" "$path"
        fi
        docker kill --signal CONT "$(container_of "$service")" >/dev/null
    done
    for pair in $SERVICES; do
        service="${pair%%:*}"
        wait_until has_log "$service" 'heartbeat touch failing' $(($(cat "$SCRATCH/failing-$kind-$service") + 1)) && printf '%s_failing_logged_%s 1\n' "$kind" "$service" || printf '%s_failing_logged_%s 0\n' "$kind" "$service"
        restarts_after="$(docker inspect --format '{{.RestartCount}}' "$(container_of "$service")")"
        printf '%s_stayed_running_%s %s\n' "$kind" "$service" "$([[ "$restarts_after" == "$(cat "$SCRATCH/restarts-$kind-$service")" && "$(docker inspect --format '{{.State.Running}}' "$(container_of "$service")")" == true ]] && echo 1 || echo 0)"
        printf '%s_probe_%s %s\n' "$kind" "$service" "$(docker exec "$(container_of "$service")" "$PROBE" file-age "$DIRECTORY/$service" "${pair##*:}")"
        if [[ "$kind" == symlink ]]; then
            decoy_before="$(cat "$SCRATCH/decoy-$service")"
            decoy_after="$(stat -c '%Y' "$(dirname "$(heartbeat_path "$service")")/decoy-$service")"
            printf 'symlink_target_untouched_%s %s\n' "$service" "$([[ "$decoy_before" == "$decoy_after" ]] && echo 1 || echo 0)"
        fi
    done
    for pair in $SERVICES; do
        service="${pair%%:*}"
        rm -f "$(heartbeat_path "$service")" "$(dirname "$(heartbeat_path "$service")")/decoy-$service"
    done
    for pair in $SERVICES; do
        service="${pair%%:*}"
        wait_until has_log "$service" 'heartbeat touch recovered' $(($(cat "$SCRATCH/recovered-$kind-$service") + 1)) && printf '%s_recovered_%s 1\n' "$kind" "$service" || printf '%s_recovered_%s 0\n' "$kind" "$service"
        wait_until is_output "$service" ok && printf '%s_ok_again_%s 1\n' "$kind" "$service" || printf '%s_ok_again_%s 0\n' "$kind" "$service"
    done
}

plant_and_check fifo
plant_and_check symlink

psql_postgres() {
    docker compose --profile passkey exec -T postgres psql -U postgres -d ostyr -tA -c "$1"
}

lock_is_held() {
    [[ "$(psql_postgres "SELECT count(*) FROM pg_locks WHERE locktype = 'relation' AND mode = 'AccessExclusiveLock' AND granted AND relation = 'public.schema_migrations'::regclass")" -ge 1 ]]
}

is_starting_and_missing() {
    [[ "$(docker inspect --format '{{.State.Running}} {{.State.Health.Status}}' "$(container_of "$1")")" == 'true starting' \
        && "$(docker exec "$(container_of "$1")" "$PROBE" file-age "$DIRECTORY/$1" 600)" == missing ]]
}

fast_wait_until() {
    local _
    for _ in $(seq 1 "$FAST_ATTEMPTS"); do
        if "$@"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

psql_postgres "BEGIN; LOCK TABLE public.schema_migrations IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep($LOCK_HOLD_SECONDS); COMMIT" >/dev/null 2>&1 &
wait_until lock_is_held && printf 'migrations_table_locked 1\n' || printf 'migrations_table_locked 0\n'
restarts=()
for pair in $SERVICES; do
    service="${pair%%:*}"
    docker restart --time "$STOP_GRACE" "$(container_of "$service")" >/dev/null &
    restarts+=("$!")
done
wait "${restarts[@]}"
for pair in $SERVICES; do
    service="${pair%%:*}"
    fast_wait_until is_starting_and_missing "$service" && printf 'restart_missing_%s 1\n' "$service" || printf 'restart_missing_%s 0\n' "$service"
    printf 'restart_health_%s %s\n' "$service" "$(health_of "$service")"
done
psql_postgres "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE 'BEGIN; LOCK TABLE%' AND pid <> pg_backend_pid()" >/dev/null
for pair in $SERVICES; do
    service="${pair%%:*}"
    wait_until is_health "$service" healthy && printf 'restart_healthy_%s 1\n' "$service" || printf 'restart_healthy_%s 0\n' "$service"
done

refuse_path() {
    local service="$1" binary="$2" user="$3" label="$4" target="$5" scratch="$SCRATCH/refuse-$1-$4" status output before after
    rm -rf "$scratch"
    mkdir -p "$scratch"
    cp -r config "$scratch/config"
    chmod -R a+rX "$SCRATCH"
    sed -i "s|^heartbeat_file: .*\$|heartbeat_file: $target|" "$scratch/config/$6"
    before="$(sha256sum "$scratch/config/$6" | cut -d' ' -f1)"
    output="$(docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true --user "$user:$user" --network none \
        --tmpfs "$DIRECTORY:uid=$user,gid=$user,mode=0700,size=64k" --tmpfs "$7:uid=$user,gid=$user,mode=0700,size=1m" -v "$scratch/config:/etc/ostyr:ro" ostyr-platform:local "/usr/local/bin/$binary" "/etc/ostyr/$6" 2>&1)"
    status=$?
    after="$(sha256sum "$scratch/config/$6" | cut -d' ' -f1)"
    printf 'refuse_%s_%s exit_nonzero=%s names_heartbeat=%s target_unchanged=%s\n' "$service" "$label" "$([[ "$status" -ne 0 ]] && echo 1 || echo 0)" \
        "$(grep -c 'heartbeat_file' <<<"$output")" "$([[ "$before" == "$after" ]] && echo 1 || echo 0)"
}

refuse_path attackpaths ostyr-attack-paths 65522 settings /etc/ostyr/attack-paths.yaml attack-paths.yaml /var/lib/ostyr-attack-paths
refuse_path attackpaths ostyr-attack-paths 65522 pg /etc/ostyr/attack-paths-pg.yaml attack-paths.yaml /var/lib/ostyr-attack-paths
refuse_path attackpaths ostyr-attack-paths 65522 audit /var/lib/ostyr-attack-paths/audit.log attack-paths.yaml /var/lib/ostyr-attack-paths
refuse_path hunt ostyr-hunt 65521 settings /etc/ostyr/hunt.yaml hunt.yaml /var/lib/ostyr-hunt
refuse_path hunt ostyr-hunt 65521 pg /etc/ostyr/hunt-pg.yaml hunt.yaml /var/lib/ostyr-hunt
refuse_path hunt ostyr-hunt 65521 audit /var/lib/ostyr-hunt/audit.log hunt.yaml /var/lib/ostyr-hunt
