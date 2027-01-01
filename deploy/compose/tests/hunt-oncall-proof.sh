#!/usr/bin/env bash
# Usage: hunt-oncall-proof.sh <ca-file> <hunt-container> <oncall-container> <nats-box image>   (as root in the compose directory inside the lab VM, after lab-enrol.sh enrolled the test users)
# Seeds seven rare process parent-child pairs for the platform tenant and one for tenant `other` as the ClickHouse ingest user, makes the hunt run its windows again, then prints
# "name value" lines: the hunt and on-call lines of each container log, the rows read back through psql and through the platform API as lab-analyst and lab-reader, what the
# `events` ClickHouse user can read of tenant `other`, the mounts of each container, the exit code and the seconds a docker stop (SIGTERM) took, and the lease after a restart.
set -uo pipefail
umask 077

readonly CA="${1:?usage: hunt-oncall-proof.sh <ca-file> <hunt-container> <oncall-container> <nats-box image>}"
readonly HUNT_CONTAINER="${2:?usage: hunt-oncall-proof.sh <ca-file> <hunt-container> <oncall-container> <nats-box image>}"
readonly ONCALL_CONTAINER="${3:?usage: hunt-oncall-proof.sh <ca-file> <hunt-container> <oncall-container> <nats-box image>}"
readonly IMAGE="${4:?usage: hunt-oncall-proof.sh <ca-file> <hunt-container> <oncall-container> <nats-box image>}"
readonly BASE=https://localhost:18443
readonly SECRETS="$PWD/secrets"
readonly PAGE_LIMIT=100
readonly ATTEMPTS=90
readonly PAUSE=2
readonly LEASE_ATTEMPTS=40
readonly SEEDED_PAIRS=7
readonly SEED_AGE='2 hours ago'
WORK_DIR="$(mktemp -d)"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

clickhouse_as() {
    docker run --rm --network ostyr_default -v "$SECRETS:/s:ro" "$IMAGE" sh -c \
        'curl -sS --max-time 20 --cacert /s/ca.crt -u "$1:$(cat "/s/$2")" --data-binary "$3" "https://clickhouse:8443/?database=ostyr" 2>&1' _ "$1" "$2" "$3"
}

psql_value() {
    local script
    script="PGPASSWORD=\"\$(cat /run/pgtls/service_password)\" psql \"host=postgres dbname=ostyr user=ostyr_service sslmode=verify-full sslrootcert=/run/secrets/pg_ca\" -At -c \"$1\""
    docker compose exec -T postgres bash -s <<<"$script" 2>&1
}

wait_for_log() {
    local container="$1" pattern="$2"
    for _ in $(seq 1 "$ATTEMPTS"); do
        if docker logs "$container" 2>&1 | grep -q -E -e "$pattern"; then
            return 0
        fi
        sleep "$PAUSE"
    done
    return 1
}

wait_for_value() {
    local want="$1" value="none"
    shift
    for _ in $(seq 1 "$ATTEMPTS"); do
        value="$("$@" | tr -d '\n')"
        if [[ "$value" =~ ^[0-9]+$ && "$value" -ge "$want" ]]; then
            break
        fi
        sleep "$PAUSE"
    done
    printf '%s' "$value"
}

seed_rows() {
    local tenant="$1" stamp="$2" first="$3" count="$4" rows="" i
    for i in $(seq "$first" $((first + count - 1))); do
        rows="$rows('$stamp','$tenant','t1181-$tenant-$i',['process'],'/usr/bin/t1181-parent-$i','/usr/bin/t1181-child'),"
    done
    clickhouse_as ingest clickhouse_ingest_password \
        "INSERT INTO events (\`@timestamp\`, tenant, \`event.id\`, \`event.category\`, \`process.parent.executable\`, \`process.executable\`) VALUES ${rows%,}"
}

pack_runs() {
    psql_value "select count(*) from hunt_pack_runs where tenant = 'default'"
}

hunt_alerts() {
    psql_value "select count(*) from alerts where tenant = 'default' and rule_id = 'hunt.rare-parent-child'"
}

oncall_has_hunt_alert() {
    psql_value "select count(*) from oncall_alerts where tenant = 'default' and fingerprint = 'alert:$hunt_alert_id'"
}

seeded_at="$(date -u -d "$SEED_AGE" '+%F %T.000')"
printf 'seed_default %s\n' "$(seed_rows default "$seeded_at" 1 "$SEEDED_PAIRS" | wc -c)"
printf 'seed_other %s\n' "$(seed_rows other "$seeded_at" 1 "$SEEDED_PAIRS" | wc -c)"
printf 'rows_default_as_reader %s\n' "$(clickhouse_as reader clickhouse_reader_password "SELECT count() FROM events WHERE event.id LIKE 't1181-default-%'" | tr -d '\n')"
printf 'rows_other_as_reader %s\n' "$(clickhouse_as reader clickhouse_reader_password "SELECT count() FROM events WHERE event.id LIKE 't1181-other-%'" | tr -d '\n')"
printf 'rows_default_as_events %s\n' "$(clickhouse_as events clickhouse_events_password "SELECT count() FROM events WHERE event.id LIKE 't1181-default-%'" | tr -d '\n')"
printf 'rows_other_as_events %s\n' "$(clickhouse_as events clickhouse_events_password "SELECT count() FROM events WHERE event.id LIKE 't1181-other-%'" | tr -d '\n')"
wait_for_log "$HUNT_CONTAINER" 'hunt tick: .* 0 store failed' && printf 'hunt_tick_logged 1\n' || printf 'hunt_tick_logged 0\n'
printf 'hunt_pack_runs_first %s\n' "$(wait_for_value 2 pack_runs)"
printf 'hunt_pack_runs_deleted %s\n' "$(psql_value "delete from hunt_pack_runs where tenant = 'default'" | tr -d '\n')"
printf 'hunt_pack_runs %s\n' "$(wait_for_value 2 pack_runs)"
printf 'hunt_alert_rows %s\n' "$(wait_for_value 1 hunt_alerts)"
printf 'hunt_tick_failed_lines %s\n' "$(docker logs "$HUNT_CONTAINER" 2>&1 | grep 'hunt tick: ' | grep -c -v ' 0 store failed')"
printf 'hunt_other_tenant_findings %s\n' "$(psql_value "select count(*) from hunt_pack_findings where tenant <> 'default'" | tr -d '\n')"
lab_login_header lab-analyst "$CA" "$BASE" "$WORK_DIR/analyst"
lab_login_header lab-reader "$CA" "$BASE" "$WORK_DIR/reader"
printf 'findings_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/analyst" -o "$WORK_DIR/findings.json" -w '%{http_code}' "$BASE/hunts/findings?limit=$PAGE_LIMIT")"
printf 'findings_rare_parent_child %s\n' "$(grep -c 'rare-parent-child' "$WORK_DIR/findings.json")"
wait_for_log "$ONCALL_CONTAINER" 'round: leased=true .*opened:[1-9]' && printf 'oncall_opened_logged 1\n' || printf 'oncall_opened_logged 0\n'
hunt_alert_id="$(psql_value "select id from alerts where tenant = 'default' and rule_id = 'hunt.rare-parent-child' order by created limit 1" | tr -d '\n')"
printf 'oncall_recorded_hunt_alert %s\n' "$(wait_for_value 1 oncall_has_hunt_alert)"
printf 'oncall_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/analyst" -o "$WORK_DIR/oncall.json" -w '%{http_code}' "$BASE/oncall/alerts?limit=$PAGE_LIMIT")"
printf 'oncall_lists_hunt_alert %s\n' "$(grep -c -F "\"fingerprint\":\"alert:$hunt_alert_id\"" "$WORK_DIR/oncall.json")"
printf 'oncall_reader_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/reader" -o /dev/null -w '%{http_code}' "$BASE/oncall/alerts?limit=$PAGE_LIMIT")"
printf 'oncall_no_provider_lines %s\n' "$(docker logs "$ONCALL_CONTAINER" 2>&1 | grep -c -i -e 'provider' -e 'smtp' -e 'transport')"
for label in hunt oncall; do
    if [[ "$label" == hunt ]]; then container="$HUNT_CONTAINER"; else container="$ONCALL_CONTAINER"; fi
    printf '%s_mounts %s\n' "$label" "$(docker inspect --format '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}' "$container" | sort | xargs)"
    printf '%s_restarts %s\n' "$label" "$(docker inspect --format '{{.RestartCount}}' "$container")"
    printf '%s_stop_timeout %s\n' "$label" "$(docker inspect --format '{{.Config.StopTimeout}}' "$container")"
    started="$(date +%s)"
    docker stop "$container" >/dev/null
    printf '%s_stop_seconds %s\n' "$label" "$(($(date +%s) - started))"
    printf '%s_exit_code %s\n' "$label" "$(docker inspect --format '{{.State.ExitCode}}' "$container")"
    printf '%s_stopped_by_signal %s\n' "$label" "$(docker inspect --format '{{.State.OOMKilled}} {{.State.Error}}' "$container" | grep -c -x 'false ')"
    docker start "$container" >/dev/null
done
leased_false=0
leased_true=0
for _ in $(seq 1 "$LEASE_ATTEMPTS"); do
    after="$(docker logs --since 1s "$ONCALL_CONTAINER" 2>&1 | grep -c 'round: leased=false')"
    leased_false=$((leased_false + after))
    if docker logs "$ONCALL_CONTAINER" 2>&1 | tail -n 3 | grep -q 'round: leased=true'; then
        leased_true=1
    fi
    sleep "$PAUSE"
done
printf 'oncall_leased_false_after_restart %s\n' "$leased_false"
printf 'oncall_leased_true_after_restart %s\n' "$leased_true"
