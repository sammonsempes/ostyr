#!/usr/bin/env bash
# Usage: sla-proof.sh <ca-file> <sla-container> <curl-image>   (as root in the compose directory inside the lab VM, after lab-enrol.sh enrolled the test users)
# Live proof of the sla service (V5C5A1). Prints "name value" lines for the caller to compare: the first round and its stored report read through GET /sla/reports, the
# first row policies on the metric tables (the materialized views still fill the rollups, metricalerts still reads and alerts, a row of tenant `other` is visible to reader and
# invisible to slametrics on all four tables), the figures of a seeded month, the mounts, the SIGTERM stop and the secret scan of the logs. Every wait is a capped poll.
set -uo pipefail
umask 077

readonly CA="${1:?usage: sla-proof.sh <ca-file> <sla-container> <curl-image>}"
readonly SLA_CONTAINER="${2:?usage: sla-proof.sh <ca-file> <sla-container> <curl-image>}"
readonly IMAGE="${3:?usage: sla-proof.sh <ca-file> <sla-container> <curl-image>}"
readonly BASE=https://localhost:18443
readonly SECRETS="$PWD/secrets"
readonly ATTEMPTS=90
readonly PAUSE=2
readonly TABLES="metric_samples metric_rollup_1m metric_rollup_1h metric_rollup_1d"
readonly SLA_VOLUME=ostyr_slastate
readonly SECONDS_PER_HOUR=3600
readonly BUSY_HOST=proof-sla
readonly BUSY_MINUTES=12
WORK_DIR="$(mktemp -d)"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

clickhouse_as() {
    docker run --rm --network ostyr_default -v "$SECRETS:/s:ro" "$IMAGE" sh -c \
        'curl -sS --max-time 30 --cacert /s/ca.crt -u "$1:$(cat "/s/$2")" --data-binary "$3" "https://clickhouse:8443/?database=ostyr$4" 2>&1' _ "$1" "$2" "$3" "${4:-}"
}

psql_value() {
    local script
    script="PGPASSWORD=\"\$(cat /run/pgtls/service_password)\" psql \"host=postgres dbname=ostyr user=ostyr_service sslmode=verify-full sslrootcert=/run/secrets/pg_ca\" -At -c \"$1\""
    docker compose exec -T postgres bash -s <<<"$script" 2>&1
}

wait_for_log() {
    local pattern="$1"
    for _ in $(seq 1 "$ATTEMPTS"); do
        if docker logs "$SLA_CONTAINER" 2>&1 | grep -q -E -e "$pattern"; then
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

wait_health() {
    local value=none
    for _ in $(seq 1 "$ATTEMPTS"); do
        value="$(docker inspect --format '{{.State.Health.Status}}' "$SLA_CONTAINER")"
        [[ "$value" != healthy ]] || break
        sleep "$PAUSE"
    done
    printf '%s' "$value"
}

count_as() {
    clickhouse_as "$1" "clickhouse_$1_password" "SELECT count() FROM $2 WHERE metric = '$3' AND tenant = '$4'" | tr -d '\n'
}

stored_reports() {
    psql_value "select count(*) from sla_report where tenant = 'default'"
}

report_ids() {
    sed -n 's/.*"report_id":"\([^"]*\)".*/\1/p' "$1" | head -n 1
}

printf 'sla_round_logged %s\n' "$(wait_for_log 'round done' && printf 1 || printf 0)"
printf 'sla_serving_logged %s\n' "$(docker logs "$SLA_CONTAINER" 2>&1 | grep -c 'serving')"
printf 'sla_health_after_first_round %s\n' "$(wait_health)"
printf 'sla_first_report_stored %s\n' "$(wait_for_value 1 stored_reports)"
printf 'sla_round_done_line %s\n' "$(docker logs "$SLA_CONTAINER" 2>&1 | grep 'round done' | head -n 1 | sed 's/\x1b\[[0-9;]*m//g' | sed 's/^[^ ]* //')"
printf 'sla_failed_rounds %s\n' "$(docker logs "$SLA_CONTAINER" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep 'round done' | grep -c -v 'failed=0')"
lab_login_header lab-analyst "$CA" "$BASE" "$WORK_DIR/analyst"
lab_login_header lab-reader "$CA" "$BASE" "$WORK_DIR/reader"
lab_login_header lab-responder "$CA" "$BASE" "$WORK_DIR/responder"
printf 'list_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/analyst" -o "$WORK_DIR/list.json" -w '%{http_code}' "$BASE/sla/reports")"
report_id="$(report_ids "$WORK_DIR/list.json")"
printf 'list_report_id %s\n' "$report_id"
printf 'get_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/analyst" -o "$WORK_DIR/first.json" -w '%{http_code}' "$BASE/sla/reports/$report_id")"
printf 'get_unknown_services %s\n' "$(grep -o '"availability_percent":null' "$WORK_DIR/first.json" | wc -l)"
printf 'csv_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/analyst" -o "$WORK_DIR/first.csv" -w '%{http_code}' "$BASE/sla/reports/$report_id/csv")"
printf 'reader_list_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/reader" -o /dev/null -w '%{http_code}' "$BASE/sla/reports")"
printf 'responder_list_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/responder" -o /dev/null -w '%{http_code}' "$BASE/sla/reports")"
printf 'no_token_list_status %s\n' "$(curl --silent --cacert "$CA" -o /dev/null -w '%{http_code}' "$BASE/sla/reports")"
printf 'report_files %s\n' "$(docker run --rm -v "$SLA_VOLUME:/s:ro" "$IMAGE" sh -c 'ls /s/reports | grep -v keep | wc -l')"

# Twelve minutes at 95 % of one machine, the same in both tenants: the rule wants ten.
seed_rows() {
    local i
    for i in $(seq 0 "$BUSY_MINUTES"); do
        printf "('%s','system.cpu.utilization','1','gauge',map('host.id','%s'),now64(3) - INTERVAL %s MINUTE,0.95)," "$1" "$BUSY_HOST" "$i"
    done
}
seeded_rows="$(seed_rows default)$(seed_rows other)"
printf 'seed_rows %s\n' "$(clickhouse_as metrics clickhouse_metrics_password "INSERT INTO metric_samples (tenant, metric, unit, kind, labels, \`@timestamp\`, value) VALUES ${seeded_rows%,}" | wc -c)"
for table in $TABLES; do
    printf 'reader_other_%s %s\n' "$table" "$(wait_for_value 1 count_as reader "$table" system.cpu.utilization other)"
    printf 'reader_default_%s %s\n' "$table" "$(count_as reader "$table" system.cpu.utilization default)"
    printf 'slametrics_default_%s %s\n' "$table" "$(count_as slametrics "$table" system.cpu.utilization default)"
    [[ "$(count_as slametrics "$table" system.cpu.utilization default)" == "$(count_as reader "$table" system.cpu.utilization default)" ]] && printf 'default_rows_equal_%s 1\n' "$table" || printf 'default_rows_equal_%s 0\n' "$table"
    printf 'slametrics_other_%s %s\n' "$table" "$(count_as slametrics "$table" system.cpu.utilization other)"
done
printf 'slametrics_events_code %s\n' "$(clickhouse_as slametrics clickhouse_slametrics_password 'SELECT count() FROM events' | sed -n 's/^Code: \([0-9]*\).*/\1/p' | head -n 1)"
printf 'slametrics_insert_code %s\n' "$(clickhouse_as slametrics clickhouse_slametrics_password "INSERT INTO metric_samples (tenant, metric, unit, kind, labels, \`@timestamp\`, value) VALUES ('default','x','1','gauge',map(),now(),1)" | sed -n 's/^Code: \([0-9]*\).*/\1/p' | head -n 1)"
printf 'slametrics_lift_readonly_code %s\n' "$(clickhouse_as slametrics clickhouse_slametrics_password 'SELECT 1' '&readonly=0' | sed -n 's/^Code: \([0-9]*\).*/\1/p' | head -n 1)"
printf 'slametrics_other_tenant_condition %s\n' "$(clickhouse_as slametrics clickhouse_slametrics_password "SELECT count() FROM metric_samples WHERE tenant = 'other' OR 1 = 1 SETTINGS additional_table_filters = {'metric_samples': '1'}" | sed -n 's/^Code: \([0-9]*\).*/\1/p;t;s/^\([0-9]*\)$/count=\1/p' | head -n 1)"
printf 'slametrics_all_rows %s\n' "$(clickhouse_as slametrics clickhouse_slametrics_password 'SELECT count() FROM metric_samples' | tr -d '\n')"
printf 'reader_default_rows %s\n' "$(clickhouse_as reader clickhouse_reader_password "SELECT count() FROM metric_samples WHERE tenant = 'default'" | tr -d '\n')"
printf 'slametrics_filter_override_rows %s\n' "$(clickhouse_as slametrics clickhouse_slametrics_password "SELECT count() FROM metric_samples SETTINGS additional_table_filters = {'metric_samples': '1'}" | tr -d '\n')"
printf 'metricalerts_alert_rows %s\n' "$(wait_for_value 1 psql_value "select count(*) from alerts where tenant = 'default' and rule_id = 'metric.host.cpu.high' and host_name = '$BUSY_HOST'")"
printf 'metricalerts_other_tenant_alerts %s\n' "$(psql_value "select count(*) from alerts where tenant <> 'default' and rule_id = 'metric.host.cpu.high'" | tr -d '\n')"

month_start="$(date -u -d "$(date -u +%Y-%m-01) -1 month" +%F)"
month_start_epoch="$(date -u -d "$month_start" +%s)"
month_end_epoch="$(date -u -d "$(date -u +%Y-%m-01)" +%s)"
hours=$(((month_end_epoch - month_start_epoch) / SECONDS_PER_HOUR))
down_hour=50
rows=""
for i in $(seq 0 $((hours - 1))); do
    value=1
    [[ "$i" -ne "$down_hour" ]] || value=0
    rows="$rows('default','ostyr.synthetic.check.up','1','gauge',map('check','platform-health','kind','http','location','compose'),$((month_start_epoch + i * SECONDS_PER_HOUR)),$value),"
done
printf 'seed_month_rows %s\n' "$(clickhouse_as metrics clickhouse_metrics_password "INSERT INTO metric_samples (tenant, metric, unit, kind, labels, \`@timestamp\`, value) VALUES ${rows%,}" | wc -c)"
printf 'seed_month_rollup_1h %s\n' "$(wait_for_value "$hours" count_as reader metric_rollup_1h ostyr.synthetic.check.up default)"
docker stop "$SLA_CONTAINER" >/dev/null
docker run --rm --user 0 -v "$SLA_VOLUME:/s" "$IMAGE" sh -c 'rm -f /s/state.json /s/reports/*.csv /s/reports/*.json'
printf 'stored_rows_deleted %s\n' "$(psql_value "delete from sla_report where tenant = 'default'" | tr -d '\n')"
docker start "$SLA_CONTAINER" >/dev/null
printf 'second_report_stored %s\n' "$(wait_for_value 1 stored_reports)"
curl --silent --cacert "$CA" -H "@$WORK_DIR/analyst" -o "$WORK_DIR/second.json" "$BASE/sla/reports/$report_id"
printf 'second_report_availability %s\n' "$(grep -o '"name":"[^"]*","objective_percent":"[^"]*","availability_percent":[^,]*' "$WORK_DIR/second.json" | sed 's/"objective_percent":"[^"]*",//' | xargs)"
printf 'second_report_down_seconds %s\n' "$(grep -o '"name":"platform-health"[^}]*' "$WORK_DIR/second.json" | sed -n 's/.*"down_seconds":\([0-9]*\).*/\1/p')"
printf 'second_report_method %s\n' "$(grep -o '"method":"[^"]*"' "$WORK_DIR/second.json" | head -n 1 | cut -c1-160)"

printf 'sla_mounts %s\n' "$(docker inspect --format '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}' "$SLA_CONTAINER" | sort | xargs)"
printf 'sla_restarts %s\n' "$(docker inspect --format '{{.RestartCount}}' "$SLA_CONTAINER")"
printf 'sla_stop_timeout %s\n' "$(docker inspect --format '{{.Config.StopTimeout}}' "$SLA_CONTAINER")"
printf 'sla_health_after_restart %s\n' "$(wait_health)"
started="$(date +%s)"
docker stop "$SLA_CONTAINER" >/dev/null
printf 'sla_stop_seconds %s\n' "$(($(date +%s) - started))"
printf 'sla_exit_code %s\n' "$(docker inspect --format '{{.State.ExitCode}}' "$SLA_CONTAINER")"
printf 'sla_stopped_by_signal %s\n' "$(docker inspect --format '{{.State.OOMKilled}} {{.State.Error}}' "$SLA_CONTAINER" | grep -c -x 'false ')"
docker start "$SLA_CONTAINER" >/dev/null
printf 'sla_user %s\n' "$(docker inspect --format '{{.Config.User}}' "$SLA_CONTAINER")"
leaks=0
for secret in sla_pg_password sla_clickhouse_password clickhouse_slametrics_password pg_service_password; do
    leaks=$((leaks + $(docker logs "$SLA_CONTAINER" 2>&1 | grep -c -F "$(tr -d '\n' <"secrets/$secret")")))
done
printf 'sla_log_secret_hits %s\n' "$leaks"
