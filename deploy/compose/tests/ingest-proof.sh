#!/usr/bin/env bash
# Usage: cd compose && sudo bash -s -- <nats-box image> < ingest-proof.sh   (run by compose-lab.sh inside the VM, never on the host)
# After the proof agent sent its batch: reads back, as the ClickHouse reader and through psql, what the siem, metrics and metricalerts services stored, then makes each
# service reload on SIGHUP and prints its audit lines. Prints one `key value` line per proof; the caller compares the values.
set -uo pipefail

IMAGE="${1:?usage: ingest-proof.sh <nats-box image>}"
SECRETS="$PWD/secrets"
readonly IMAGE SECRETS
readonly ATTEMPTS=60
readonly RELAY_WINDOW_ROWS=15
readonly PAUSE_SECONDS=5
readonly RELOAD_PAUSE_SECONDS=5
readonly BUSY_HOST=proof-cpu
readonly BUSY_MINUTES=12

reader_query() {
    docker run --rm --network ostyr_default -v "$SECRETS:/s:ro" "$IMAGE" sh -c \
        'curl -sS --max-time 20 --cacert /s/ca.crt -u "reader:$(cat /s/clickhouse_reader_password)" --data-binary "$1" "https://clickhouse:8443/?database=ostyr" 2>&1' _ "$1"
}

alert_count() {
    local script
    script="PGPASSWORD=\"\$(cat /run/pgtls/service_password)\" psql \"host=postgres dbname=ostyr user=ostyr_service sslmode=verify-full sslrootcert=/run/secrets/pg_ca\" -At \
        -c \"select count(*) from alerts where tenant = 'default' and rule_id = 'metric.host.cpu.high' and host_name = '$BUSY_HOST'\""
    docker compose exec -T postgres bash -s <<<"$script" 2>&1
}

# The points of a machine whose processor is at 95 %, one a minute from $1 minutes ago up to now. The password goes through the standard input.
seed_busy() {
    local rows i
    rows="$(for i in $(seq 0 "$1"); do printf "('default','system.cpu.utilization','1','gauge',map('host.id','%s'),now64(3) - INTERVAL %s MINUTE,0.95)," "$BUSY_HOST" "$i"; done)"
    printf 'user = "metrics:%s"\n' "$(cat "$SECRETS/clickhouse_metrics_password")" \
        | docker run -i --rm --network ostyr_default -v "$SECRETS/ca.crt:/ca.crt:ro" "$IMAGE" curl -q --config - -sS --max-time 20 --cacert /ca.crt \
            --data-binary "INSERT INTO metric_samples (tenant, metric, unit, kind, labels, \`@timestamp\`, value) VALUES ${rows%,}" "https://clickhouse:8443/?database=ostyr" 2>&1
}

# The machine goes on sending while the rule waits its ten minutes: a silent one is never judged.
busy_alerts() {
    seed_busy 0 >&2
    alert_count
}

relay_rows() {
    reader_query "SELECT count() FROM metric_samples WHERE tenant = 'default' AND startsWith(metric, 'ostyr.relay.')"
}

wait_for_relay_window() {
    local value="none" _attempt
    for _attempt in $(seq 1 "$ATTEMPTS"); do
        value="$(relay_rows | tr -d '\n')"
        if [[ "$value" =~ ^[0-9]+$ && "$value" -ge "$RELAY_WINDOW_ROWS" ]]; then
            break
        fi
        sleep "$PAUSE_SECONDS"
    done
    printf '%s' "$value"
}

wait_for_rows() {
    local value="none" _attempt
    for _attempt in $(seq 1 "$ATTEMPTS"); do
        value="$("$@" | tr -d '\n')"
        if [[ "$value" =~ ^[0-9]+$ && "$value" -ge 1 ]]; then
            break
        fi
        sleep "$PAUSE_SECONDS"
    done
    printf '%s' "$value"
}

event_rows() {
    reader_query "SELECT count() FROM events WHERE tenant = 'default' AND message = 't853 batch through the relay'"
}

metric_rows() {
    reader_query "SELECT count() FROM metric_samples WHERE tenant = 'default' AND metric = 'system.cpu.utilization'"
}

audit_of() {
    docker run --rm -v "ostyr_$1:/state:ro" "$IMAGE" cat /state/audit.log 2>&1
}

printf 'events_rows %s\n' "$(wait_for_rows event_rows)"
printf 'host_event_rows_in_events %s\n' "$(reader_query "SELECT count() FROM events WHERE event.dataset = 'ostyr.host_metrics'" | tr -d '\n')"
printf 'metric_rows %s\n' "$(wait_for_rows metric_rows)"
printf 'metric_value %s\n' "$(reader_query "SELECT max(value) FROM metric_samples WHERE tenant = 'default' AND metric = 'system.cpu.utilization'" | tr -d '\n')"
printf 'metric_tenants %s\n' "$(reader_query "SELECT groupArray(DISTINCT tenant) FROM metric_samples WHERE metric = 'system.cpu.utilization'" | tr -d '\n')"
printf 'relay_rows_at_least_one_window %s\n' "$(wait_for_relay_window | awk -v need="$RELAY_WINDOW_ROWS" '$1 >= need {print "yes"; next} {print "no " $1}')"
printf 'relay_series %s\n' "$(reader_query "SELECT uniqExact(metric, labels) FROM metric_samples WHERE tenant = 'default' AND startsWith(metric, 'ostyr.relay.')" | tr -d '\n')"
printf 'relay_tenants %s\n' "$(reader_query "SELECT groupArray(DISTINCT tenant) FROM metric_samples WHERE startsWith(metric, 'ostyr.relay.')" | tr -d '\n')"
printf 'relay_names %s\n' "$(reader_query "SELECT groupArray(DISTINCT labels['relay']) FROM metric_samples WHERE startsWith(metric, 'ostyr.relay.')" | tr -d '\n')"
printf 'relay_duplicates %s\n' "$(reader_query "SELECT count() FROM (SELECT metric, labels, \`@timestamp\` FROM metric_samples WHERE startsWith(metric, 'ostyr.relay.') GROUP BY metric, labels, \`@timestamp\` HAVING count() > 1)" | tr -d '\n')"
printf 'seed_busy_reply_bytes %s\n' "$(seed_busy "$BUSY_MINUTES" | wc -c)"
printf 'alert_rows %s\n' "$(wait_for_rows busy_alerts)"
CONFIG="$PWD/config"
BACKUP="$(mktemp -d)"
readonly CONFIG BACKUP
cp -p "$CONFIG/siem-ingest.yaml" "$CONFIG/metrics-ingest.yaml" "$CONFIG/metric-alerts.yaml" "$BACKUP/"
sed -i 's|^nats_consumer: siem-ingest$|nats_consumer: siem-ingest\nmax_batch_age_seconds: 7|' "$CONFIG/siem-ingest.yaml"
sed -i 's|^ingest:$|ingest:\n  max_batch_age_seconds: 7|' "$CONFIG/metrics-ingest.yaml"
sed -i 's|^round_seconds: 30$|round_seconds: 31|' "$CONFIG/metric-alerts.yaml"
./reload.sh siem metrics metricalerts >/dev/null 2>&1 </dev/null
sleep "$RELOAD_PAUSE_SECONDS"
cp -p "$BACKUP/siem-ingest.yaml" "$BACKUP/metrics-ingest.yaml" "$BACKUP/metric-alerts.yaml" "$CONFIG/"
rm -rf "$BACKUP"
./reload.sh siem metrics metricalerts >/dev/null 2>&1 </dev/null
sleep "$RELOAD_PAUSE_SECONDS"
for volume in siemstate metricsstate alertsstate; do
    audit="$(audit_of "$volume")"
    printf '%s_audit_all %s\n' "$volume" "$(grep -c '"tenant":"all"' <<<"$audit")"
    printf '%s_audit_other %s\n' "$volume" "$(grep -v '"tenant":"all"' <<<"$audit" | grep -c '"tenant"')"
    printf '%s_audit_line %s\n' "$volume" "$(grep -m1 '"tenant":"all"' <<<"$audit" | cut -c1-300)"
done
