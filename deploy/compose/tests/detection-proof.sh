#!/usr/bin/env bash
# Usage: cd compose && sudo bash -s -- <nats-box image> < detection-proof.sh   (run by compose-lab.sh inside the VM, never on the host)
# After the detection durable exists: publishes process events as admin, reads back through psql what detection stored, restarts and reloads it, then attacks
# its NATS account. Prints one `key value` line per proof; the caller compares the values.
set -uo pipefail

IMAGE="${1:?usage: detection-proof.sh <nats-box image>}"
SECRETS="$PWD/secrets"
CONFIG="$PWD/config"
readonly IMAGE SECRETS CONFIG
readonly ATTEMPTS=60
readonly PAUSE_SECONDS=2
readonly RESTART_PAUSE_SECONDS=15
readonly RELOAD_PAUSE_SECONDS=6
readonly MIB=1048576
readonly TWO_MIB=2097152
readonly VIOLATION='permissions violation'
readonly RULE_PATTERN='%tmp-process-seen'
readonly PAYLOAD_MARKER=t981a-payload

now_text() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}

event_json() {
    printf '{"@timestamp":"%s","ecs":{"version":"8.11"},"event":{"id":"%s","kind":"event","category":["process"]},"process":{"executable":"%s"},"host":{"name":"%s"},"tenant":"%s"}' \
        "$(now_text)" "$1" "$2" "$3" "$4"
}

nats_as() {
    local user="$1" password_file="$2" password
    shift 2
    password="$(cat "$SECRETS/$password_file")"
    docker run --rm --network ostyr_default -v "$SECRETS/ca.crt:/ca.crt:ro" "$IMAGE" nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user "$user" --password "$password" "$@" 2>&1
}

big_publish() {
    docker run --rm --network ostyr_default -v "$SECRETS/ca.crt:/ca.crt:ro" -v "$SECRETS/nats_admin_password:/pw:ro" "$IMAGE" sh -c \
        "head -c $1 /dev/zero | tr '\\0' x | nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin --password \"\$(cat /pw)\" pub --force-stdin events.default" 2>&1 \
        | tr '\n' ' ' | cut -c1-200
}

stream_messages() {
    nats_as admin nats_admin_password stream info "$1" --json | sed -n 's/.*"messages": *\([0-9]*\).*/\1/p' | head -n 1
}

sql() {
    local script
    script="PGPASSWORD=\"\$(cat /run/pgtls/service_password)\" psql \"host=postgres dbname=ostyr user=ostyr_service sslmode=verify-full sslrootcert=/run/secrets/pg_ca\" -At -c \"$1\""
    docker compose exec -T postgres bash -s <<<"$script" 2>&1
}

wait_for_alerts() {
    local value="none" _attempt
    for _attempt in $(seq 1 "$ATTEMPTS"); do
        value="$(sql "select count(*) from alerts where tenant = '$1' and rule_id like '$RULE_PATTERN'" | tr -d '\n')"
        if [[ "$value" =~ ^[0-9]+$ && "$value" -ge 1 ]]; then
            break
        fi
        sleep "$PAUSE_SECONDS"
    done
    printf '%s' "$value"
}

violations() {
    grep -c -i "$VIOLATION" <<<"$1"
}

printf 'publish %s\n' "$(nats_as admin nats_admin_password pub events.default "$(event_json t981a-1 "/tmp/$PAYLOAD_MARKER" lab-host default)" | tr '\n' ' ')"
printf 'alert_rows %s\n' "$(wait_for_alerts default)"
printf 'alert_line %s\n' "$(sql "select rule_id || ' ' || severity || ' ' || host_name from alerts where tenant = 'default' and rule_id like '$RULE_PATTERN' limit 1")"
printf 'outbox_rows %s\n' "$(sql "select (select count(*) from alert_outbox o join alerts a on a.tenant = o.tenant and a.id = o.id where a.tenant = 'default' and a.rule_id like '$RULE_PATTERN') + (select count(*) from oncall_alert_details d join alerts a on a.tenant = d.tenant and a.id::text = d.source_alert where a.tenant = 'default' and a.rule_id like '$RULE_PATTERN')")"

docker compose restart detection >/dev/null 2>&1
sleep "$RESTART_PAUSE_SECONDS"
printf 'rows_after_restart %s\n' "$(sql "select count(*) from alerts where tenant = 'default' and rule_id like '$RULE_PATTERN'")"
printf 'checkpoint_files %s\n' "$(docker run --rm -v ostyr_detectionstate:/state:ro "$IMAGE" ls /state/checkpoints 2>&1 | xargs)"

BACKUP="$(mktemp -d)"
readonly BACKUP
cp -p "$CONFIG/detection.yaml" "$CONFIG/detection-rules.yaml" "$BACKUP/"
sed -i 's|^  nats_stream: events$|  nats_stream: events\n  max_batch_age_seconds: 7|' "$CONFIG/detection.yaml"
docker compose kill -s HUP detection >/dev/null 2>&1
sleep "$RELOAD_PAUSE_SECONDS"
cp -p "$BACKUP/detection.yaml" "$CONFIG/detection.yaml"
printf 'title: broken\n  id: [unclosed\n' >"$CONFIG/detection-rules.yaml"
docker compose kill -s HUP detection >/dev/null 2>&1
sleep "$RELOAD_PAUSE_SECONDS"
cp -p "$BACKUP/detection-rules.yaml" "$CONFIG/detection-rules.yaml"
rm -rf "$BACKUP"
docker compose kill -s HUP detection >/dev/null 2>&1
sleep "$RELOAD_PAUSE_SECONDS"
audit="$(docker run --rm -v ostyr_detectionstate:/state:ro "$IMAGE" cat /state/audit.log 2>&1)"
printf 'audit_all %s\n' "$(grep -c '"tenant":"all"' <<<"$audit")"
printf 'audit_other %s\n' "$(grep -v '"tenant":"all"' <<<"$audit" | grep -c '"tenant"')"
printf 'audit_denied %s\n' "$(grep '"tenant":"all"' <<<"$audit" | grep -c -i 'denied')"
printf 'audit_applied %s\n' "$(grep '"tenant":"all"' <<<"$audit" | grep -c 'applied')"
printf 'audit_denied_line %s\n' "$(grep -i -m1 'denied' <<<"$audit" | cut -c1-400)"

nats_as admin nats_admin_password pub events.other "$(event_json t981a-2 "/tmp/$PAYLOAD_MARKER" lab-other default)" >/dev/null
printf 'other_alert_rows %s\n' "$(wait_for_alerts other)"
printf 'default_alert_rows_after_other %s\n' "$(sql "select count(*) from alerts where tenant = 'default' and rule_id like '$RULE_PATTERN'")"
printf 'other_alert_host %s\n' "$(sql "select host_name from alerts where tenant = 'other' and rule_id like '$RULE_PATTERN' limit 1")"

dead_before="$(stream_messages dead)"
nats_as admin nats_admin_password pub events.default '{"hello":"not ecs"}' >/dev/null
sleep "$RESTART_PAUSE_SECONDS"
printf 'dead_not_ecs_added %s\n' "$(($(stream_messages dead) - dead_before))"
printf 'two_mib_publish %s\n' "$(big_publish "$TWO_MIB")"
dead_mid="$(stream_messages dead)"
printf 'one_mib_publish %s\n' "$(big_publish "$MIB")"
sleep "$RESTART_PAUSE_SECONDS"
printf 'dead_one_mib_added %s\n' "$(($(stream_messages dead) - dead_mid))"

events_before_attacks="$(stream_messages events)"
dead_before_attacks="$(stream_messages dead)"
printf 'atk_publish_event %s\n' "$(violations "$(nats_as detection nats_detection_password pub events.default x)")"
printf 'atk_purge %s\n' "$(violations "$(nats_as detection nats_detection_password pub '$JS.API.STREAM.PURGE.events' x)")"
printf 'atk_consumer_create %s\n' "$(violations "$(nats_as detection nats_detection_password pub '$JS.API.CONSUMER.CREATE.events' x)")"
printf 'atk_siem_durable_info %s\n' "$(violations "$(nats_as detection nats_detection_password pub 'JS.EVENTS.API.CONSUMER.INFO.events.siem-ingest' x)")"
printf 'atk_metrics_durable_next %s\n' "$(violations "$(nats_as detection nats_detection_password pub 'JS.EVENTS.API.CONSUMER.MSG.NEXT.events.metrics-ingest' x)")"
printf 'atk_siem_ack %s\n' "$(violations "$(nats_as detection nats_detection_password pub '$JS.ACK.events.siem-ingest.1.1.1.1.1' x)")"
printf 'atk_other_inbox %s\n' "$(violations "$(nats_as detection nats_detection_password sub '_INBOX_siem_ingest.>' --count 1 --timeout 3s)")"
refused_total=0
for api_subject in 'STREAM.DELETE.events' 'STREAM.DELETE.dead' 'STREAM.INFO.events' 'CONSUMER.DELETE.events.detection' 'CONSUMER.DELETE.events.siem-ingest' 'CONSUMER.DELETE.dead.detection'; do
    for prefix in '$JS.API' 'JS.EVENTS.API'; do
        found="$(violations "$(nats_as detection nats_detection_password pub "$prefix.$api_subject" x)")"
        if [[ "$found" -ge 1 ]]; then
            refused_total=$((refused_total + 1))
        fi
    done
done
printf 'atk_api_subjects_refused %s\n' "$refused_total"
nats_as detection nats_detection_password pub 'JS.EVENTS.API.CONSUMER.INFO.events.detection' '' --reply events.victim >/dev/null
nats_as detection nats_detection_password pub 'JS.EVENTS.API.CONSUMER.MSG.NEXT.events.detection' '' --reply events.victim >/dev/null
printf 'events_unchanged %s\n' "$([[ "$(stream_messages events)" == "$events_before_attacks" ]] && echo 1 || echo 0)"
printf 'dead_unchanged %s\n' "$([[ "$(stream_messages dead)" == "$dead_before_attacks" ]] && echo 1 || echo 0)"
printf 'streams_listed %s\n' "$(nats_as admin nats_admin_password stream ls --names | grep -c -x -e events -e dead)"
printf 'durables_listed %s\n' "$(nats_as admin nats_admin_password consumer ls events --names | grep -c -x -e siem-ingest -e metrics-ingest -e detection)"

logs="$(docker compose logs detection 2>&1)"
printf 'log_password_hits %s\n' "$(grep -c -F -e "$(cat "$SECRETS/nats_detection_password")" -e "$(cat "$SECRETS/detection_pg_password")" <<<"$logs")"
printf 'log_payload_hits %s\n' "$(grep -c -F "$PAYLOAD_MARKER" <<<"$logs")"
printf 'log_tail %s\n' "$(tail -n 3 <<<"$logs" | cut -c1-200 | tr '\n' '|')"
