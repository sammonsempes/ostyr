#!/usr/bin/env bash
# Usage: cd compose && sudo bash -s -- <nats-box image> < spool-restart-proof.sh   (run by compose-lab.sh inside the VM, never on the host)
# Stops the metrics service for more than 5 relay windows, starts it again, waits for the polls that read the backlog, then compares the windows still in the spool
# with the windows in metric_samples (read as the reader). Prints one `key value` line per proof. RESTART_EXTRA_WINDOW (a mutant hook of the proof, 0 in the lab) adds one
# window that never existed to the expected set, to show the check fails on a missing window.
set -uo pipefail

IMAGE="${1:?usage: spool-restart-proof.sh <nats-box image>}"
SECRETS="$PWD/secrets"
readonly IMAGE SECRETS
readonly DOWNTIME_SECONDS=330
readonly CATCH_UP_SECONDS=40
readonly NANOS_DIGITS=9
readonly DUPLICATE_SECONDS=960
readonly EXTRA_WINDOW="${RESTART_EXTRA_WINDOW:-0}"

reader_query() {
    docker run --rm --network ostyr_default -v "$SECRETS:/s:ro" "$IMAGE" sh -c \
        'curl -sS --max-time 20 --cacert /s/ca.crt -u "reader:$(cat /s/clickhouse_reader_password)" --data-binary "$1" "https://clickhouse:8443/?database=ostyr" 2>&1' _ "$1"
}

spool_windows() {
    docker run --rm -v ostyr_relayspool:/spool:ro "$IMAGE" cat /spool/samples.jsonl 2>/dev/null \
        | grep '"name":"ostyr.relay.live"' | sed -n 's/.*"@timestamp":\([0-9]*\).*/\1/p' \
        | awk -v after="$1" -v digits="$NANOS_DIGITS" '{ s = substr($1, 1, length($1) - digits); if (s + 0 > after + 0) print s }' | sort -u
}

stored_windows() {
    reader_query "SELECT DISTINCT toUnixTimestamp(\`@timestamp\`) FROM metric_samples WHERE tenant = 'default' AND metric = 'ostyr.relay.live'" | sort -u
}

stopped_at="$(date +%s)"
docker compose stop metrics >/dev/null 2>&1
sleep "$DOWNTIME_SECONDS"
docker compose start metrics >/dev/null 2>&1
sleep "$CATCH_UP_SECONDS"
expected="$(spool_windows "$stopped_at")"
if [ "$EXTRA_WINDOW" != 0 ]; then
    expected="$(printf '%s\n%s\n' "$expected" "$((stopped_at + EXTRA_WINDOW))" | sort -u)"
fi
stored="$(stored_windows)"
printf 'restart_windows_expected %s\n' "$(grep -c . <<<"$expected")"
printf 'restart_windows_missing %s\n' "$(comm -23 <(printf '%s\n' "$expected") <(printf '%s\n' "$stored") | grep -c .)"
printf 'restart_duplicates %s\n' "$(reader_query "SELECT count() FROM (SELECT metric, labels, \`@timestamp\` FROM metric_samples WHERE startsWith(metric, 'ostyr.relay.') AND \`@timestamp\` > now() - INTERVAL $DUPLICATE_SECONDS SECOND GROUP BY metric, labels, \`@timestamp\` HAVING count() > 1)" | tr -d '\n')"
