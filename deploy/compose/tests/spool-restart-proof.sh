#!/usr/bin/env bash
# Usage: cd compose && sudo bash -s -- <nats-box image> < spool-restart-proof.sh   (run by compose-lab.sh inside the VM, never on the host)
# Stops the metrics service for 21.5 minutes (long enough for the relay to rotate its spool at least once: the file holds about 28 windows), starts it again, waits for the
# polls that read the backlog, then requires every minute in [stop + 1 window, start - 1 window] that is still inside the reader's 15-minute bound (840 s margin) to be in
# metric_samples (read as the reader). The expected set comes from the clock alone, never from the spool: a window the relay lost cannot hide from it. Prints one `key value`
# line per proof. RESTART_EXTRA_WINDOW (a mutant hook of the proof, 0 in the lab) adds one window that never existed to the expected set, to show the check fails on a missing window.
set -uo pipefail

IMAGE="${1:?usage: spool-restart-proof.sh <nats-box image>}"
SECRETS="$PWD/secrets"
readonly IMAGE SECRETS
readonly DOWNTIME_SECONDS=1290
readonly CATCH_UP_SECONDS=40
readonly WINDOW_SECONDS=60
readonly BOUND_SECONDS=840
readonly DUPLICATE_SECONDS=960
readonly EXTRA_WINDOW="${RESTART_EXTRA_WINDOW:-0}"

reader_query() {
    docker run --rm --network ostyr_default -v "$SECRETS:/s:ro" "$IMAGE" sh -c \
        'curl -sS --max-time 20 --cacert /s/ca.crt -u "reader:$(cat /s/clickhouse_reader_password)" --data-binary "$1" "https://clickhouse:8443/?database=ostyr" 2>&1' _ "$1"
}

expected_windows() {
    local first last floor minute
    first="$(((${1} / WINDOW_SECONDS + 1) * WINDOW_SECONDS))"
    last="$(((${2} / WINDOW_SECONDS - 1) * WINDOW_SECONDS))"
    floor="$((${2} - BOUND_SECONDS))"
    for minute in $(seq "$first" "$WINDOW_SECONDS" "$last"); do
        if [ "$minute" -ge "$floor" ]; then
            printf '%s\n' "$minute"
        fi
    done
}

stored_windows() {
    reader_query "SELECT DISTINCT toUnixTimestamp(\`@timestamp\`) FROM metric_samples WHERE tenant = 'default' AND metric = 'ostyr.relay.live'" | sort -u
}

stopped_at="$(date +%s)"
docker compose stop metrics >/dev/null 2>&1
sleep "$DOWNTIME_SECONDS"
docker compose start metrics >/dev/null 2>&1
started_at="$(date +%s)"
sleep "$CATCH_UP_SECONDS"
expected="$(expected_windows "$stopped_at" "$started_at")"
if [ "$EXTRA_WINDOW" != 0 ]; then
    expected="$(printf '%s\n%s\n' "$expected" "$((stopped_at + EXTRA_WINDOW))" | sort -u)"
fi
stored="$(stored_windows)"
printf 'restart_windows_expected %s\n' "$(grep -c . <<<"$expected")"
printf 'restart_windows_missing %s\n' "$(comm -23 <(printf '%s\n' "$expected") <(printf '%s\n' "$stored") | grep -c .)"
printf 'restart_duplicates %s\n' "$(reader_query "SELECT count() FROM (SELECT metric, labels, \`@timestamp\` FROM metric_samples WHERE startsWith(metric, 'ostyr.relay.') AND \`@timestamp\` > now() - INTERVAL $DUPLICATE_SECONDS SECOND GROUP BY metric, labels, \`@timestamp\` HAVING count() > 1)" | tr -d '\n')"
