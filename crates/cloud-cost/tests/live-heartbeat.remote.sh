#!/usr/bin/env bash
# Runs on the client VM of a datastore-pair lab after live-service.sh setup: live-heartbeat.remote.sh <prep|good|badkey|inside|symca|flink|svclink|leaflink|credlink|credreload|pg-start|pg-wait-stale|pg-wait-fresh|leak> (driven by live-heartbeat.sh).
set -euo pipefail

readonly DIR=/tmp/t989b
readonly CA=/etc/ostyr-lab/ca.pem
readonly S3_URL=https://datastore.lab.test:3910
readonly CURL_CONNECT_TIMEOUT=5
readonly CURL_MAX_TIME=60
readonly WAIT_POLLS=150
readonly WAIT_SECONDS=2
readonly MAX_AGE_SECONDS=150
readonly STILL_SECONDS=20

cd "$DIR"
stage="${1:?stage}"
month="$(date -u +%Y-%m)"
heartbeat="/tmp/t989b-hb/hb"
fail() { printf 'FAIL %s\n' "$1" >&2; exit 1; }
ok() { printf 'ok %s\n' "$1"; }
expect() { [[ "$2" == "$3" ]] || fail "$1: got '$2', wanted '$3'"; ok "$1 = $3"; }
health() { ./ostyr-healthcheck file-age "$heartbeat" "$MAX_AGE_SECONDS" || true; }
s3put() {
    curl -sS --fail --connect-timeout "$CURL_CONNECT_TIMEOUT" --max-time "$CURL_MAX_TIME" --cacert "$CA" --aws-sigv4 "aws:amz:garage:s3" \
        --user "$(sudo cat /etc/ostyr-lab/s3-access-key):$(sudo cat /etc/ostyr-lab/s3-secret-key)" -T "$2" "$S3_URL/ostyr/$1" >/dev/null
}
rounds() { grep -c 'round done' service.log || true; }
wait_rounds() {
    local wanted="$1" polls
    for ((polls = 0; polls < WAIT_POLLS; polls++)); do
        [[ "$(rounds)" -ge "$wanted" ]] && return 0
        sleep "$WAIT_SECONDS"
    done
    fail "fewer than $wanted rounds in the log"
}
wait_health() {
    local wanted="$1" polls
    for ((polls = 0; polls < WAIT_POLLS; polls++)); do
        [[ "$(health)" == "$wanted" ]] && return 0
        sleep "$WAIT_SECONDS"
    done
    fail "the healthcheck never said '$wanted' (last: '$(health)')"
}
start_service() {
    : >service.log
    ./ostyr-cost service.yaml >/dev/null 2>service.log </dev/null &
    echo $! >service.pid
}
stop_service() {
    local pid polls
    pid="$(cat service.pid)"
    kill -TERM "$pid"
    for ((polls = 0; polls < WAIT_POLLS; polls++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep "$WAIT_SECONDS"
    done
    if kill -0 "$pid" 2>/dev/null; then fail "the service is still running after SIGTERM"; fi
    set +e
    wait "$pid" 2>/dev/null
    exit_code=$?
    set -e
    if [[ "$exit_code" == 127 ]]; then ok "the service ended after SIGTERM (started by an earlier stage)"; else expect "exit code" "$exit_code" 0; fi
}

case "$stage" in
    prep)
        pkill -x ostyr-cost || true
        sleep 2
        chmod 755 "$DIR"
        mkdir -p /tmp/t989b-hb
        chmod 700 /tmp/t989b-hb
        grep -q '^heartbeat_file:' service.yaml || printf 'heartbeat_file: %s\n' "$heartbeat" >>service.yaml
        head -c 64 /dev/urandom >bad.csv.gz
        s3put exports/hb-bad.csv.gz bad.csv.gz
        printf 'BilledCost,BillingCurrency,BillingAccountId,ChargePeriodStart,ServiceName,Tags\n3,USD,a,%s-02T00:00:00Z,compute,\n' "$month" >hb-good.csv
        s3put exports/hb-good.csv hb-good.csv
        cp secrets/acme/s3.key s3.key.good
        printf 'budgets:\n  - name: cloud\n    scope: all\n    monthly: 1000000\n    currency: USD\n    thresholds: [50]\n    daily_change: {factor: 1000, min_amount: 1000000}\n' >budgets.yaml
        ok "prepared: heartbeat_file in service.yaml, a bad gzip object and a good one in the bucket"
        ;;
    good)
        start_service
        wait_rounds 1
        grep 'round done' service.log | head -n 1
        refused="$(grep 'round done' service.log | head -n 1 | grep -o 'permanent_refused [0-9]*' | cut -d' ' -f2)"
        [[ "$refused" -ge 2 ]] || fail "the bad gzip object and the bomb were not both refused alone (permanent_refused $refused)"
        wait_health ok
        ok "healthcheck after a round with a bad gzip object = ok"
        grep 'heartbeat resumed' service.log || fail "no resumed line"
        stop_service
        ;;
    badkey)
        printf 'WRONGACCESS\nWRONGSECRET\n' >secrets/acme/s3.key
        start_service
        wait_rounds 1
        grep 'round done' service.log | head -n 1
        grep -q 'failed_sources \["main"' service.log || fail "the source did not fail"
        expect "healthcheck with a bad S3 key" "$(health)" missing
        grep 'heartbeat paused' service.log || fail "no paused line"
        sleep "$STILL_SECONDS"
        expect "healthcheck still missing after a pause" "$(health)" missing
        stop_service
        cp s3.key.good secrets/acme/s3.key
        chmod 600 secrets/acme/s3.key
        ;;
    inside)
        sed "s|^heartbeat_file:.*|heartbeat_file: $DIR/hb|" service.yaml >inside.yaml
        set +e
        timeout 30 ./ostyr-cost inside.yaml >inside.out 2>&1 </dev/null
        exit_code=$?
        set -e
        expect "exit code with a heartbeat inside the audit directory" "$exit_code" 1
        grep -q 'heartbeat_file' inside.out || fail "the refusal does not name heartbeat_file"
        cat inside.out
        ;;
    symca)
        rm -rf /tmp/t989b-real /tmp/t989b-link
        mkdir /tmp/t989b-real
        cp "$CA" /tmp/t989b-real/target.pem
        ln -s /tmp/t989b-real/target.pem /tmp/t989b-real/ca.pem
        ln -s /tmp/t989b-real /tmp/t989b-link
        sed "s|^ca_file:.*|ca_file: /tmp/t989b-link/ca.pem|" clickhouse.yaml >clickhouse-link.yaml
        chmod 600 clickhouse-link.yaml
        sed "s|^clickhouse_settings:.*|clickhouse_settings: $DIR/clickhouse-link.yaml|; s|^heartbeat_file:.*|heartbeat_file: /tmp/t989b-real/ca.pem|" service.yaml >symca.yaml
        set +e
        timeout 30 ./ostyr-cost symca.yaml >symca.out 2>&1 </dev/null
        exit_code=$?
        set -e
        expect "exit code with a heartbeat at the real path of a symlinked CA directory" "$exit_code" 1
        grep -q 'heartbeat_file' symca.out || fail "the refusal does not name heartbeat_file"
        [[ -L /tmp/t989b-real/ca.pem ]] || fail "the CA symlink was removed"
        ok "the CA symlink is kept"
        cat symca.out
        ;;
    flink)
        rm -rf /tmp/t989b-freal /tmp/t989b-flink
        mkdir /tmp/t989b-freal
        grep '^sources_file:' service.yaml
        src_file="$(sed -n 's|^sources_file: *||p' service.yaml)"
        cp "$src_file" /tmp/t989b-freal/target.yaml
        chmod 600 /tmp/t989b-freal/target.yaml
        ln -s /tmp/t989b-freal/target.yaml /tmp/t989b-freal/sources.yaml
        ln -s /tmp/t989b-freal /tmp/t989b-flink
        sed "s|^sources_file:.*|sources_file: /tmp/t989b-flink/sources.yaml|; s|^heartbeat_file:.*|heartbeat_file: /tmp/t989b-freal/sources.yaml|" service.yaml >flink.yaml
        set +e
        timeout 30 ./ostyr-cost flink.yaml >flink.out 2>&1 </dev/null
        exit_code=$?
        set -e
        expect "exit code with a heartbeat at the real path of a symlinked sources file" "$exit_code" 1
        grep -q 'heartbeat_file' flink.out || fail "the refusal does not name heartbeat_file"
        [[ -L /tmp/t989b-freal/sources.yaml ]] || fail "the sources symlink was removed"
        [[ -s /tmp/t989b-freal/target.yaml ]] || fail "the sources target was changed"
        ok "the sources symlink and its target are kept"
        cat flink.out
        ;;
    svclink)
        rm -rf /tmp/t989b-sreal /tmp/t989b-slink
        mkdir /tmp/t989b-sreal
        cp service.yaml /tmp/t989b-sreal/target.yaml
        ln -s target.yaml /tmp/t989b-sreal/service.yaml
        ln -s /tmp/t989b-sreal /tmp/t989b-slink
        sed -i "s|^heartbeat_file:.*|heartbeat_file: /tmp/t989b-sreal/service.yaml|" /tmp/t989b-sreal/target.yaml
        set +e
        timeout 30 ./ostyr-cost /tmp/t989b-slink/service.yaml >svclink.out 2>&1 </dev/null
        exit_code=$?
        set -e
        expect "exit code with a heartbeat at the real path of a symlinked service file" "$exit_code" 1
        grep -q 'heartbeat_file' svclink.out || fail "the refusal does not name heartbeat_file"
        [[ -L /tmp/t989b-sreal/service.yaml ]] || fail "the service symlink was removed"
        [[ -s /tmp/t989b-sreal/target.yaml ]] || fail "the service target was changed"
        ok "the service symlink and its target are kept"
        cat svclink.out
        ;;
    leaflink)
        rm -rf /tmp/t989b-run
        mkdir -m 700 /tmp/t989b-run
        src_file="$(sed -n 's|^sources_file: *||p' service.yaml)"
        ln -s "$src_file" /tmp/t989b-run/hb
        sed "s|^heartbeat_file:.*|heartbeat_file: /tmp/t989b-run/hb|" service.yaml >leaflink.yaml
        before="$(sha256sum "$src_file")"
        set +e
        timeout 20 ./ostyr-cost leaflink.yaml >leaflink.out 2>&1 </dev/null
        exit_code=$?
        set -e
        expect "exit code of a start with a heartbeat link to a protected file (the timeout ends a running service)" "$exit_code" 124
        expect "the sources file is intact after a start with a heartbeat link to it" "$(sha256sum "$src_file")" "$before"
        [[ ! -L /tmp/t989b-run/hb ]] || fail "the heartbeat link was not removed"
        ok "only the link was removed"
        ;;
    credlink)
        rm -rf /tmp/t989b-cred /tmp/t989b-real-acme
        secrets_dir="$(sed -n 's|^secrets_dir: *||p' "$(sed -n 's|^sources_file: *||p' service.yaml)")"
        [[ -n "$secrets_dir" ]] || fail "no secrets_dir in the sources file"
        mkdir -p /tmp/t989b-cred /tmp/t989b-real-acme
        ln -s /tmp/t989b-real-acme /tmp/t989b-cred/acme
        sed "s|^secrets_dir:.*|secrets_dir: /tmp/t989b-cred|" "$(sed -n 's|^sources_file: *||p' service.yaml)" >/tmp/t989b-cred/sources.yaml
        chmod 600 /tmp/t989b-cred/sources.yaml
        sed "s|^sources_file:.*|sources_file: /tmp/t989b-cred/sources.yaml|; s|^heartbeat_file:.*|heartbeat_file: /tmp/t989b-real-acme/beat|" service.yaml >credlink.yaml
        set +e
        timeout 30 ./ostyr-cost credlink.yaml >credlink.out 2>&1 </dev/null
        exit_code=$?
        set -e
        expect "exit code with a heartbeat beside a credentials file behind a symlinked tenant directory" "$exit_code" 1
        grep -q 'heartbeat_file' credlink.out || fail "the refusal does not name heartbeat_file"
        [[ ! -e /tmp/t989b-real-acme/beat ]] || fail "a heartbeat was written"
        cat credlink.out
        ;;
    credreload)
        start_service
        wait_rounds 1
        wait_health ok
        before="$(stat -c %Y "$heartbeat")"
        mv secrets/acme secrets/acme.orig
        ln -s /tmp/t989b-hb secrets/acme
        sed -i 's|monthly: 1000000|monthly: 1000001|' budgets.yaml
        kill -HUP "$(cat service.pid)"
        sleep "$STILL_SECONDS"
        grep 'denied' audit.log | tail -n 2
        grep -q 'denied' audit.log || fail "the reload through the symlinked tenant directory was not refused and audited"
        kill -0 "$(cat service.pid)" || fail "the service died"
        wait_rounds 2
        after="$(stat -c %Y "$heartbeat")"
        printf 'heartbeat mtime before %s after %s\n' "$before" "$after"
        [[ "$after" -ge "$before" ]] || fail "the heartbeat went backwards"
        stop_service
        rm -f secrets/acme
        mv secrets/acme.orig secrets/acme
        sed -i 's|monthly: 1000001|monthly: 1000000|' budgets.yaml
        ;;
    pg-start)
        start_service
        wait_rounds 1
        wait_health ok
        ok "healthcheck before PostgreSQL stops = ok"
        ;;
    pg-wait-stale)
        wait_health stale
        grep 'store_unreachable' service.log | head -n 1
        before="$(stat -c %Y "$heartbeat")"
        sleep "$STILL_SECONDS"
        expect "the heartbeat does not advance while PostgreSQL is down" "$(stat -c %Y "$heartbeat")" "$before"
        grep -c 'heartbeat paused' service.log | grep -qx 1 || fail "paused was not logged exactly once"
        ;;
    pg-wait-fresh)
        wait_health ok
        grep 'heartbeat resumed' service.log | tail -n 1
        stop_service
        ;;
    leak)
        leaked=0
        for secret in "$(cat pg.password)" "$(cat ch.password)" "$(sed -n 2p secrets/acme/s3.key)"; do
            found="$( (grep -c -F -- "$secret" service.log audit.log || true) | awk -F: '{ total += $2 } END { print total + 0 }')"
            leaked=$((leaked + found))
        done
        expect "log and audit lines holding a secret" "$leaked" 0
        ;;
    *) fail "unknown stage $stage" ;;
esac
