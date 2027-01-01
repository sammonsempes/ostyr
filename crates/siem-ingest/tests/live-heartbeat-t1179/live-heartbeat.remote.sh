#!/usr/bin/env bash
# Runs as root on the datastore VM of an e2e-linux lab (driven by live-heartbeat.sh): live-heartbeat.remote.sh [all|good|plants|symparent|reload|nats|clickhouse]
set -uo pipefail

readonly WORK=/tmp/t1179
readonly DIR=/var/lib/ostyr/siem-hb
readonly BEAT=$DIR/beat
readonly CONF=/etc/ostyr/ingest-hb.yaml
readonly BASE=/etc/ostyr/ingest.yaml
readonly UNIT=hb-ingest
readonly USER_NAME=ostyr-siem
readonly MAX_AGE=90
readonly POLLS=60
readonly STEP=3
readonly SETTLE=8
readonly CA=/etc/ostyr-lab/ca.pem
readonly AUDIT=/var/lib/ostyr/siem-ingest/audit.log
readonly NATS_BIN=/usr/local/share/ostyr-lab/client/nats
readonly STALE_WAIT_POLLS=45

stage="${1:-all}"
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
contains() {
    if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found '$2'"; else echo "FAIL $1: '$2' not in: $3"; failures=$((failures + 1)); fi
}
set -a
source /etc/ostyr-lab/datastore.env
set +a
natsadmin() {
    "$NATS_BIN" --server "tls://datastore.lab.test:$NATS_PORT" --tlsfirst --tlsca "$CA" --user "$NATS_USER" --password "$NATS_PASSWORD" "$@"
}
health() { /usr/local/bin/ostyr-healthcheck file-age "$BEAT" "$MAX_AGE" 2>&1 | head -n 1 || true; }
kind() { stat -c '%F' "$BEAT" 2>/dev/null || echo none; }
started_at=0
logs() { journalctl -u "$UNIT" --since "@$started_at" --no-pager -o cat 2>/dev/null | tail -n 40; }
unit_failed() { if journalctl -u "$UNIT" --since "@$started_at" --no-pager 2>/dev/null | grep -q "status=1/FAILURE"; then echo exit-1; else echo other; fi; }
active() { systemctl is-active "$UNIT" 2>/dev/null || true; }
wait_health() {
    local wanted="$1" polls="${2:-$POLLS}" got=''
    for _ in $(seq "$polls"); do
        got="$(health)"
        [[ "$got" == "$wanted" ]] && break
        sleep "$STEP"
    done
    check "healthcheck $3" "$wanted" "$got"
}
wait_inactive() {
    for _ in $(seq "$POLLS"); do
        [[ "$(active)" != active && "$(active)" != activating ]] && break
        sleep 1
    done
}
stop_service() {
    systemctl stop "$UNIT" 2>/dev/null || true
    systemctl reset-failed "$UNIT" 2>/dev/null || true
}
make_conf() {
    cp -p "$BASE" "$CONF"
    printf 'heartbeat_file: %s\n%s' "${1:-$BEAT}" "${2:-}" >>"$CONF"
}
start_service() {
    systemctl stop ostyr-siem-ingest 2>/dev/null || true
    stop_service
    started_at="$(date +%s)"
    systemd-run --quiet --collect --unit "$UNIT" -p "User=$USER_NAME" -p Restart=no -E RUST_LOG=info /usr/local/bin/ostyr-siem-ingest "${1:-$CONF}"
}
fresh_dir() {
    stop_service
    rm -rf "$DIR"
    install -d -o "$USER_NAME" -g "$USER_NAME" -m 700 "$DIR"
}
publish() { natsadmin pub events.lab "$1" --count "${2:-1}" >/dev/null 2>&1; }
event='{"@timestamp":"2026-12-07T10:00:00Z","ecs":{"version":"8.11"},"event":{"id":"hb{{Count}}","kind":"event"},"host":{"name":"hb1"}}'
cleanup() {
    iptables -D INPUT -p tcp --dport 8443 -j DROP 2>/dev/null || true
    systemctl start nats-server 2>/dev/null || true
    stop_service
    rm -f "$CONF"
    systemctl start ostyr-siem-ingest 2>/dev/null || true
}
trap cleanup EXIT

install -m 755 "$WORK/ostyr-siem-ingest" "$WORK/ostyr-healthcheck" /usr/local/bin/
natsadmin stream info events >/dev/null || { echo "FAIL the events stream is not reachable"; exit 1; }

if [[ "$stage" == all || "$stage" == good ]]; then
    echo "=== good: first touch after the first cycle, private empty file, hostile events change nothing"
    fresh_dir
    make_conf "$BEAT" $'max_message_bytes: 4000\n'
    check "no file before the start" none "$(kind)"
    start_service
    wait_health ok "$POLLS" "after the start"
    ls -ln "$BEAT"
    check "kind and size" "regular empty file" "$(kind)"
    check "mode and owner" "600 $(id -u "$USER_NAME")" "$(stat -c '%a %u' "$BEAT")"
    publish "$event" 3
    publish '{"@timestamp":' 1
    big="$(head -c 5000 /dev/zero | tr '\0' a)"
    publish "{\"@timestamp\":\"2026-12-07T10:00:00Z\",\"ecs\":{\"version\":\"8.11\"},\"event\":{\"kind\":\"event\"},\"message\":\"$big\"}" 1
    sleep "$SETTLE"
    check "service alive after a malformed and an oversize event" active "$(active)"
    check "healthcheck after hostile events" ok "$(health)"
    contains "oversize dead letter grouped in the log" "oversize" "$(logs)"
    contains "malformed dead letter grouped in the log" "not_ecs" "$(logs)"
fi

if [[ "$stage" == all || "$stage" == plants ]]; then
    echo "=== plants at start"
    fresh_dir
    mkfifo "$BEAT"
    chown "$USER_NAME:$USER_NAME" "$BEAT"
    make_conf
    start_service
    wait_health ok "$POLLS" "after a planted FIFO"
    check "FIFO replaced" "regular empty file" "$(kind)"

    fresh_dir
    audit_inode="$(stat -c %i "$AUDIT")"
    audit_size_before="$(stat -c %s "$AUDIT")"
    ln -s "$AUDIT" "$BEAT"
    chown -h "$USER_NAME:$USER_NAME" "$BEAT"
    make_conf
    start_service
    wait_health ok "$POLLS" "after a planted symlink to the audit file"
    check "symlink replaced" "regular empty file" "$(kind)"
    check "audit file kept (inode)" "$audit_inode" "$(stat -c %i "$AUDIT")"
    check "audit file kept (not shorter)" yes "$([[ "$(stat -c %s "$AUDIT")" -ge "$audit_size_before" ]] && echo yes || echo no)"

    echo "--- refused at start, protected file untouched"
    for case_name in hardlink-ca hardlink-password nonempty foreign; do
        fresh_dir
        case "$case_name" in
            hardlink-ca)
                ln "$CA" "$BEAT"
                before="$(sha256sum "$CA")"
                target="$CA"
                ;;
            hardlink-password)
                ln /etc/ostyr/clickhouse.password "$BEAT"
                before="$(sha256sum /etc/ostyr/clickhouse.password)"
                target=/etc/ostyr/clickhouse.password
                ;;
            nonempty)
                printf 'x' >"$BEAT"
                chown "$USER_NAME:$USER_NAME" "$BEAT"
                chmod 600 "$BEAT"
                before="$(sha256sum "$BEAT")"
                target="$BEAT"
                ;;
            foreign)
                : >"$BEAT"
                chmod 600 "$BEAT"
                before="$(stat -c '%u %i' "$BEAT")"
                target=''
                ;;
        esac
        make_conf
        start_service
        wait_inactive
        output="$(logs)"
        contains "$case_name refused by name" "heartbeat file" "$output"
        check "$case_name exit status" exit-1 "$(unit_failed)"
        if [[ -n "$target" ]]; then check "$case_name target intact" "$before" "$(sha256sum "$target")"; else check "$case_name file kept" "$before" "$(stat -c '%u %i' "$BEAT")"; fi
    done
fi

if [[ "$stage" == all || "$stage" == symparent ]]; then
    echo "=== a protected file reached through a symlinked parent"
    fresh_dir
    rm -rf /var/lib/ostyr/real2 /var/lib/ostyr/alias2 /var/lib/ostyr/alias-sing
    install -d -o "$USER_NAME" -g "$USER_NAME" -m 700 /var/lib/ostyr/real2
    : >/var/lib/ostyr/real2/ca-empty.pem
    chown "$USER_NAME:$USER_NAME" /var/lib/ostyr/real2/ca-empty.pem
    chmod 600 /var/lib/ostyr/real2/ca-empty.pem
    ln -s /var/lib/ostyr/real2 /var/lib/ostyr/alias2
    ln -s /var/lib/ostyr/siem-ingest /var/lib/ostyr/alias-sing
    make_conf /var/lib/ostyr/alias2/ca-empty.pem
    sed -i 's#^nats_ca_file: .*#nats_ca_file: /var/lib/ostyr/real2/ca-empty.pem#' "$CONF"
    start_service
    wait_inactive
    contains "empty one-link file through an alias refused" "heartbeat_file" "$(logs)"
    check "alias target kept" "yes" "$([[ -e /var/lib/ostyr/real2/ca-empty.pem ]] && echo yes || echo no)"
    make_conf /var/lib/ostyr/alias-sing/beat
    start_service
    wait_inactive
    contains "heartbeat in the audit directory through an alias refused" "heartbeat_file" "$(logs)"
    check "no file in the audit directory" no "$([[ -e /var/lib/ostyr/siem-ingest/beat ]] && echo yes || echo no)"
    make_conf "$AUDIT"
    start_service
    wait_inactive
    contains "heartbeat equal to the audit file refused" "heartbeat_file" "$(logs)"
    rm -rf /var/lib/ostyr/real2 /var/lib/ostyr/alias2 /var/lib/ostyr/alias-sing
fi

if [[ "$stage" == all || "$stage" == reload ]]; then
    echo "=== a reload changing heartbeat_file is refused and audited"
    fresh_dir
    make_conf
    start_service
    wait_health ok "$POLLS" "before the reload"
    sed -i "s#^heartbeat_file: .*#heartbeat_file: $DIR/other#" "$CONF"
    systemctl kill -s HUP "$UNIT"
    sleep "$SETTLE"
    audit="$(grep 'config.reload' /var/lib/ostyr/siem-ingest/audit.log | tail -n 1)"
    contains "audited denied" denied "$audit"
    check "no file at the new path" no "$([[ -e $DIR/other ]] && echo yes || echo no)"
    check "service alive" active "$(active)"
    check "healthcheck still ok" ok "$(health)"
fi

if [[ "$stage" == all || "$stage" == nats ]]; then
    echo "=== NATS stopped: the file goes stale, the process stays up, and comes back"
    fresh_dir
    make_conf
    start_service
    wait_health ok "$POLLS" "before NATS stops"
    nats_unit="$(systemctl list-units --type=service --no-legend | awk '{print $1}' | grep -i nats | head -n 1)"
    echo "NATS unit: $nats_unit"
    systemctl stop "$nats_unit"
    wait_health stale "$STALE_WAIT_POLLS" "with NATS stopped"
    check "process alive with NATS stopped" active "$(active)"
    contains "unreached store logged by fixed label" "nats" "$(logs)"
    systemctl start "$nats_unit"
    wait_health ok "$((POLLS * 2))" "after NATS is back"
fi

if [[ "$stage" == all || "$stage" == clickhouse ]]; then
    echo "=== ClickHouse dropped by iptables while events flow: stale, alive, back"
    fresh_dir
    make_conf
    start_service
    wait_health ok "$POLLS" "before the drop"
    (for _ in $(seq 300); do publish "$event" 1; sleep 1; done) &
    publisher=$!
    sleep "$SETTLE"
    iptables -I INPUT -p tcp --dport 8443 -j DROP
    wait_health stale "$STALE_WAIT_POLLS" "with ClickHouse dropped"
    check "process alive with ClickHouse dropped" active "$(active)"
    contains "store unreached logged" "clickhouse" "$(logs)"
    iptables -D INPUT -p tcp --dport 8443 -j DROP
    wait_health ok "$((POLLS * 2))" "after ClickHouse is back"
    kill "$publisher" 2>/dev/null || true
    wait "$publisher" 2>/dev/null || true
fi

echo "failures: $failures"
[[ "$failures" -eq 0 ]]
