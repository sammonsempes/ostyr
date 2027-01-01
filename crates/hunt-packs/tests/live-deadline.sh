#!/bin/bash
# Run as root on the datastore-pair client VM: live proof that a pack outliving the client deadline is refused by name (F049).
# Usage: live-deadline.sh <bin-dir with ostyr-hunt, risk_seed and cases_migrate> [probe]
# `probe` only times the slow query with ClickHouse's own limit, to choose SLOW_ROWS.
set -euo pipefail
BIN=$1
MODE=${2:-run}
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
SLOW_ROWS=${SLOW_ROWS:-2000}
SHORT_MS=${SHORT_MS:-30000}
LONG_MS=${LONG_MS:-61000}
PIDS=""
cleanup() {
    for pid in $PIDS; do kill -KILL "$pid" 2>/dev/null || true; done
    rm -rf "$WORK"
}
trap cleanup EXIT
set -a
# shellcheck source=/dev/null
. "$ENV_FILE"
set +a
umask 077
SLOW_QUERY="SELECT count() FROM numbers($SLOW_ROWS) AS a CROSS JOIN numbers(1000) AS b WHERE length(hex(SHA512(toString(a.number * b.number)))) = 0 AND 'F049SLOW' != '' AND {tenant:String} != '' AND {window_start:DateTime64(3)} < {window_end:DateTime64(3)}"
ch_query() {
    curl -s --cacert "$DATASTORE_CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" --resolve "$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT:$DATASTORE_IP" \
        "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/?max_execution_time=200" --data "$1"
}
if [ "$MODE" = probe ]; then
    start=$(date +%s)
    ch_query "SELECT count() FROM numbers($SLOW_ROWS) AS a CROSS JOIN numbers(1000) AS b WHERE length(hex(SHA512(toString(a.number * b.number)))) = 0"
    echo "slow query with $SLOW_ROWS x 1000 rows: $(($(date +%s) - start)) s"
    exit 0
fi
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
printf '%s' "$CLICKHOUSE_PASSWORD" >"$WORK/ch.password"
cat >"$WORK/pg.yaml" <<EOF
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
connect_timeout_secs: 5
EOF
write_ch() {
    cat >"$WORK/ch.yaml" <<EOF
url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
user: $CLICKHOUSE_USER
password_file: $WORK/ch.password
ca_file: $DATASTORE_CA
timeout_ms: $1
EOF
}
cat >"$WORK/module.yaml" <<EOF
name: risk
version: "1"
settings:
  pg_settings: $WORK/pg.yaml
EOF
mkdir "$WORK/packs"
cat >"$WORK/packs/a-fast.yaml" <<EOF
packs:
  - id: a-fast
    title: Fast pack
    hypothesis: A fast pack reaches ClickHouse
    technique: T1059
    source: clickhouse
    query: >-
      SELECT 1 FROM system.one WHERE {tenant:String} != '' AND {window_start:DateTime64(3)} < {window_end:DateTime64(3)}
    schedule_seconds: 300
    window_seconds: 300
    cost: {max_rows: 1000, max_seconds: 10, max_bytes_read: 1048576}
    baseline: {max_matches: 5}
EOF
cat >"$WORK/packs/b-slow.yaml" <<EOF
packs:
  - id: b-slow
    title: Slow pack
    hypothesis: A slow pack outlives the client deadline
    technique: T1059
    source: clickhouse
    query: >-
      $SLOW_QUERY
    schedule_seconds: 300
    window_seconds: 300
    cost: {max_rows: 10000000, max_seconds: 60, max_bytes_read: 1000000000}
    baseline: {max_matches: 5}
EOF
cat >"$WORK/hunt.yaml" <<EOF
pg_settings: $WORK/pg.yaml
clickhouse_settings: $WORK/ch.yaml
packs_dir: $WORK/packs
audit_file: $WORK/audit.log
tenants: [t0]
tick_seconds: 10
EOF
sql() { PGPASSWORD=$POSTGRES_PASSWORD PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -v ON_ERROR_STOP=1 -At "$@"; }
slow_in_log() { ch_query "SYSTEM FLUSH LOGS" >/dev/null; ch_query "SELECT count() FROM system.query_log WHERE query LIKE '%F049SLOW%' AND query NOT LIKE '%query_log%' AND event_time > now() - 600 AND type = 'QueryStart'"; }
start() {
    "$BIN/ostyr-hunt" "$WORK/hunt.yaml" 2>"$WORK/$1.log" &
    PID=$!
    PIDS="$PIDS $PID"
}
wait_log() {
    for _ in $(seq 1 "$3"); do grep -q "$2" "$WORK/$1.log" && break; sleep 1; done
    grep -q "$2" "$WORK/$1.log" || { echo "  never saw '$2'"; tail -8 "$WORK/$1.log"; }
}
stop() {
    kill -TERM "$PID"
    wait "$PID" && echo "  exit 0" || echo "  exit $?"
}
: >"$WORK/empty.tsv"
"$BIN/risk_seed" "$WORK/module.yaml" thdl "$WORK/empty.tsv"
"$BIN/cases_migrate" "$WORK/pg.yaml"
BEFORE=$(slow_in_log)

echo "--- A: the slow pack against timeout_ms $SHORT_MS: it is refused by name, ClickHouse never sees it, the fast pack runs and reaches ClickHouse"
write_ch "$SHORT_MS"
start a
wait_log a "hunt tick:" 90
sleep 12
grep -E "hunt run failed|hunt tick:|heartbeat|unreached|reached" "$WORK/a.log" | sed 's/^[^ ]* //' | sort | uniq -c
echo "  fast pack runs recorded: $(sql -c "SELECT count(*) FROM hunt_pack_runs WHERE tenant = 't0' AND pack_id = 'a-fast'")"
echo "  slow pack runs recorded: $(sql -c "SELECT count(*) FROM hunt_pack_runs WHERE tenant = 't0' AND pack_id = 'b-slow'")"
echo "  slow queries seen by ClickHouse (query_log, started): $(($(slow_in_log) - BEFORE))"

echo "--- B: timeout_ms raised to $LONG_MS by reload: the next tick sends the slow pack"
write_ch "$LONG_MS"
wait_log a "pack b-slow tenant t0: " 25 || true
sleep 60
echo "  slow queries seen by ClickHouse (started): $(($(slow_in_log) - BEFORE))"
grep -E "pack b-slow" "$WORK/a.log" | sed 's/^[^ ]* //' | sort | uniq -c
echo "  slow pack runs recorded: $(sql -c "SELECT count(*) FROM hunt_pack_runs WHERE tenant = 't0' AND pack_id = 'b-slow'")"
stop
echo "live-deadline done"
