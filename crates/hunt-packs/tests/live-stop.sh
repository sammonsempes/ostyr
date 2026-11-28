#!/bin/bash
# Run as root on the datastore-pair client VM: live stop attacks on ostyr-hunt (T942): a stop under a held table lock, during a connect hang and during a backoff, and the SIGHUP and hostile-name passes.
# Usage: live-stop.sh <bin-dir with ostyr-hunt>
set -euo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
RUN_TIMEOUT_MS=20000
CONNECT_SECONDS=5
STATEMENT_SECONDS=25
PIDS=""
cleanup() {
    for pid in $PIDS; do kill -KILL "$pid" 2>/dev/null || true; done
    iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP 2>/dev/null || true
    iptables -D OUTPUT -p tcp --dport "$CLICKHOUSE_HTTPS_PORT" -j DROP 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT
set -a
# shellcheck source=/dev/null
. "$ENV_FILE"
set +a
umask 077
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
printf '%s' "$CLICKHOUSE_PASSWORD" >"$WORK/ch.password"
cat >"$WORK/pg.yaml" <<EOF
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
connect_timeout_secs: $CONNECT_SECONDS
EOF
cat >"$WORK/ch.yaml" <<EOF
url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
user: $CLICKHOUSE_USER
password_file: $WORK/ch.password
ca_file: $DATASTORE_CA
timeout_ms: $RUN_TIMEOUT_MS
EOF
mkdir "$WORK/packs"
for id in p1 p2; do
    cat >"$WORK/packs/$id.yaml" <<EOF
packs:
  - id: $id
    title: Stop proof $id
    hypothesis: A stop is honoured between statements
    technique: T1059
    source: clickhouse
    query: >-
      SELECT 1 FROM system.one WHERE {tenant:String} != '' AND {window_start:DateTime64(3)} < {window_end:DateTime64(3)}
    schedule_seconds: 300
    window_seconds: 300
    cost:
      max_rows: 1000
      max_seconds: 10
      max_bytes_read: 1048576
    baseline:
      max_matches: 5
EOF
done
printf 'packs: [\n' >"$WORK/packs/$(printf 'bad\n\033[31mname').yaml"
cat >"$WORK/hunt.yaml" <<EOF
pg_settings: $WORK/pg.yaml
clickhouse_settings: $WORK/ch.yaml
packs_dir: $WORK/packs
audit_file: $WORK/audit.log
tenants: [t0, t1, t2, t3, t4, t5, t6, t7, t8, t9]
tick_seconds: 10
EOF
sql() { PGPASSWORD=$POSTGRES_PASSWORD PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -v ON_ERROR_STOP=1 -At "$@"; }

start() {
    : >"$WORK/$1.log"
    "$BIN/ostyr-hunt" "$WORK/hunt.yaml" 2>"$WORK/$1.log" &
    PID=$!
    PIDS="$PIDS $PID"
    for _ in $(seq 1 120); do grep -q serving "$WORK/$1.log" && break; sleep 1; done
    grep -q serving "$WORK/$1.log"
}
stop_timed() {
    local t0 t1
    t0=$(date +%s.%N)
    kill -TERM "$PID"
    wait "$PID" && echo "exit 0" || echo "exit $?"
    t1=$(date +%s.%N)
    echo "stop took $(awk "BEGIN{print $t1 - $t0}") s"
}
sql -c "DELETE FROM hunt_pack_runs WHERE tenant LIKE 't_'" || echo 'no state table yet'

echo "--- A: SIGTERM under a held ACCESS EXCLUSIVE lock on hunt_pack_runs, 10 tenants x 2 packs"
start a
sleep 14
timeout 120 bash -c 'PGPASSWORD=$0 PGSSLROOTCERT=$1 PGSSLMODE=verify-full psql -h $2 -p $3 -U $4 -d $5 -q' "$POSTGRES_PASSWORD" "$DATASTORE_CA" "$DATASTORE_DOMAIN" "$POSTGRES_PORT" "$POSTGRES_USER" "$POSTGRES_DATABASE" <<'SQL' &
BEGIN;
LOCK TABLE hunt_pack_runs IN ACCESS EXCLUSIVE MODE;
SELECT pg_sleep(100);
COMMIT;
SQL
LOCKER=$!
PIDS="$PIDS $LOCKER"
sleep 14
echo "statements waiting on the lock: $(sql -c "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")"
stop_timed
echo "bound: $(( RUN_TIMEOUT_MS / 1000 > CONNECT_SECONDS + STATEMENT_SECONDS ? RUN_TIMEOUT_MS / 1000 : CONNECT_SECONDS + STATEMENT_SECONDS )) s"
grep "hunt tick:" "$WORK/a.log" | tail -2
sql -c "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(100)%' AND pid <> pg_backend_pid()"
wait "$LOCKER" || true
sleep 2

echo "--- B1: SIGTERM during a connect hang (client backend killed, port black-holed)"
start b1
sleep 12
sql -c "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname = '$POSTGRES_DATABASE' AND pid <> pg_backend_pid() AND state <> 'active'" >/dev/null
iptables -I OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
for _ in $(seq 1 60); do grep -q "reconnect failed" "$WORK/b1.log" && break; sleep 1; done
grep -q "reconnect failed" "$WORK/b1.log" || { tail -15 "$WORK/b1.log"; exit 1; }
sleep 11
stop_timed
grep "reconnect failed" "$WORK/b1.log" | head -3
iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP

echo "--- B2: SIGTERM during the backoff pause"
start b2
sleep 12
sql -c "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname = '$POSTGRES_DATABASE' AND pid <> pg_backend_pid() AND state <> 'active'" >/dev/null
iptables -I OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
for _ in $(seq 1 60); do grep -q "reconnect failed" "$WORK/b2.log" && break; sleep 1; done
grep -q "reconnect failed" "$WORK/b2.log" || { tail -15 "$WORK/b2.log"; exit 1; }
stop_timed
iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP

echo "--- E: SIGTERM with the established PostgreSQL connection black-holed (a store statement waits its client cut)"
sql -c "DELETE FROM hunt_pack_runs WHERE tenant LIKE 't_'"
start e
sleep 12
iptables -I OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
sleep 12
stop_timed
iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
echo "bound: $(( CONNECT_SECONDS + STATEMENT_SECONDS )) s"

echo "--- D: SIGTERM during a ClickHouse run (the port is black-holed, the run waits its deadline of $RUN_TIMEOUT_MS ms)"
sql -c "DELETE FROM hunt_pack_runs WHERE tenant LIKE 't_'"
iptables -I OUTPUT -p tcp --dport "$CLICKHOUSE_HTTPS_PORT" -j DROP
start d
sleep 6
stop_timed
iptables -D OUTPUT -p tcp --dport "$CLICKHOUSE_HTTPS_PORT" -j DROP
grep -E "run failed|hunt tick:" "$WORK/d.log" | head -3
echo "rows recorded by the stopped service: $(sql -c "SELECT count(*) FROM hunt_pack_runs WHERE tenant LIKE 't_'")"

echo "--- C: hostile pack file name and a SIGHUP storm with an invalid settings file, then SIGTERM"
start c
sed -i 's/tick_seconds: 10/tick_seconds: 5/' "$WORK/hunt.yaml"
for _ in $(seq 1 50); do kill -HUP "$PID"; done
sleep 3
kill -0 "$PID" && echo "alive after the storm"
echo "denied audit lines: $(grep -c denied "$WORK/audit.log" || true)"
stop_timed
echo "raw ESC bytes in the log: $(grep -c "$(printf '\033')" "$WORK/c.log" || true)"
grep "pack file refused" "$WORK/c.log" | head -2
echo "live-stop done"
