#!/bin/bash
# Run as root on the datastore-pair client VM: live proof that the hunt heartbeat follows the stores the round reached (F046F) with the real ostyr-healthcheck.
# Usage: live-heartbeat-verdict.sh <bin-dir with ostyr-hunt, ostyr-healthcheck, risk_seed and cases_migrate>
# A frozen process (SIGSTOP) stands for `docker pause`: both stop every thread of the service.
set -euo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
HB_DIR=/run/ostyr-hb
HB=$HB_DIR/beat
MAX_AGE=40
CONNECT_SECONDS=5
PIDS=""
cleanup() {
    for pid in $PIDS; do kill -CONT "$pid" 2>/dev/null || true; kill -KILL "$pid" 2>/dev/null || true; done
    iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP 2>/dev/null || true
    rm -rf "$WORK" "$HB_DIR"
}
trap cleanup EXIT
set -a
# shellcheck source=/dev/null
. "$ENV_FILE"
set +a
umask 077
mkdir -p "$HB_DIR"
chmod 700 "$HB_DIR"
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
timeout_ms: 20000
EOF
cat >"$WORK/module.yaml" <<EOF
name: risk
version: "1"
settings:
  pg_settings: $WORK/pg.yaml
EOF
mkdir "$WORK/packs"
id=p1
cat >"$WORK/packs/$id.yaml" <<EOF
packs:
  - id: $id
    title: Heartbeat proof $id
    hypothesis: The heartbeat follows the rounds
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
write_hunt() {
    cat >"$WORK/hunt.yaml" <<EOF
pg_settings: $WORK/pg.yaml
clickhouse_settings: $WORK/ch.yaml
packs_dir: $WORK/packs
audit_file: $WORK/audit.log
tenants: [t0]
tick_seconds: 10
$1
EOF
}
sql() { PGPASSWORD=$POSTGRES_PASSWORD PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -v ON_ERROR_STOP=1 -At "$@"; }
health() { "$BIN/ostyr-healthcheck" file-age "$HB" "$MAX_AGE" && echo "  healthy (exit 0)" || echo "  unhealthy (exit $?)"; }
health_line() { "$BIN/ostyr-healthcheck" file-age "$HB" "$MAX_AGE" || true; }
start() {
    : >"$WORK/$1.log"
    "$BIN/ostyr-hunt" "$WORK/hunt.yaml" 2>"$WORK/$1.log" &
    PID=$!
    PIDS="$PIDS $PID"
}
wait_serving() {
    for _ in $(seq 1 120); do grep -q serving "$WORK/$1.log" && break; sleep 1; done
    grep -q serving "$WORK/$1.log" || { tail -5 "$WORK/$1.log"; return 1; }
}
stop() {
    kill -TERM "$PID"
    wait "$PID" && echo "  exit 0" || echo "  exit $?"
}
CH_PORT=$CLICKHOUSE_HTTPS_PORT
until_state() {
    local want=$1 cap=$2
    for _ in $(seq 1 "$cap"); do
        if "$BIN/ostyr-healthcheck" file-age "$HB" "$MAX_AGE" >/dev/null 2>&1; then
            [ "$want" = healthy ] && return 0
        else
            [ "$want" = stale ] && return 0
        fi
        sleep 2
    done
    return 1
}
verdict_lines() { grep "store unreached\|stores reached" "$WORK/$1.log" | sed 's/^[^ ]* //' | tail -4 || true; }
port_drop() { iptables -I OUTPUT -p tcp --dport "$1" -j DROP; }
port_allow() {
    iptables -D OUTPUT -p tcp --dport "$1" -j DROP 2>/dev/null || true
    iptables -D INPUT -p tcp --sport "$1" -j DROP 2>/dev/null || true
}
port_drop_both() {
    iptables -I OUTPUT -p tcp --dport "$1" -j DROP
    iptables -I INPUT -p tcp --sport "$1" -j DROP
}
restore_table() { sql -c "ALTER TABLE IF EXISTS hunt_pack_runs_away RENAME TO hunt_pack_runs" >/dev/null 2>&1 || true; }
trap 'port_allow "$POSTGRES_PORT"; port_allow "$CH_PORT"; restore_table; cleanup' EXIT

echo "=== 0. the alerts namespace by risk_seed, the cases namespace by cases_migrate (never by ostyr-hunt)"
: >"$WORK/empty.tsv"
"$BIN/risk_seed" "$WORK/module.yaml" thvd "$WORK/empty.tsv"
"$BIN/cases_migrate" "$WORK/pg.yaml"
write_hunt "heartbeat_file: $HB"
rm -f "$HB"
start v
wait_serving v
sleep 14
echo "--- A: baseline, the rounds reach PostgreSQL: $(health_line)"
health

echo "--- B: PostgreSQL dropped by the firewall while the process lives"
port_drop "$POSTGRES_PORT"
until_state stale 60 && echo "  file stale within the bound (max age $MAX_AGE s): $(health_line)"
echo "  process alive: $(kill -0 "$PID" && echo yes)"
echo "  verdict log lines:"
verdict_lines v
port_allow "$POSTGRES_PORT"
until_state healthy 90 && echo "  back after one reached round: $(health_line)"
health

echo "--- C: every statement refused (the table the round reads is renamed away)"
sql -c "ALTER TABLE hunt_pack_runs RENAME TO hunt_pack_runs_away"
until_state stale 60 && echo "  file stale: $(health_line)"
echo "  process alive: $(kill -0 "$PID" && echo yes)"
verdict_lines v
sql -c "ALTER TABLE hunt_pack_runs_away RENAME TO hunt_pack_runs"
until_state healthy 90 && echo "  back after the table returned: $(health_line)"
health

echo "--- D: a hostile pack ClickHouse refuses for its content never makes the service unhealthy"
cat >"$WORK/packs/p_bad.yaml" <<EOT
packs:
  - id: p_bad
    title: Hostile pack
    hypothesis: A pack the server refuses by content
    technique: T1059
    source: clickhouse
    query: >-
      SELECT nosuchcolumn FROM system.one WHERE {tenant:String} != '' AND {window_start:DateTime64(3)} < {window_end:DateTime64(3)}
    schedule_seconds: 300
    window_seconds: 300
    cost:
      max_rows: 1000
      max_seconds: 10
      max_bytes_read: 1048576
    baseline:
      max_matches: 5
EOT
sleep 25
echo "  after the refused pack ran: $(health_line)"
health
grep "p_bad\|pack refused\|run refused" "$WORK/v.log" | sed 's/^[^ ]* //' | tail -2
rm -f "$WORK/packs/p_bad.yaml"

write_pack() {
    cat >"$WORK/packs/$1.yaml" <<EOT
packs:
  - id: $1
    title: Heartbeat proof $1
    hypothesis: A pack the server answers
    technique: T1059
    source: clickhouse
    query: >-
      $2 AND {tenant:String} != '' AND {window_start:DateTime64(3)} < {window_end:DateTime64(3)}
    schedule_seconds: 300
    window_seconds: 300
    cost:
      max_rows: 1000
      max_seconds: 10
      max_bytes_read: 1048576
    baseline:
      max_matches: 5
EOT
}

echo "--- D2: pack content errors the server answers (60 unknown table, 46 unknown function, a parse failure, a type mismatch, a division by zero) keep the file healthy"
rm -f "$WORK"/packs/p_*.yaml
write_pack p_t60 "SELECT 1 FROM nosuchtable WHERE 1 = 1"
write_pack p_f46 "SELECT nosuchfunction(1) FROM system.one WHERE 1 = 1"
write_pack p_par "SELECT toDate('x') FROM system.one WHERE 1 = 1"
write_pack p_typ "SELECT 1 FROM system.one WHERE 'a' + 1 = 1"
write_pack p_div "SELECT intDiv(1, 0) FROM system.one WHERE 1 = 1"
sleep 25
echo "  after the broken packs ran: $(health_line)"
health
grep "run refused\|pack refused" "$WORK/v.log" | sed 's/^[^ ]* //' | tail -6
rm -f "$WORK"/packs/p_*.yaml

echo "--- F: a wrong ClickHouse password (the settings check is refused): unreached, then back"
write_pack p_pw "SELECT 1 FROM system.one WHERE 1 = 1"
cp "$WORK/ch.password" "$WORK/ch.password.good"
printf '%s' "wrong-$RANDOM" >"$WORK/ch.password"
until_state stale 90 && echo "  file stale: $(health_line)"
verdict_lines v
cp "$WORK/ch.password.good" "$WORK/ch.password"
until_state healthy 120 && echo "  back after the right password: $(health_line)"
health
rm -f "$WORK"/packs/p_*.yaml

echo "--- G: the connection dropped while a pack query runs after a clean check: unreached, then back"
write_pack p_slow "SELECT 1 FROM numbers(3) WHERE sleep(3) = 0"
running() { curl -s --cacert "$DATASTORE_CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "https://$DATASTORE_DOMAIN:$CH_PORT" --data-binary "SELECT count() FROM system.processes WHERE query LIKE '%sleep(3) = 0%' AND query NOT LIKE '%system.processes%'"; }
for _ in $(seq 1 60); do [ "$(running)" = 1 ] && break; sleep 0.5; done
echo "  the pack query is running on the server: $(running)"
port_drop_both "$CH_PORT"
until_state stale 90 && echo "  file stale: $(health_line)" || { echo "FAIL: case G never went stale"; exit 1; }
verdict_lines v
port_allow "$CH_PORT"
until_state healthy 120 && echo "  back after ClickHouse returned: $(health_line)"
health
rm -f "$WORK"/packs/p_*.yaml

echo "--- E: ClickHouse unreachable while a run is due: the round is unreached, the file goes stale, then recovers"
cat >"$WORK/packs/p_down.yaml" <<EOT
packs:
  - id: p_down
    title: Run while ClickHouse is down
    hypothesis: The heartbeat follows ClickHouse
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
EOT
port_drop "$CH_PORT"
until_state stale 90 && echo "  file stale: $(health_line)"
verdict_lines v
port_allow "$CH_PORT"
until_state healthy 120 && echo "  back after ClickHouse returned: $(health_line)"
health
stop
echo "live-heartbeat-verdict done"
