#!/bin/bash
# Run as root on the datastore-pair client VM: live proof of the hunt heartbeat file (T1175) with the real ostyr-healthcheck.
# Usage: live-heartbeat.sh <bin-dir with ostyr-hunt, ostyr-healthcheck, risk_seed and cases_migrate>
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
for id in p1 p2; do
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
done
write_hunt() {
    cat >"$WORK/hunt.yaml" <<EOF
pg_settings: $WORK/pg.yaml
clickhouse_settings: $WORK/ch.yaml
packs_dir: $WORK/packs
audit_file: $WORK/audit.log
tenants: [t0, t1, t2, t3, t4, t5, t6, t7, t8, t9]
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
echo "=== 0. the alerts namespace by risk_seed, the cases namespace by cases_migrate (never by ostyr-hunt)"
: >"$WORK/empty.tsv"
"$BIN/risk_seed" "$WORK/module.yaml" thhb "$WORK/empty.tsv"
"$BIN/cases_migrate" "$WORK/pg.yaml"

echo "--- A: a stale file is removed at start, a connect that never completes never touches"
write_hunt "heartbeat_file: $HB"
: >"$HB"
touch -d '2 hours ago' "$HB"
echo "  before the start: $(health_line)"
iptables -I OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
start a
sleep 3
echo "  3 s into a hung connect: $(health_line)"
test ! -e "$HB" && echo "  file absent: yes"
kill -KILL "$PID" 2>/dev/null || true
iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP

echo "--- B: first touch once serving, healthy while rounds run"
: >"$HB"
touch -d '2 hours ago' "$HB"
start b
wait_serving b
echo "  serving: $(health_line)"
sleep 25
echo "  25 s later: $(health_line)"
health

echo "--- C: a frozen process (the docker pause stand-in) ages past the max age, then recovers"
kill -STOP "$PID"
sleep $((MAX_AGE + 5))
echo "  frozen $((MAX_AGE + 5)) s: $(health_line)"
health
kill -CONT "$PID"
sleep 12
echo "  thawed 12 s: $(health_line)"
health

echo "--- D: a reload changing heartbeat_file is refused and audited, the old file keeps beating"
write_hunt "heartbeat_file: $HB_DIR/other"
kill -HUP "$PID"
sleep 3
echo "  audit lines: $(grep -c denied "$WORK/audit.log" || true)"
grep -c "heartbeat_file can only change with a restart" "$WORK/b.log" || true
test ! -e "$HB_DIR/other" && echo "  other path never created: yes"
write_hunt "heartbeat_file: $HB"
sleep 12
health

echo "--- E: hostile objects planted at the path while serving: refused, logged once, the service keeps running"
plant_and_check() {
    local name=$1
    shift
    rm -f "$HB"
    "$@"
    sleep 25
    echo "  $name: failing lines $(grep -c 'heartbeat touch failing' "$WORK/b.log") alive $(kill -0 "$PID" && echo yes)"
    rm -f "$HB"
    sleep 12
    echo "  $name restored: recovered lines $(grep -c 'heartbeat touch recovered' "$WORK/b.log") $(health_line)"
}
plant_and_check fifo mkfifo -m 600 "$HB"
plant_and_check symlink ln -s /etc/passwd "$HB"
echo secret >"$HB_DIR/target"
plant_and_check hardlink ln "$HB_DIR/target" "$HB"
plant_and_check nonempty bash -c "echo data >'$HB'"
plant_and_check foreign-uid bash -c ": >'$HB'; chown 1000 '$HB'"
grep 'heartbeat touch' "$WORK/b.log" | sed 's/^[^ ]* //' | sort | uniq -c
echo "  secret file untouched: $(cat "$HB_DIR/target")"
echo "  passwd mtime unchanged by the symlink: $(stat -c %y /etc/passwd)"
stop

echo "--- F: at start, a non-empty file, a foreign file and a hard link are refused by name and kept; a FIFO and a symlink are removed"
refuse_at_start() {
    local name=$1
    shift
    rm -f "$HB"
    "$@"
    : >"$WORK/f.log"
    if "$BIN/ostyr-hunt" "$WORK/hunt.yaml" 2>"$WORK/f.log"; then echo "  $name: started (unexpected)"; else echo "  $name: refused: $(tail -1 "$WORK/f.log")"; fi
    ls -l "$HB" 2>&1 | sed 's/^/    /'
}
write_hunt "heartbeat_file: $HB"
refuse_at_start nonempty bash -c "echo data >'$HB'"
refuse_at_start foreign-uid bash -c ": >'$HB'; chown 1000 '$HB'"
refuse_at_start hardlink bash -c "rm -f '$HB_DIR/target'; : >'$HB_DIR/target'; ln '$HB_DIR/target' '$HB'"
rm -f "$HB"
mkfifo -m 600 "$HB"
start g
wait_serving g
echo "  fifo at start removed: $(test -p "$HB" && echo no || echo yes), then $(health_line)"
stop
rm -f "$HB"
ln -s /etc/passwd "$HB"
start h
wait_serving h
echo "  symlink at start removed: $(test -L "$HB" && echo no || echo yes), then $(health_line)"
stop

echo "--- G: the path aimed at the audit file or the settings file is refused at start"
write_hunt "heartbeat_file: $WORK/audit.log"
"$BIN/ostyr-hunt" "$WORK/hunt.yaml" 2>&1 | tail -1 || true
write_hunt "heartbeat_file: $WORK/hunt.yaml"
"$BIN/ostyr-hunt" "$WORK/hunt.yaml" 2>&1 | tail -1 || true

echo "--- H: a stuck round (every statement blocked on a held lock) ages the file past the max age"
write_hunt "heartbeat_file: $HB"
rm -f "$HB"
start s
wait_serving s
sleep 14
echo "  healthy before the lock: $(health_line)"
timeout 150 bash -c 'PGPASSWORD=$0 PGSSLROOTCERT=$1 PGSSLMODE=verify-full psql -h $2 -p $3 -U $4 -d $5 -q' "$POSTGRES_PASSWORD" "$DATASTORE_CA" "$DATASTORE_DOMAIN" "$POSTGRES_PORT" "$POSTGRES_USER" "$POSTGRES_DATABASE" <<'SQL' &
BEGIN;
LOCK TABLE hunt_pack_runs IN ACCESS EXCLUSIVE MODE;
SELECT pg_sleep(90);
COMMIT;
SQL
LOCKER=$!
PIDS="$PIDS $LOCKER"
sleep $((MAX_AGE + 20))
echo "  statements waiting on the lock: $(sql -c "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")"
echo "  $((MAX_AGE + 20)) s into the stuck round: $(health_line)"
health
sql -c "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(90)%' AND pid <> pg_backend_pid()" >/dev/null
wait "$LOCKER" || true
for _ in $(seq 1 60); do "$BIN/ostyr-healthcheck" file-age "$HB" "$MAX_AGE" >/dev/null && break; sleep 5; done
echo "  lock released: $(health_line)"
stop
echo "live-heartbeat done"
