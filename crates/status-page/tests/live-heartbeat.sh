#!/usr/bin/env bash
# Usage: crates/status-page/tests/live-heartbeat.sh <lab-state-dir>
# Live proof of the status-page heartbeat file (T1192) on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl ostyr-status-page runs on the
# client VM with the real ostyr-healthcheck file-age (max age 40 s). PostgreSQL stopped gives a stale file (class incident_read), ClickHouse paused a stale file
# (class states_read), each restored gives a fresh one; then the attack pass (symlink, FIFO, hard link, a path below a secret's directory, a store that hangs).
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p status-page --bin ostyr-status-page -p healthcheck --bin ostyr-healthcheck
#              cargo build --release --target x86_64-unknown-linux-musl -p siem-schema --example print_compose_schema
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: live-heartbeat.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "datastore and client VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
release="$here/target/x86_64-unknown-linux-musl/release"
for binary in ostyr-status-page ostyr-healthcheck examples/print_compose_schema; do
    [[ -x "$release/$binary" ]] || { echo "build $binary first (see the header)" >&2; exit 2; }
done
SSH_TIMEOUT=300
ds() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
rem() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "$client_user@$client_address" sudo bash -s; }
scratch="$(mktemp -d "$here/target/status-live.XXXXXX")"
trap 'ds "sudo systemctl start postgresql@16-main" || true; ds "sudo systemctl kill -s CONT clickhouse-server" || true; rm -rf "$scratch"' EXIT
"$release/examples/print_compose_schema" | sed -n '/CREATE TABLE IF NOT EXISTS `metric_samples`/,/^;/p' | sed '$d' >"$scratch/metrics.sql"
timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "$client_user@$client_address" "rm -rf /tmp/spl && mkdir /tmp/spl"
timeout "$SSH_TIMEOUT" scp "${ssh_options[@]}" "$release/ostyr-status-page" "$release/ostyr-healthcheck" "$scratch/metrics.sql" \
    "$here/crates/status-page/migrations/status_0001.sql" "$here/crates/status-page/migrations/status_0002.sql" "$client_user@$client_address:/tmp/spl/"

COMMON='
set -uo pipefail
set -a
. /etc/ostyr-lab/datastore.env
set +a
W=/opt/spl
SEC=/run/spl-sec
HB_DIR=/run/spl-hb
HB=$HB_DIR/beat
MAX_AGE=40
CHDB=spl_live
ch_admin() {
    curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -H "X-ClickHouse-User: $CLICKHOUSE_USER" -H "X-ClickHouse-Key: $CLICKHOUSE_PASSWORD" \
        --data-binary "$1" "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/?$2"
}
health_line() { "$W/ostyr-healthcheck" file-age "$HB" "$MAX_AGE" 2>&1 || true; }
health() { "$W/ostyr-healthcheck" file-age "$HB" "$MAX_AGE" >/dev/null 2>&1 && echo "  healthy (exit 0)" || echo "  unhealthy (exit $?)"; }
write_server() {
    cat >"$W/server.yaml" <<EOF
page_file: $W/page.yaml
settings_file: $W/settings.yaml
audit_file: $W/audit/audit.log
listen_address: 127.0.0.1:18080
pg_file: $W/pg.yaml
checks_fetch: $W/fetch.yaml
heartbeat_file: ${1:-$HB}
EOF
}
start() {
    : >"$W/$1.log"
    nohup timeout 1h "$W/ostyr-status-page" "$W/server.yaml" 2>"$W/$1.log" >/dev/null </dev/null &
    echo $! >"$W/pid"
    for _ in $(seq 1 30); do grep -q listening "$W/$1.log" 2>/dev/null && break; sleep 1; done
}
stop() {
    kill -TERM "$(cat "$W/pid")" 2>/dev/null
    for _ in $(seq 1 20); do kill -0 "$(cat "$W/pid")" 2>/dev/null || break; sleep 0.5; done
    kill -0 "$(cat "$W/pid")" 2>/dev/null && echo "  still running after SIGTERM" || echo "  stopped"
}
'
export COMMON

echo "=== 0. setup: PostgreSQL status tables, ClickHouse metric_samples, settings files"
{ echo "$COMMON"; cat <<'REMOTE'
mkdir -p "$W" "$SEC"
cp /tmp/spl/* "$W/"
chown -R root:root "$W"
chmod 700 "$SEC"
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
psql -X -q -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -c 'DROP TABLE IF EXISTS status_incident_updates, status_incidents' \
    -f "$W/status_0001.sql" -f "$W/status_0002.sql"
ch_admin "DROP DATABASE IF EXISTS $CHDB" ""
ch_admin "CREATE DATABASE $CHDB" ""
ch_admin "$(cat "$W/metrics.sql")" "database=$CHDB"
mkdir -p "$W/audit" "$HB_DIR"
chmod 700 "$HB_DIR" "$W/audit"
umask 077
rm -f "$HB"
printf '%s' "$POSTGRES_PASSWORD" >"$SEC/pg.pass"
printf '%s' "$CLICKHOUSE_PASSWORD" >"$SEC/ch.pass"
cat >"$W/pg.yaml" <<EOF
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $SEC/pg.pass
ca_file: /etc/ostyr-lab/ca.pem
connect_timeout_secs: 5
statement_timeout_secs: 5
EOF
cat >"$W/fetch.yaml" <<EOF
url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
user: $CLICKHOUSE_USER
password_file: $SEC/ch.pass
ca_file: /etc/ostyr-lab/ca.pem
timeout_ms: 5000
database: $CHDB
EOF
cat >"$W/page.yaml" <<EOF
id: main
tenant: acme
title: Acme status
checks: [web]
locations: [eu]
components:
  - name: Website
    service: svc-web
    rule:
      checks: [web]
      degraded_after: 1
      down_after: 2
      recover_after: 1
      window_seconds: 300
EOF
printf 'publish_interval_seconds: 5\n' >"$W/settings.yaml"
write_server
echo "  setup done"
REMOTE
} | rem

echo "=== A. a stale file is removed at start; unhealthy before the first healthy round, healthy 15 s later"
{ echo "$COMMON"; cat <<'REMOTE'
umask 077
rm -f "$HB"
touch -d '2 hours ago' "$HB"
echo "  before the start: $(health_line)"
start a
echo "  at start: $(health_line)"
sleep 15
echo "  15 s later: $(health_line)"
health
REMOTE
} | rem

echo "=== B. PostgreSQL stopped: the file goes stale, the page is still served; restored: fresh within 300 s"
ds "sudo systemctl stop postgresql@16-main"
sleep 55
{ echo "$COMMON"; cat <<'REMOTE'
echo "  stopped 55 s: $(health_line)"
health
echo "  page served: $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/status.json)"
grep -c 'heartbeat paused' "$W/a.log" | sed 's/^/  paused lines: /'
grep 'heartbeat paused' "$W/a.log" | sed 's/^/    /'
REMOTE
} | rem
ds "sudo systemctl start postgresql@16-main"
sleep 20
{ echo "$COMMON"; cat <<'REMOTE'
echo "  restored 20 s: $(health_line)"
health
grep 'heartbeat' "$W/a.log" | sed 's/^[^ ]* //' | sort | uniq -c
REMOTE
} | rem

echo "=== C. ClickHouse paused (SIGSTOP): stale with class states_read; resumed: fresh"
ds "sudo systemctl kill -s STOP clickhouse-server"
sleep 55
{ echo "$COMMON"; cat <<'REMOTE'
echo "  paused 55 s: $(health_line)"
health
REMOTE
} | rem
ds "sudo systemctl kill -s CONT clickhouse-server"
sleep 20
{ echo "$COMMON"; cat <<'REMOTE'
echo "  resumed 20 s: $(health_line)"
health
grep 'heartbeat' "$W/a.log" | sed 's/^[^ ]* //' | sort | uniq -c
stop
REMOTE
} | rem

echo "=== D. attack pass 1: objects planted at the path while serving"
{ echo "$COMMON"; cat <<'REMOTE'
write_server
start d
sleep 14
plant() {
    local name=$1
    shift
    rm -f "$HB"
    "$@"
    sleep 14
    echo "  $name: failing lines $(grep -c 'heartbeat touch failing' "$W/d.log") alive $(kill -0 "$(cat "$W/pid")" && echo yes)"
    rm -f "$HB"
    sleep 14
    echo "  $name restored: $(health_line)"
}
mkdir -p "$HB_DIR/keep"
plant fifo mkfifo -m 600 "$HB"
plant symlink-to-secret ln -s "$SEC/pg.pass" "$HB"
plant hardlink-to-secret ln "$SEC/pg.pass" "$HB"
echo "  pg.pass intact: $(wc -c <"$SEC/pg.pass") bytes"
grep 'heartbeat touch' "$W/d.log" | sed 's/^[^ ]* //' | sort | uniq -c
stop
REMOTE
} | rem

echo "=== E. attack pass 2: at start, a symlink to a secret, a hard link to it, a path below a secret directory, a relative path"
{ echo "$COMMON"; cat <<'REMOTE'
try_start() {
    local name=$1
    : >"$W/e.log"
    timeout 20 "$W/ostyr-status-page" "$W/server.yaml" 2>"$W/e.log" >/dev/null
    echo "  $name: exit $? | $(grep -v listening "$W/e.log" | tail -1 | cut -c1-200)"
}
write_server
rm -f "$HB"; ln -s "$SEC/pg.pass" "$HB"
timeout 8 "$W/ostyr-status-page" "$W/server.yaml" 2>"$W/e.log" >/dev/null
echo "  symlink to the secret at start: link left: $(test -L "$HB" && echo yes || echo no) | pg.pass intact: $(wc -c <"$SEC/pg.pass") bytes"
rm -f "$HB"; ln "$SEC/pg.pass" "$HB"
try_start hardlink-to-secret
echo "  pg.pass intact: $(wc -c <"$SEC/pg.pass") bytes, link kept: $(test -e "$HB" && echo yes || echo no)"
rm -f "$HB"
write_server "$SEC/beat"
try_start below-the-secret-directory
write_server "run/beat"
try_start relative
write_server "$W/audit/beat"
try_start below-the-audit-directory
write_server
REMOTE
} | rem

echo "=== F. attack pass 3: a store that hangs (iptables DROP on the PostgreSQL port): connect deadline 5 s, stale file, SIGTERM still ends the process"
{ echo "$COMMON"; cat <<'REMOTE'
write_server
rm -f "$HB"
start f
sleep 14
echo "  serving: $(health_line)"
iptables -I OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
sleep 55
echo "  blackholed 55 s: $(health_line)"
grep 'heartbeat paused' "$W/f.log" | sed 's/^/    /'
before=$(date +%s.%N)
stop
echo "  SIGTERM took $(echo "$(date +%s.%N) - $before" | bc) s"
iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
REMOTE
} | rem

echo "=== G. the password files' contents appear 0 times in the logs, the audit log or the page"
{ echo "$COMMON"; cat <<'REMOTE'
for secret in "$SEC/pg.pass" "$SEC/ch.pass"; do
    value=$(cat "$secret")
    echo "  $(basename "$secret"): $(grep -rF -c -- "$value" "$W"/*.log "$W/audit" | awk -F: '{n+=$2} END {print n+0}') hits"
done
rm -rf "$HB_DIR" "$SEC" "$W"
REMOTE
} | rem
echo "done"
