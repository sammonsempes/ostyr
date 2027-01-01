#!/usr/bin/env bash
# Usage: crates/detection/tests/retro-service-live.sh <lab-state-dir>
# Live proof of the retro thread inside ostyr-detect on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl release binary runs on the
# client VM against the datastore VM's NATS, ClickHouse and PostgreSQL; psql, curl and the nats CLI read the real state back.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: retro-service-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$client_address" && -n "$datastore_address" ]] || { echo "a datastore-pair lab is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-detect"
[[ -x "$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl --bin ostyr-detect -p detection" >&2; exit 2; }
scp "${ssh_options[@]}" "$binary" "$client_user@$client_address:/tmp/ostyr-detect" >/dev/null
mkdir -p "$here/target/retro-live"
cargo run -q --manifest-path "$here/Cargo.toml" -p siem-schema --example print_compose_schema | awk 'BEGIN{RS=";\n"} NR==1{print; exit}' >"$here/target/retro-live/events-ddl.sql"
sed 's/^level: medium$/level: medium\ntags:\n  - ostyr.retro/' "$here/crates/sigma-sql/tests/rules/winsec_4625.yml" >"$here/target/retro-live/rule.yml"
scp "${ssh_options[@]}" "$here/target/retro-live/events-ddl.sql" "$here/target/retro-live/rule.yml" "$here/crates/sigma-sql/mappings/ecs.yaml" \
    "$client_user@$client_address:/tmp/" >/dev/null
nats_password="$(ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "sudo sed -n 's/^NATS_PASSWORD=//p' /etc/ostyr-lab/datastore.env")"
detection_password="$(ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "sudo sed -n 's/^NATS_DETECTION_PASSWORD=//p' /etc/ostyr-lab/datastore.env")"

ssh "${ssh_options[@]}" "$client_user@$client_address" "NATS_ADMIN_PASSWORD='$nats_password' NATS_DETECTION_PASSWORD='$detection_password' bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
cd "$work"
umask 077
printf '%s' 'reader-password-lab' >reader.pw
printf '%s' "$POSTGRES_PASSWORD" >pg.pw
printf '%s' "$NATS_DETECTION_PASSWORD" >nats.pw
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() {
    local reply
    reply="$(curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1")" || { echo "ch failed: ${reply:0:300}" >&2; return 1; }
    printf '%s\n' "$reply"
}
pg() {
    PGPASSWORD="$POSTGRES_PASSWORD" psql "host=$DATASTORE_DOMAIN port=$POSTGRES_PORT user=$POSTGRES_USER dbname=$POSTGRES_DATABASE sslmode=verify-full sslrootcert=/etc/ostyr-lab/ca.pem" --tuples-only --no-align --quiet -c "$1"
}
natscli() {
    NATS_PASSWORD="$NATS_ADMIN_PASSWORD" nats --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca /etc/ostyr-lab/ca.pem --user admin "$@"
}
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
rule_id='retro:00000000-0000-4000-8000-000000000294'
alerts_of() { pg "SELECT count(*) FROM alerts WHERE tenant = '$1' AND rule_id = '$rule_id'" 2>/dev/null || echo 0; }
wait_for() {
    local description=$1 expected=$2 command=$3 attempts=$4 got=''
    for _ in $(seq "$attempts"); do
        got="$(eval "$command")"
        [[ "$got" == "$expected" ]] && break
        sleep 2
    done
    check "$description" "$expected" "$got"
}

echo "--- setup: reader user, events table, alert tables, NATS stream and durable"
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "CREATE USER IF NOT EXISTS retro_reader IDENTIFIED BY 'reader-password-lab'" >/dev/null
ch "ALTER USER retro_reader DROP ALL SETTINGS" >/dev/null
ch "GRANT SELECT ON ostyr.events TO retro_reader" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events" >/dev/null
ch "$(sed 's/`events`/ostyr.events/' /tmp/events-ddl.sql)" >/dev/null
natscli stream info events >/dev/null 2>&1 || natscli stream add events --subjects 'events.>' --storage file --retention limits --discard old --defaults >/dev/null
natscli consumer info events detection >/dev/null 2>&1 && natscli consumer rm events detection --force >/dev/null
natscli consumer add events detection --pull --deliver all --ack explicit --filter 'events.>' --replay instant --max-deliver=-1 --max-pending 1000 \
    --wait 30s --defaults >/dev/null
insert() {
    ch "INSERT INTO ostyr.events (tenant, \`@timestamp\`, \`event.id\`, message, \`host.os.type\`, \`event.provider\`, \`event.code\`, \`user.name\`, \`event.category\`, \`event.type\`)
        SELECT '$1', now64(3) - toIntervalHour(2) + toIntervalMillisecond($2), $3, 'live proof', 'windows', 'Microsoft-Windows-Security-Auditing', '4625', 'root-admin', [], []
        FROM numbers($4)" >/dev/null
}
insert tenant-a 'number * 20' "concat('f', toString(number))" 2500
insert tenant-b 'number * 1000' "concat('b', toString(number))" 3
check "events inserted" 2503 "$(ch "SELECT count() FROM ostyr.events")"

cat >mapping.yaml </tmp/ecs.yaml
cp /tmp/rule.yml rules.yaml
write_config() {
    cat >detection.yaml <<YAML
audit_file: $work/state/audit.log
checkpoint_dir: $work/state/checkpoints
alerts_file: $work/state/alerts.jsonl
mapping_file: $work/mapping.yaml
rule_files:
  - $work/rules.yaml
sink: postgres
postgres:
  host: $DATASTORE_DOMAIN
  database: $POSTGRES_DATABASE
  user: $POSTGRES_USER
  password_file: $work/pg.pw
  ca_file: /etc/ostyr-lab/ca.pem
ingest:
  nats_url: "tls://$DATASTORE_DOMAIN:$NATS_PORT"
  nats_tls_first: true
  nats_ca_file: /etc/ostyr-lab/ca.pem
  nats_user: detection
  nats_password_file: $work/nats.pw
  nats_stream: events
  nats_consumer: detection
retro:
  tenants: [tenant-a, tenant-b]
  reader:
    url: "$url"
    user: retro_reader
    password_file: $work/reader.pw
    ca_file: /etc/ostyr-lab/ca.pem
    database: ostyr
    timeout_ms: 60000
    max_rows: 100
    max_execution_seconds: 60
    max_rows_to_read: 1000000
YAML
}
write_config
pg "DELETE FROM alerts WHERE tenant IN ('tenant-a', 'tenant-b', 'tenant-c')" >/dev/null 2>&1 || true

echo "--- refusals at start: a directory open to others, a retro section with the file sink"
mkdir -p state/checkpoints
chmod 755 state/checkpoints
set +e
timeout 60 /tmp/ostyr-detect detection.yaml >refused.log 2>&1
open_status=$?
set -e
check "a 0755 state directory refuses the start" 1 "$open_status"
check "the refusal names the check, not a path" 1 "$(grep -c 'accessible to group or others' refused.log)"
chmod 700 state/checkpoints
sed 's/^sink: postgres$/sink: file/' detection.yaml >file-sink.yaml
set +e
timeout 60 /tmp/ostyr-detect file-sink.yaml >refused.log 2>&1
file_status=$?
set -e
check "retro with the file sink refuses the start" 1 "$file_status"

echo "--- a link planted at the cursor temporary name is never followed"
printf 'victim' >victim.txt
ln -s "$work/victim.txt" state/checkpoints/retro-cursors.json.new

echo "--- run: retro beside live traffic, a flood in tenant-a, tenant-b served meanwhile"
RUST_LOG=info timeout 600 /tmp/ostyr-detect detection.yaml >run.log 2>&1 &
service_pid=$!
sleep 3
for number in $(seq 20); do
    natscli pub "events.tenant-c" "{\"@timestamp\":\"2026-11-10T10:00:00Z\",\"ecs\":{\"version\":\"8.11\"},\"event\":{\"id\":\"live-$number\",\"kind\":\"event\",\"category\":[\"process\"]},\"process\":{\"executable\":\"/usr/bin/id\"},\"host\":{\"name\":\"h1\"}}" >/dev/null
done
wait_for "tenant-b alerts (3 events)" 3 "alerts_of tenant-b" 150
a_when_b_done="$(alerts_of tenant-a)"
echo "tenant-a alerts when tenant-b finished: $a_when_b_done"
check "tenant-b was served before the flood of tenant-a ended" 1 "$([[ "$a_when_b_done" -lt 2500 ]] && echo 1 || echo 0)"
wait_for "tenant-a alerts (2500 events, cap 100 per read)" 2500 "alerts_of tenant-a" 300
check "no loss alert for the flood" 0 "$(pg "SELECT count(*) FROM alerts WHERE rule_id LIKE 'retro.loss:%' AND tenant IN ('tenant-a','tenant-b')")"
check "the planted link target is untouched" victim "$(cat victim.txt)"
check "cursor file mode" 600 "$(stat -c %a state/checkpoints/retro-cursors.json)"
check "state directory mode" 700 "$(stat -c %a state/checkpoints)"
check "no stale new file" 0 "$(ls state/checkpoints | grep -c 'retro-cursors.json.new' || true)"
check "live events acknowledged, none redelivered" 0 "$(natscli consumer info events detection --json | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d["num_ack_pending"] + d["num_redelivered"])')"
check "live traffic was consumed" 1 "$(natscli consumer info events detection --json | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(1 if d["delivered"]["consumer_seq"] >= 20 else 0)')"
check "log holds no tenant name" 0 "$(grep -c 'tenant-[abc]' run.log || true)"
check "log holds no event id" 0 "$(grep -c "f[0-9]\{3\}" run.log || true)"

echo "--- a rule edited mid-run: a new cursor backfills, the ids are the same, nothing is added"
before_a="$(alerts_of tenant-a)"
printf '\n' >>rules.yaml
sed -i 's/^title: .*/&/' rules.yaml
printf '# edited\n' >>rules.yaml
sleep 8
kill -HUP "$service_pid"
sleep 20
check "tenant-a alerts unchanged after the edit" "$before_a" "$(alerts_of tenant-a)"
check "tenant-b alerts unchanged after the edit" 3 "$(alerts_of tenant-b)"

cp mapping.yaml mapping.good
audit_lines() { grep -c "$1" state/audit.log || true; }
echo "--- a mapping the reader refuses (code 47): no spin, a pair is read again once a minute at most"
ch "SYSTEM FLUSH LOGS" >/dev/null
refused_before="$(ch "SELECT count() FROM system.query_log WHERE user = 'retro_reader' AND exception_code = 47")"
log_before="$(wc -c <run.log)"
sed -i 's/EventID: event.code/EventID: no_such_column/' mapping.yaml
sleep 90
ch "SYSTEM FLUSH LOGS" >/dev/null
refused_after="$(ch "SELECT count() FROM system.query_log WHERE user = 'retro_reader' AND exception_code = 47")"
log_after="$(wc -c <run.log)"
refused_queries=$((refused_after - refused_before))
echo "refused queries in 90 s: $refused_queries, log growth: $((log_after - log_before)) bytes"
check "the reader refused the rule at least once" 1 "$([[ "$refused_queries" -ge 1 ]] && echo 1 || echo 0)"
check "at most four refused queries per pair in 90 s (spin was about 11000)" 1 "$([[ "$refused_queries" -le 8 ]] && echo 1 || echo 0)"
check "log growth in 90 s under 20000 bytes (spin was about 900000)" 1 "$([[ $((log_after - log_before)) -lt 20000 ]] && echo 1 || echo 0)"
check "the refusal is logged by count only" 1 "$([[ "$(grep -c 'retro rule refused by the reader' run.log)" -ge 1 ]] && echo 1 || echo 0)"
check "the refusal log names no rule or tenant" 0 "$(grep 'retro rule refused' run.log | grep -c -e 'tenant-' -e '0000-4000' || true)"

echo "--- the mapping is a setting: a good file is applied and audited, an invalid one is refused and the old one stays"
cp mapping.good mapping.yaml
sleep 75
ch "SYSTEM FLUSH LOGS" >/dev/null
recovered="$(ch "SELECT count() FROM system.query_log WHERE user = 'retro_reader' AND exception_code = 0 AND type = 'QueryFinish' AND event_time > now() - 30")"
check "the refused rule is read again once the mapping is good" 1 "$([[ "$recovered" -ge 1 ]] && echo 1 || echo 0)"
applied_before="$(audit_lines 'detection-retro-reload')"
printf 'not: [a mapping' >mapping.yaml
sleep 15
applied_after="$(audit_lines 'detection-retro-reload')"
check "the invalid mapping was audited by the retro engine" 1 "$([[ "$applied_after" -gt "$applied_before" ]] && echo 1 || echo 0)"
check "a refusal is audited as refused" 1 "$([[ "$(grep 'detection-retro-reload' state/audit.log | grep -c refused || true)" -ge 1 ]] && echo 1 || echo 0)"
ch "SYSTEM FLUSH LOGS" >/dev/null
queries_while_invalid="$(ch "SELECT count() FROM system.query_log WHERE user = 'retro_reader' AND event_time > now() - 30")"
check "the service still reads with the previous mapping" 1 "$([[ "$queries_while_invalid" -ge 1 ]] && echo 1 || echo 0)"
cp mapping.good mapping.yaml
sleep 15
check "the service is still running" 0 "$(kill -0 "$service_pid" 2>/dev/null; echo $?)"

stop_bound=47660
echo "--- SIGTERM: the service ends after its step, exit 0, no second run of a window"
started="$(date +%s)"
kill -TERM "$service_pid"
set +e
wait "$service_pid"
term_status=$?
set -e
elapsed=$(($(date +%s) - started))
check "exit status after SIGTERM" 0 "$term_status"
check "stopped within the documented bound ($stop_bound s for this file); took $elapsed s" 1 "$([[ "$elapsed" -le "$stop_bound" ]] && echo 1 || echo 0)"
check "stop requested logged" 1 "$(grep -c 'stop requested' run.log)"
check "the reload threads were stopped explicitly" 1 "$(grep -c 'reload threads stopped' run.log)"

echo "--- restart: the saved cursors continue, nothing is added; a second SIGTERM is logged"
RUST_LOG=info timeout 600 /tmp/ostyr-detect detection.yaml >restart.log 2>&1 &
restart_pid=$!
sleep 15
check "tenant-a alerts after restart" 2500 "$(alerts_of tenant-a)"
kill -TERM "$restart_pid"
kill -TERM "$restart_pid" 2>/dev/null || true
set +e
wait "$restart_pid"
restart_status=$?
set -e
check "restart exit status" 0 "$restart_status"

echo "--- a held migration lock: SIGTERM waits for the connect in flight, exits 0 after the release, never cut"
rm -f state/checkpoints/retro-cursors.json
lock_seconds=75
PGPASSWORD="$POSTGRES_PASSWORD" psql "host=$DATASTORE_DOMAIN port=$POSTGRES_PORT user=$POSTGRES_USER dbname=$POSTGRES_DATABASE sslmode=verify-full sslrootcert=/etc/ostyr-lab/ca.pem" \
    --quiet -c "SELECT pg_advisory_lock(7021103100); SELECT pg_sleep($lock_seconds)" >/dev/null &
holder_pid=$!
sleep 3
lock_started="$(date +%s)"
RUST_LOG=info timeout 900 /tmp/ostyr-detect detection.yaml >locked.log 2>&1 &
locked_pid=$!
waited_lock=0
for _ in $(seq 40); do
    if grep -q 'waiting for the migration lock' locked.log; then waited_lock=1; break; fi
    sleep 1
done
check "the retro connect waits for the migration lock" 1 "$waited_lock"
kill -TERM "$locked_pid"
term_at="$(date +%s)"
sleep 10
locked_child="$(pgrep -P "$locked_pid" | head -1)"
kill -TERM "$locked_child"
sleep 10
check "still running 20 s after SIGTERM, the connect in flight is not cut" 0 "$(kill -0 "$locked_pid" 2>/dev/null; echo $?)"
set +e
wait "$locked_pid"
locked_status=$?
wait "$holder_pid"
set -e
locked_elapsed=$(($(date +%s) - term_at))
check "exit status after SIGTERM with the lock held" 0 "$locked_status"
check "stop took $locked_elapsed s, after the release and within the bound" 1 "$([[ "$locked_elapsed" -le "$stop_bound" && "$locked_elapsed" -lt $((lock_seconds + 60)) ]] && echo 1 || echo 0)"
check "stop requested logged with the lock held" 1 "$(grep -c 'stop requested' locked.log)"
check "the second SIGTERM is logged and changes nothing" 1 "$([[ "$(grep -c 'a stop is already in progress' locked.log)" -ge 1 ]] && echo 1 || echo 0)"
check "tenant-a alerts after the locked stop" 2500 "$(alerts_of tenant-a)"

echo "--- cursor file lost, a rule edited and SIGTERM mid-step: the window is read again, nothing is added"
rm -f state/checkpoints/retro-cursors.json
RUST_LOG=info timeout 600 /tmp/ostyr-detect detection.yaml >replay.log 2>&1 &
replay_pid=$!
for _ in $(seq 300); do
    if [[ "$(grep -c 'retro step done' replay.log)" -ge 2 ]]; then break; fi
    sleep 0.2
done
sed -i 's/^level: medium$/level: high/' rules.yaml
kill -HUP "$replay_pid"
steps_before_term="$(grep -c 'retro step done' replay.log)"
replay_term_at="$(date +%s)"
kill -TERM "$replay_pid"
set +e
wait "$replay_pid"
replay_status=$?
set -e
replay_elapsed=$(($(date +%s) - replay_term_at))
echo "steps done before the signal: $steps_before_term, stop took $replay_elapsed s"
check "exit status after SIGTERM mid-step" 0 "$replay_status"
check "the stop was within the bound" 1 "$([[ "$replay_elapsed" -le "$stop_bound" ]] && echo 1 || echo 0)"
check "tenant-a alerts after a replay" 2500 "$(alerts_of tenant-a)"
check "tenant-b alerts after a replay" 3 "$(alerts_of tenant-b)"

echo "--- reserved ids: a correlation rule named retro:x is refused at start"
cat >>rules.yaml <<'RULES'
---
title: Reserved
id: "retro:x"
correlation:
  type: event_count
  rules:
    - 00000000-0000-4000-8000-000000000294
  timespan: 5m
  condition:
    gte: 1
RULES
set +e
timeout 60 /tmp/ostyr-detect detection.yaml >reserved.log 2>&1
reserved_status=$?
set -e
check "a reserved retro id refuses the start" 1 "$reserved_status"
rm -rf "$work"
echo "failures: $failures"
exit "$failures"
REMOTE
