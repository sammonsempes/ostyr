#!/usr/bin/env bash
# Usage: crates/detection/tests/entity-three-live.sh <lab-state-dir>
# Live check of T1028H on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the same hostile host names go through detection live (an ECS event
# through NATS and ostyr-detect), detection retro (retro_step over ClickHouse) and intel-feeds retro (retro_schedule), and the stored alerts.host_name values are
# listed side by side and must be equal.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: entity-three-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$client_address" && -n "$datastore_address" ]] || { echo "a datastore-pair lab is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
release="$here/target/x86_64-unknown-linux-musl/release"
for artefact in ostyr-detect ostyr-intel examples/retro_step examples/retro_schedule; do
    [[ -x "$release/$artefact" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p detection -p intel-feeds --examples --bins" >&2; exit 2; }
    scp "${ssh_options[@]}" "$release/$artefact" "$client_user@$client_address:/tmp/$(basename "$artefact")" >/dev/null
done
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
printf '%s' "$CLICKHOUSE_PASSWORD" >ch.pw
printf '%s' "$POSTGRES_PASSWORD" >pg.pw
printf '%s' "$NATS_DETECTION_PASSWORD" >nats.pw
cat >pg.json <<EOF
{"host":"$DATASTORE_DOMAIN","port":$POSTGRES_PORT,"database":"$POSTGRES_DATABASE","user":"$POSTGRES_USER","password_file":"$work/pg.pw","ca_file":"/etc/ostyr-lab/ca.pem"}
EOF
cat >pg.yaml <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $work/pg.pw
ca_file: /etc/ostyr-lab/ca.pem
YAML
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
    if [[ "$2" == "$3" ]]; then echo "PASS $1"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

cat >gen.py <<'PY'
import json, sys
hosts = [
    ("ok", "ok-host"),
    ("fe0f", "a️b"),
    ("nbsp", "a b"),
    ("trailing_space", "ab "),
    ("rtl", "a‮b"),
    ("nul", "a\x00b"),
    ("blank_letters", "xㅤᅟy"),
    ("cjk257", "中" * 257),
    ("long1024", "h" * 1024),
    ("long1025", "h" * 1025),
    ("big10k", "h" * 10240),
    ("forged_cut", "[cut sha256:" + "0" * 32 + "]"),
]
mode = sys.argv[1]
for index, (label, text) in enumerate(hosts):
    hexed = text.encode("utf-8").hex()
    if mode == "retro":
        print(f"('tenant-rt', now64(3) - toIntervalDay(7) + toIntervalMinute(20) + toIntervalMillisecond({index * 10}), 'id-{label}', 'live proof', 'windows', 'Microsoft-Windows-Security-Auditing', '4625', 'root-admin', unhex('{hexed}'), [], [])")
    elif mode == "intel":
        print(f"('tenant-a', now() - 60, '192.0.2.{index + 10}', '10.0.0.1', unhex('{hexed}'))")
    elif mode == "live":
        event = {"@timestamp": "2026-11-10T10:00:00Z", "ecs": {"version": "8.11"},
                 "event": {"id": f"lv-{label}", "kind": "event", "category": ["authentication"], "code": "4625", "provider": "Microsoft-Windows-Security-Auditing"},
                 "host": {"name": text, "os": {"type": "windows"}}, "user": {"name": "root-admin"}}
        print(json.dumps(event))
    else:
        print(f"192.0.2.{index + 10}")
PY
clean_alerts() {
    pg "DO \$\$ BEGIN IF to_regclass('alert_outbox') IS NOT NULL THEN DELETE FROM alert_outbox WHERE tenant IN ('tenant-lv', 'tenant-rt', 'tenant-a'); END IF; END \$\$" >/dev/null
    pg "DO \$\$ BEGIN IF to_regclass('alerts') IS NOT NULL THEN DELETE FROM alerts WHERE tenant IN ('tenant-lv', 'tenant-rt', 'tenant-a'); END IF; END \$\$" >/dev/null
}
listing() {
    pg "SELECT length(host_name) || ' ' || md5(host_name) || ' ' || left(replace(replace(host_name, E'\\n', ' '), E'\\r', ' '), 70) FROM alerts WHERE tenant = '$1' ${2:-} ORDER BY 1"
}

echo "--- setup: reader user, siem events table, intel events table, NATS stream and durable"
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "CREATE USER IF NOT EXISTS retro_reader IDENTIFIED BY 'reader-password-lab'" >/dev/null
ch "ALTER USER retro_reader DROP ALL SETTINGS" >/dev/null
ch "GRANT SELECT ON ostyr.events TO retro_reader" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events" >/dev/null
ch "$(sed 's/`events`/ostyr.events/' /tmp/events-ddl.sql)" >/dev/null
ch "GRANT SELECT ON ostyr.events TO retro_reader" >/dev/null
ch "GRANT SELECT ON ostyr.iocs_v2 TO retro_reader" >/dev/null
ch "GRANT dictGet ON ostyr.ioc_trie TO retro_reader" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events_intel" >/dev/null
ch "CREATE TABLE ostyr.events_intel (tenant String, \`@timestamp\` DateTime('UTC'), \`source.ip\` String, \`destination.ip\` String, \`host.name\` String, \`event.dataset\` LowCardinality(String) MATERIALIZED '') ENGINE = MergeTree ORDER BY (tenant, \`@timestamp\`)" >/dev/null
ch "GRANT SELECT ON ostyr.events_intel TO retro_reader" >/dev/null
clean_alerts
natscli stream info events >/dev/null 2>&1 && natscli stream purge events --force >/dev/null
natscli stream info events >/dev/null 2>&1 || natscli stream add events --subjects 'events.>' --storage file --retention limits --discard old --defaults >/dev/null
natscli consumer info events detection >/dev/null 2>&1 && natscli consumer rm events detection --force >/dev/null
natscli consumer add events detection --pull --deliver all --ack explicit --filter 'events.>' --replay instant --max-deliver=-1 --max-pending 1000 \
    --wait 30s --defaults >/dev/null
cp /tmp/ecs.yaml mapping.yaml
{
    cat /tmp/rule.yml
    printf -- '---\ntitle: Failed logon seen\nid: failed-logon-seen\ncorrelation:\n  type: event_count\n  rules:\n    - 00000000-0000-4000-8000-000000000294\n'
    printf '  group-by:\n    - host.name\n  timespan: 5m\n  condition:\n    gte: 1\n'
} >rules.yaml
mkdir -p state/checkpoints
chmod 700 state state/checkpoints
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
YAML

echo "--- producer 1: detection live (ECS events through NATS)"
RUST_LOG=info timeout 300 /tmp/ostyr-detect detection.yaml >run.log 2>&1 &
service_pid=$!
sleep 5
python3 -I gen.py live | while IFS= read -r event; do
    printf '%s' "$event" | natscli pub "events.tenant-lv" --force-stdin >/dev/null
done
for _ in $(seq 60); do
    [[ "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'tenant-lv'" 2>/dev/null || echo 0)" == 12 ]] && break
    sleep 2
done
kill -TERM "$service_pid"
wait "$service_pid" || true
check "live: twelve alerts stored" 12 "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'tenant-lv'")"
listing tenant-lv >live.txt

echo "--- producer 2: detection retro (retro_step over ClickHouse)"
ch "INSERT INTO ostyr.events (tenant, \`@timestamp\`, \`event.id\`, message, \`host.os.type\`, \`event.provider\`, \`event.code\`, \`user.name\`, \`host.name\`, \`event.category\`, \`event.type\`) VALUES $(python3 -I gen.py retro | paste -sd, -)" >/dev/null
check "retro: twelve events inserted" 12 "$(ch "SELECT count() FROM ostyr.events WHERE tenant = 'tenant-rt'")"
rm -f cursors.json
/tmp/retro_step "$url" retro_reader reader.pw /etc/ostyr-lab/ca.pem ostyr pg.json tenant-rt /tmp/rule.yml /tmp/ecs.yaml "$PWD/cursors.json" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 100 2>&1 | tail -3
check "retro: twelve alerts stored" 12 "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'tenant-rt'")"
listing tenant-rt >retro.txt

echo "--- producer 3: intel-feeds retro (ostyr-intel round, then retro_schedule)"
python3 -I gen.py ip | while IFS= read -r address; do
    printf '{"ioc_type":"ipv4","value":"%s","sources":[{"feed":"lab","version":"v1"}],"first_seen":"2026-11-03T12:00:00Z","last_seen":"2026-11-03T12:00:00Z","confidence":50,"tlp":"red","expires_at":"2099-01-01T00:00:00Z","tags":{"malware":[],"actor":[],"campaign":[]}}\n' "$address"
done >iocs.jsonl
clickhouse_block() {
    cat <<YAML
  url: $url
  user: $1
  password_file: $work/$2
  ca_file: /etc/ostyr-lab/ca.pem
  database: ostyr
  table: iocs
  dictionary: ioc_trie
  dictionary_user: ostyr_dict
  dictionary_port: 9440
  tenant: $3
YAML
}
{
    printf 'feeds:\n  - name: lab\n    format: crowdsec\n    path: unused.txt\n    tlp: amber\nclickhouse:\n'
    clickhouse_block "$CLICKHOUSE_USER" ch.pw tenant-a
    printf 'retro:\n  reader:\n'
    clickhouse_block retro_reader reader.pw tenant-a | sed 's/^/  /'
    printf '  events_database: ostyr\n  events_table: events_intel\n  max_matches: 499\n  interval_seconds: 60\n  window_seconds: 360\n  pg_settings: %s/pg.yaml\n' "$work"
} >full.yaml
ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE 1 SETTINGS mutations_sync = 2" >/dev/null 2>&1 || true
ch "INSERT INTO ostyr.events_intel VALUES $(python3 -I gen.py intel | paste -sd, -)" >/dev/null
mkdir -p loader
sed 's/.*"value":"\([^"]*\)".*/\1/' iocs.jsonl | sed '1i value' >loader/red.csv
{
    printf 'feeds:\n  - name: lab-red\n    format: csv\n    path: red.csv\n    tlp: red\n    ttl_seconds: 4000000000\n    mapping:\n      value: value\n'
    awk '/^clickhouse:/{on=1;print;next} /^[a-z]/{on=0} on' full.yaml
} >loader/feeds.yaml
printf 'feeds_file: %s/loader/feeds.yaml\naudit_file: %s/loader/audit.jsonl\ninterval_seconds: 60\n' "$work" "$work" >loader/service.yaml
timeout 300 /tmp/ostyr-intel loader/service.yaml 2>loader/run.log &
loader_pid=$!
for _ in $(seq 120); do grep -q 'intel round' loader/run.log && break; sleep 1; done
kill -TERM "$loader_pid"
wait "$loader_pid" || true
sleep 3
/tmp/retro_schedule full.yaml audit-full.jsonl full.state 15 | tail -3
check "intel: twelve alerts stored" 12 "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'tenant-a' AND rule_id = 'intel.retro_match.ip'")"
listing tenant-a "AND rule_id = 'intel.retro_match.ip'" >intel.txt

echo "--- stored host_name side by side (length, md5, first 70 characters): live | detection retro | intel retro"
paste -d'\n' live.txt retro.txt intel.txt | cat -A | cut -c1-120
check "live equals detection retro" "$(cat live.txt)" "$(cat retro.txt)"
check "detection retro equals intel retro" "$(cat retro.txt)" "$(cat intel.txt)"
echo "--- the 12 stored values, live:"
cat live.txt
ch "DROP USER IF EXISTS retro_reader" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events_intel" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events" >/dev/null
clean_alerts
echo "failures=$failures"
exit "$failures"
REMOTE
