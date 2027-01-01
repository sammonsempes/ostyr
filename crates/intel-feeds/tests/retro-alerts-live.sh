#!/usr/bin/env bash
# Usage: crates/intel-feeds/tests/retro-alerts-live.sh <lab-state-dir>
# Live check of the retro alerts and schedule on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl release binary and examples
# ostyr-intel (one round per load), retro_run and retro_schedule run on the client VM against the datastore VM (ClickHouse events and IOCs, PostgreSQL alerts); psql and
# curl read the real state back.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: retro-alerts-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
release="$here/target/x86_64-unknown-linux-musl/release/examples"
[[ -x "$here/target/x86_64-unknown-linux-musl/release/ostyr-intel" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds --bins" >&2; exit 2; }
scp "${ssh_options[@]}" "$here/target/x86_64-unknown-linux-musl/release/ostyr-intel" "$client_user@$client_address:/tmp/ostyr-intel" >/dev/null
for example in retro_run retro_schedule; do
    [[ -x "$release/$example" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds --examples" >&2; exit 2; }
    scp "${ssh_options[@]}" "$release/$example" "$client_user@$client_address:/tmp/$example" >/dev/null
done

ssh "${ssh_options[@]}" "$client_user@$client_address" bash -s <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
umask 077
printf '%s' "$CLICKHOUSE_PASSWORD" >ch.pw
printf '%s' "$POSTGRES_PASSWORD" >pg.pw
printf '%s' 'reader-password-lab' >reader.pw
cat >pg.yaml <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $work/pg.pw
ca_file: /etc/ostyr-lab/ca.pem
YAML
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -c "$1"; }
reset_alerts() {
    for table in alert_outbox playbook_outbox alert_fold alert_dedupe alert_rule_budget alerts; do
        sql "DELETE FROM $table" >/dev/null 2>&1 || true
    done
}
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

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
feeds_file() {
    local name=$1 matches=$2 interval=$3 window=$4
    {
        printf 'feeds:\n  - name: lab\n    format: crowdsec\n    path: unused.txt\n    tlp: amber\nclickhouse:\n'
        clickhouse_block "$CLICKHOUSE_USER" ch.pw tenant-a
        printf 'retro:\n  reader:\n'
        clickhouse_block retro_reader reader.pw tenant-a | sed 's/^/  /'
        printf '  events_database: ostyr\n  events_table: events\n  max_matches: %s\n  interval_seconds: %s\n  window_seconds: %s\n  pg_settings: %s/pg.yaml\n' \
            "$matches" "$interval" "$window" "$work"
    } >"$name"
}
reader_file() {
    printf 'feeds: []\nclickhouse:\n' >"$1"
    clickhouse_block retro_reader reader.pw tenant-a >>"$1"
}

load_iocs() {
    local feeds=$1 iocs=$2 dir pid
    dir="$(mktemp -d -p "$work")"
    { grep '"tlp":"red"' "$iocs" || true; } | sed 's/.*"value":"\([^"]*\)".*/\1/' | sed '1i value' >"$dir/red.csv"
    { grep '"tlp":"amber"' "$iocs" || true; } | sed 's/.*"value":"\([^"]*\)".*/\1/' | sed '1i value' >"$dir/amber.csv"
    {
        printf 'feeds:\n'
        printf '  - name: lab-red\n    format: csv\n    path: red.csv\n    tlp: red\n    ttl_seconds: 4000000000\n    mapping:\n      value: value\n'
        printf '  - name: lab-amber\n    format: csv\n    path: amber.csv\n    tlp: amber\n    ttl_seconds: 4000000000\n    mapping:\n      value: value\n'
        awk '/^clickhouse:/{on=1;print;next} /^[a-z]/{on=0} on' "$feeds"
    } >"$dir/feeds.yaml"
    printf 'feeds_file: %s/feeds.yaml\naudit_file: %s/audit.jsonl\ninterval_seconds: 60\n' "$dir" "$dir" >"$dir/service.yaml"
    timeout 300 /tmp/ostyr-intel "$dir/service.yaml" 2>"$dir/run.log" &
    pid=$!
    for _ in $(seq 1 120); do grep -q 'intel round' "$dir/run.log" && break; sleep 1; done
    kill -TERM "$pid"
    wait "$pid"
    cat "$dir/run.log"
}

echo "--- setup: reader user, events, IOCs"
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "CREATE USER IF NOT EXISTS retro_reader IDENTIFIED BY 'reader-password-lab'" >/dev/null
ch "GRANT SELECT ON ostyr.events TO retro_reader" >/dev/null
ch "GRANT SELECT ON ostyr.iocs_v2 TO retro_reader" >/dev/null
ch "GRANT dictGet ON ostyr.ioc_trie TO retro_reader" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events_slow" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events" >/dev/null
ch "CREATE TABLE ostyr.events (tenant String, \`@timestamp\` DateTime('UTC'), \`source.ip\` String, \`destination.ip\` String, \`host.name\` String, \`event.dataset\` LowCardinality(String) MATERIALIZED '') ENGINE = MergeTree ORDER BY (tenant, \`@timestamp\`)" >/dev/null
ch "CREATE VIEW ostyr.events_slow AS SELECT *, \`event.dataset\` FROM ostyr.events WHERE sleepEachRow(0.5) = 0" >/dev/null
ch "GRANT SELECT ON ostyr.events_slow TO retro_reader" >/dev/null
ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE 1 SETTINGS mutations_sync = 2" >/dev/null 2>&1 || true
now_sql="now() - 60"
ch "INSERT INTO ostyr.events VALUES
 ('tenant-a', $now_sql, '192.0.2.1', '10.0.0.1', 'web-1'),
 ('tenant-a', $now_sql, '192.0.2.1', '10.0.0.1', 'web-1'),
 ('tenant-a', $now_sql, '10.0.0.2', '192.0.2.2', 'web-2'),
 ('tenant-a', $now_sql, '198.51.100.7', '10.0.0.3', 'db-1'),
 ('tenant-a', $now_sql, '198.51.100.8', '10.0.0.3', 'db-1'),
 ('tenant-a', $now_sql, '192.0.2.3', '10.0.0.3', concat('nul', char(0), 'host')),
 ('tenant-a', $now_sql, '192.0.2.4', '10.0.0.3', repeat('h', 10240)),
 ('tenant-a', $now_sql, '198.51.100.9', '10.0.0.3', concat('blank', unhex('E385A4'), unhex('E1859F'), 'host')),
 ('tenant-a', $now_sql, '203.0.113.5', '10.0.0.3', concat('rlo', unhex('E280AE'), 'host')),
 ('tenant-a', $now_sql, '203.0.113.6', '10.0.0.3', repeat('w', 1025)),
 ('tenant-a', $now_sql, '203.0.113.7', '10.0.0.3', concat('CORP', char(92), 'alice')),
 ('tenant-a', $now_sql, '203.0.113.8', '10.0.0.3', concat(repeat('m', 256), 'one')),
 ('tenant-a', $now_sql, '203.0.113.8', '10.0.0.3', concat(repeat('m', 256), 'two')),
 ('tenant-a', $now_sql, 'not-an-ip', '', 'noise-1'),
 ('tenant-a', $now_sql, '', '::', 'noise-2'),
 ('tenant-b', $now_sql, '192.0.2.1', '10.0.0.1', 'tenant-b-host')" >/dev/null
for address in 192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4 203.0.113.5 203.0.113.6 203.0.113.7 203.0.113.8; do
    printf '{"ioc_type":"ipv4","value":"%s","sources":[{"feed":"lab","version":"v1"}],"first_seen":"2026-11-03T12:00:00Z","last_seen":"2026-11-03T12:00:00Z","confidence":50,"tlp":"red","expires_at":"2099-01-01T00:00:00Z","tags":{"malware":[],"actor":[],"campaign":[]}}\n' "$address"
done >iocs.jsonl
printf '{"ioc_type":"cidr","value":"198.51.100.0/24","sources":[{"feed":"lab","version":"v1"}],"first_seen":"2026-11-03T12:00:00Z","last_seen":"2026-11-03T12:00:00Z","confidence":50,"tlp":"amber","expires_at":"2099-01-01T00:00:00Z","tags":{"malware":[],"actor":[],"campaign":[]}}\n' >>iocs.jsonl
feeds_file small.yaml 3 60 360
feeds_file full.yaml 499 60 360
reader_file reader.yaml
reset_alerts
load_iocs full.yaml iocs.jsonl
sleep 3
echo "dictionary status: $(ch "SELECT status FROM system.dictionaries WHERE name = 'ioc_trie'")"

echo "--- max_matches 3 with 11 groups: 3 alerts and the truncation alert"
/tmp/retro_schedule small.yaml audit-small.jsonl small.state 1 | tee small.out
check "truncated run" "4" "$(sql "SELECT count(*) FROM alerts WHERE tenant = 'tenant-a' AND rule_id LIKE 'intel.retro_match.%'")"
check "truncation alert" "1" "$(sql "SELECT count(*) FROM alerts WHERE tenant = 'tenant-a' AND rule_id = 'intel.retro_match.truncated'")"
grep -q 'truncated=true' small.out && echo "PASS summary names truncated" || { echo "FAIL summary names truncated"; failures=$((failures + 1)); }

echo "--- full run twice on the same window (two rounds one interval apart): inserted N of M, then 0"
/tmp/retro_schedule full.yaml audit-full.jsonl full.state 15 | tee full.out
check "alerts for tenant-a" "11" "$(sql "SELECT count(*) FROM alerts WHERE tenant = 'tenant-a' AND rule_id = 'intel.retro_match.ip'")"
check "no alert for tenant-b" "0" "$(sql "SELECT count(*) FROM alerts WHERE tenant = 'tenant-b'")"
check "fixed titles only" "1" "$(sql "SELECT count(DISTINCT rule_title) FROM alerts WHERE rule_id = 'intel.retro_match.ip'")"
check "no indicator in a title or a host of another tenant" "0" "$(sql "SELECT count(*) FROM alerts WHERE rule_title LIKE '%192.0.2%' OR host_name = 'tenant-b-host'")"
check "NUL host mapped to U+FFFD" "nul"$'\xef\xbf\xbd'"host" "$(sql "SELECT host_name FROM alerts WHERE host_name LIKE 'nul%'")"
check "U+3164 and U+115F host" 'blank'$'\xef\xbf\xbd\xef\xbf\xbd'"host" "$(sql "SELECT host_name FROM alerts WHERE host_name LIKE 'blank%'")"
check "U+202E host mapped" "rlo"$'\xef\xbf\xbd'"host" "$(sql "SELECT host_name FROM alerts WHERE host_name LIKE 'rlo%'")"
check "backslash host raw" 'CORP\alice' "$(sql "SELECT host_name FROM alerts WHERE host_name LIKE 'CORP%'")"
check "10 KB host has no entity" "t" "$(sql "SELECT bool_and(host_name IS NULL) FROM alerts WHERE summary::jsonb->>'entity_host_refused' = 'too_long'")"
check "10 KB and 1025 character hosts are too_long" "2" "$(sql "SELECT count(*) FROM alerts WHERE summary::jsonb->>'entity_host_refused' = 'too_long'")"
check "two hosts sharing 256 characters are mixed" "1" "$(sql "SELECT count(*) FROM alerts WHERE summary::jsonb->>'entity_host_refused' = 'mixed' AND host_name IS NULL")"
check "no host over 256 characters" "t" "$(sql "SELECT coalesce(max(length(host_name)), 0) <= 256 FROM alerts WHERE rule_id = 'intel.retro_match.ip'")"
sql "SELECT host_name, summary::jsonb->>'entity_host_refused', summary::jsonb->>'entity_host_cut', summary::jsonb->>'host_cut' FROM alerts WHERE rule_id = 'intel.retro_match.ip' ORDER BY id"
sql "SELECT rule_id, severity, left(event_ids::text, 20), left(summary, 200) FROM alerts WHERE tenant = 'tenant-a' ORDER BY id LIMIT 3"
echo "non-IP count in the summary: $(grep -o 'not_an_ip=[0-9]*' full.out | sort -u | tr '\n' ' ')"
grep -q 'inserted=0' full.out && echo "PASS second round inserted 0" || { echo "FAIL second round inserted 0"; failures=$((failures + 1)); }

echo "--- live reload: a window shorter than interval plus margin is refused, the old settings stay"
cp full.yaml reload.yaml
/tmp/retro_schedule reload.yaml audit-reload.jsonl reload.state 6 >reload.out &
reload_pid=$!
sleep 2
sed -i 's/window_seconds: 360/window_seconds: 100/' reload.yaml
sleep 3
sed -i 's/interval_seconds: 60/interval_seconds: 61/; s/window_seconds: 100/window_seconds: 400/' reload.yaml
wait "$reload_pid"
cat reload.out
echo "audit entries: $(wc -l <audit-reload.jsonl)"
grep -i 'refus' audit-reload.jsonl | cut -c1-400 || echo 'FAIL no refusal audited'

echo "--- restart: the saved window end names a gap, a missing or bad state file is named"
now_epoch="$(date +%s)"
printf 'tenant-a %s' "$((now_epoch - 7200))" >gap.state
/tmp/retro_schedule full.yaml audit-gap.jsonl gap.state 1 | tee gap.out
grep -q '^start resumed$' gap.out && grep -q 'gap=true' gap.out && echo "PASS restart after downtime longer than the window names gap" || { echo "FAIL gap not named"; failures=$((failures + 1)); }
check "state file holds the new end" "1" "$(awk -v floor="$now_epoch" '$2 >= floor { print 1 }' gap.state)"
/tmp/retro_schedule full.yaml audit-gap2.jsonl gap.state 1 | tee gap2.out
grep -q 'gap=false' gap2.out && echo "PASS an immediate restart names no gap" || { echo "FAIL gap named on a covered restart"; failures=$((failures + 1)); }
/tmp/retro_schedule full.yaml audit-none.jsonl none.state 1 | tee none.out
grep -q '^start no_previous_run$' none.out && echo "PASS missing state named once" || { echo "FAIL no_previous_run not named"; failures=$((failures + 1)); }
printf 'tenant-a %s' "$(printf '9%.0s' $(seq 1 21))" >bad.state
/tmp/retro_schedule full.yaml audit-bad.jsonl bad.state 1 | tee bad.out
grep -q '^start state_unreadable$' bad.out && echo "PASS oversized state named" || { echo "FAIL state_unreadable not named"; failures=$((failures + 1)); }
printf 'tenant-a 253402300799' >ahead.state
/tmp/retro_schedule full.yaml audit-ahead.jsonl ahead.state 1 | tee ahead.out
grep -q '^start state_ahead$' ahead.out && echo "PASS forged future end named" || { echo "FAIL state_ahead not named"; failures=$((failures + 1)); }
printf 'tenant-b %s' "$((now_epoch - 60))" >other.state
/tmp/retro_schedule full.yaml audit-other.jsonl other.state 1 | tee other.out
grep -q '^start state_other_tenant$' other.out && echo "PASS other tenant state named" || { echo "FAIL state_other_tenant not named"; failures=$((failures + 1)); }
printf 'victim-bytes' >victim.txt
ln -s victim.txt plant.state.tmp
printf 'tenant-a %s' "$((now_epoch - 60))" >plant.state
/tmp/retro_schedule full.yaml audit-plant.jsonl plant.state 1 | tee plant.out
ls -l plant.state plant.state.tmp victim.txt
check "planted link left the victim unchanged" "victim-bytes" "$(cat victim.txt)"
check "state file is a regular file" "regular file" "$(stat -c %F plant.state)"

echo "--- a hard-linked state file is refused"
printf 'tenant-a %s' "$((now_epoch - 60))" >linked.state
ln linked.state linked.second
/tmp/retro_schedule full.yaml audit-linked.jsonl linked.state 1 | tee linked.out
grep -q '^start state_unreadable$' linked.out && echo "PASS hard-linked state named" || { echo "FAIL hard link accepted"; failures=$((failures + 1)); }

echo "--- the reader is the loader: refused at start and at reload, old settings kept"
sed "s/user: retro_reader/user: $CLICKHOUSE_USER/" full.yaml >equal.yaml
if /tmp/retro_schedule equal.yaml audit-equal.jsonl equal.state 1 >equal.out 2>equal.err; then
    echo "FAIL equal reader accepted at start"; failures=$((failures + 1))
else
    grep -q 'ReaderIsLoader' equal.err && echo "PASS refused at start: $(head -c 200 equal.err)" || { echo "FAIL not named"; failures=$((failures + 1)); }
fi
cp full.yaml equal-reload.yaml
/tmp/retro_schedule equal-reload.yaml audit-equal-reload.jsonl equal-reload.state 4 >equal-reload.out &
equal_pid=$!
sleep 2
sed -i "s/user: retro_reader/user: $CLICKHOUSE_USER/" equal-reload.yaml
sleep 3
wait "$equal_pid"
grep -ci 'denied\|refus' audit-equal-reload.jsonl | sed 's/^/audited refusals: /'
grep -qi 'denied\|refus' audit-equal-reload.jsonl && echo "PASS reload refused and audited" || { echo "FAIL equal reader reload not audited"; failures=$((failures + 1)); }
grep -c 'done' equal-reload.out | sed 's/^/rounds on the old settings: /'

echo "--- foreign dictionary: a second tenant in the shared table"
printf 'feeds: []\n' >other-tenant.yaml
{ printf 'feeds:\n  - name: lab\n    format: crowdsec\n    path: unused.txt\nclickhouse:\n'; clickhouse_block "$CLICKHOUSE_USER" ch.pw tenant-b; } >other-tenant.yaml
head -1 iocs.jsonl >iocs-b.jsonl
load_iocs other-tenant.yaml iocs-b.jsonl
if /tmp/retro_run reader.yaml ostyr events "$(date -u -d '-10 minutes' +%FT%TZ)" "$(date -u +%FT%TZ)" >foreign.out 2>foreign.err; then
    echo "FAIL foreign dictionary accepted"; failures=$((failures + 1))
else
    cat foreign.err | head -3
    grep -q 'ForeignDictionary' foreign.err && echo "PASS ForeignDictionary" || { echo "FAIL foreign_dictionary not named"; failures=$((failures + 1)); }
fi
check "no alert was added by the refused run" "11" "$(sql "SELECT count(*) FROM alerts WHERE tenant = 'tenant-a' AND rule_id = 'intel.retro_match.ip'")"

echo "--- forced timeout: code of the slow view"
ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE tenant = 'tenant-b' SETTINGS mutations_sync = 2" >/dev/null
if /tmp/retro_run reader.yaml ostyr events_slow "$(date -u -d '-10 minutes' +%FT%TZ)" "$(date -u +%FT%TZ)" seconds=1 >slow.out 2>slow.err; then
    echo "FAIL slow view not refused"; failures=$((failures + 1))
else
    head -3 slow.err
    grep -q 'Timeout' slow.err && echo "PASS slow view is Timeout" || { echo "FAIL slow view is not Timeout"; failures=$((failures + 1)); }
fi
curl -sS -D - -o /dev/null --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/?max_execution_time=1" \
    --data-binary "SELECT count() FROM ostyr.events_slow" | grep -i 'x-clickhouse-exception-code'

echo "--- a reload that changes the tenant saves under the new tenant (the table then holds tenant-b only)"
ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE 1 SETTINGS mutations_sync = 2" >/dev/null
load_iocs other-tenant.yaml iocs-b.jsonl
sleep 3
cp full.yaml tenant-reload.yaml
rm -f tenant-reload.state
/tmp/retro_schedule tenant-reload.yaml audit-tenant-reload.jsonl tenant-reload.state 16 >tenant-reload.out &
tenant_pid=$!
sleep 3
sed -i '/^retro:/,$ s/tenant: tenant-a/tenant: tenant-b/' tenant-reload.yaml
wait "$tenant_pid"
cat tenant-reload.out
cat tenant-reload.state; echo
check "state file holds the new tenant" "tenant-b" "$(cut -d' ' -f1 tenant-reload.state)"
/tmp/retro_schedule full.yaml audit-tenant-back.jsonl tenant-reload.state 1 | tee tenant-back.out
grep -q '^start state_other_tenant$' tenant-back.out && echo "PASS restart under tenant-a names state_other_tenant" || { echo "FAIL other tenant not named"; failures=$((failures + 1)); }

echo "--- flood: private and very common indicators do not hide a real one (R01TI4A1)"
ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE 1 SETTINGS mutations_sync = 2" >/dev/null
ch "TRUNCATE TABLE ostyr.events" >/dev/null
reset_alerts
flood_line() {
    printf '{"ioc_type":"cidr","value":"%s","tlp":"red"}\n' "$1"
}
{
    flood_line 10.0.0.0/8
    flood_line 8.8.8.8
    for octet in $(seq 20 81); do flood_line "$octet.0.0.0/8"; done
    flood_line 192.0.2.66
} >flood.jsonl
ch "INSERT INTO ostyr.events SELECT 'tenant-a', now() - 130 - number % 60, concat('10.0.0.', toString(number % 13 + 2)), concat(toString(20 + number % 62), '.', toString(intDiv(number, 62) % 250), '.7.9'), concat('desk-', toString(number % 13)) FROM numbers(20000)" >/dev/null
ch "INSERT INTO ostyr.events SELECT 'tenant-a', now() - 125, concat('10.0.0.', toString(number + 2)), '8.8.8.8', concat('desk-', toString(number)) FROM numbers(13)" >/dev/null
ch "INSERT INTO ostyr.events VALUES ('tenant-a', now() - 100, '10.0.0.5', '192.0.2.66', 'desk-3')" >/dev/null
load_iocs full.yaml flood.jsonl
sleep 3
matched_alerts() { sql "SELECT count(*) FROM alerts WHERE tenant = 'tenant-a' AND rule_id = 'intel.retro_match.ip' AND summary::jsonb->>'$1' LIKE '$2'"; }
timeout 60 /tmp/retro_schedule full.yaml audit-flood.jsonl flood.state 1 2>flood.err | tee flood.out
plain() { sed 's/\x1b\[[0-9;]*m//g' "$1"; }
plain flood.err | grep 'retro round done' || true
check "the real indicator is alerted" "1" "$(matched_alerts indicator 192.0.2.66)"
check "no alert has a private matched address" "0" "$(matched_alerts matched_ip '%10.0.0.%')"
check "the run is one insert of 499 groups and the truncation alert" "500" "$(sql "SELECT count(*) FROM alerts WHERE tenant = 'tenant-a'")"
check "the truncation alert counts every cut indicator" "62 10 52 64" "$(sql "SELECT concat_ws(' ', summary::jsonb->>'cut_indicators', jsonb_array_length(summary::jsonb->'cut'), summary::jsonb->>'cut_not_named', summary::jsonb->>'indicators_matched') FROM alerts WHERE tenant = 'tenant-a' AND rule_id = 'intel.retro_match.truncated'")"
sql "SELECT summary FROM alerts WHERE tenant = 'tenant-a' AND rule_id = 'intel.retro_match.truncated'" | cut -c1-500
check "no indicator in the journal" "0" "$(grep -c '192\.0\.2\.66\|8\.8\.8\.8' flood.err || true)"

echo "--- live reload of ignore_networks: the operator's network stops alerting, the count goes up"
reset_alerts
ch "TRUNCATE TABLE ostyr.events" >/dev/null
ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE 1 SETTINGS mutations_sync = 2" >/dev/null
{ flood_line 8.8.8.8; flood_line 192.0.2.66; } >pair.jsonl
load_iocs full.yaml pair.jsonl
sleep 3
dns_events() { ch "INSERT INTO ostyr.events SELECT 'tenant-a', now(), '10.0.0.9', '8.8.8.8', concat('$1-', toString(number)) FROM numbers($2)" >/dev/null; }
dns_events before 6
sleep 2
cp full.yaml ignore.yaml
timeout 120 /tmp/retro_schedule ignore.yaml audit-ignore.jsonl ignore.state 14 2>ignore.err >ignore.out &
ignore_pid=$!
sleep 5
check "8.8.8.8 is alerted before the reload" "6" "$(matched_alerts indicator 8.8.8.8)"
printf '  ignore_networks:\n    - 8.8.8.8/32\n' >>ignore.yaml
dns_events after 4
ch "INSERT INTO ostyr.events VALUES ('tenant-a', now(), '10.0.0.5', '192.0.2.66', 'desk-3')" >/dev/null
wait "$ignore_pid"
plain ignore.err | grep 'retro round done' | grep -o 'ignored=.*' | tee ignored.out
check "4 later hosts are not alerted for 8.8.8.8" "6" "$(matched_alerts indicator 8.8.8.8)"
check "the round after the reload still alerts the real indicator" "1" "$(matched_alerts indicator 192.0.2.66)"
check "ignored counts and entries per round" "ignored=0 ignored_unknown=false ignored_networks=0|ignored=10 ignored_unknown=false ignored_networks=1|" "$(tr '\n' '|' <ignored.out)"
printf '    - 82.0.0.0/8\n' >>ignore.yaml
if timeout 60 /tmp/retro_schedule ignore.yaml audit-wide.jsonl wide.state 1 >wide.out 2>wide.err; then
    echo "FAIL a /8 was accepted"; failures=$((failures + 1))
else
    grep -q 'IgnoreNetworks(Entry(1))' wide.err && echo "PASS a /8 is refused by its index" || { echo "FAIL the refusal does not name the entry"; failures=$((failures + 1)); }
fi

echo "--- a syslog line is no proof of its source: 1200 claimed addresses raise nothing, an agent's event does (R01LG3B1)"
reset_alerts
ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE 1 SETTINGS mutations_sync = 2" >/dev/null
ch "DROP TABLE ostyr.events_slow" >/dev/null
ch "DROP TABLE ostyr.events SYNC" >/dev/null
ch "CREATE TABLE ostyr.events (tenant String, \`@timestamp\` DateTime('UTC'), \`source.ip\` String, \`destination.ip\` String, \`host.name\` String, \`event.dataset\` LowCardinality(String)) ENGINE = MergeTree ORDER BY (tenant, \`@timestamp\`)" >/dev/null
{
    for number in $(seq 0 1199); do flood_line "45.0.$((number / 200)).$((number % 200 + 1))"; done
    for last in 66 67 68 69 70 71; do flood_line "192.0.2.$last"; done
    flood_line 203.0.113.9
} >claims.jsonl
load_iocs full.yaml claims.jsonl
sleep 3
cp full.yaml claims.yaml
printf '  ignore_networks:\n    - 203.0.113.9/32\n' >>claims.yaml
round_of() {
    timeout 60 /tmp/retro_schedule claims.yaml "audit-$1.jsonl" "$1.state" 1 >"$1.out" 2>"$1.err"
    cat "$1.out" >&2
    grep -oE " ($2)=[^ ]*" "$1.out" | tr -d '\n' | sed 's/^ //'
}
event_columns="(tenant, \`@timestamp\`, \`source.ip\`, \`destination.ip\`, \`host.name\`, \`event.dataset\`)"
ch "INSERT INTO ostyr.events $event_columns SELECT 'tenant-a', now() - 30, concat('45.0.', toString(intDiv(number, 200)), '.', toString(number % 200 + 1)), '', concat('claimed-', toString(number % 60)), 'syslog.auth' FROM numbers(1200)" >/dev/null
ch "INSERT INTO ostyr.events $event_columns VALUES
 ('tenant-a', now() - 30, 'x', '', 'claimed-1', 'syslog.auth'),
 ('tenant-a', now() - 30, '203.0.113.9', '', 'claimed-1', 'syslog.daemon'),
 ('tenant-a', now() - 30, '192.0.2.66', '', 'agent-host', 'linux.auth')" >/dev/null
check "the flood leaves one group, no cut, no refused address, nothing ignored" "groups=1 not_an_ip=0 truncated=false ignored=Some(0)" "$(round_of claims 'groups|not_an_ip|truncated|ignored')"
check "the one alert is the agent's" "intel.retro_match.ip agent-host" "$(sql "SELECT rule_id || ' ' || host_name FROM alerts WHERE tenant = 'tenant-a'")"
ch "INSERT INTO ostyr.events $event_columns VALUES
 ('tenant-a', now() - 30, '192.0.2.67', '', 'no-dataset', ''),
 ('tenant-a', now() - 30, '192.0.2.68', '', 'journal', 'journald.syslog'),
 ('tenant-a', now() - 30, '192.0.2.69', '', 'longer-word', 'syslogx.a'),
 ('tenant-a', now() - 30, '192.0.2.70', '', 'no-dot', 'syslog'),
 ('tenant-a', now() - 30, '192.0.2.71', '', 'upper-case', 'SYSLOG.auth'),
 ('tenant-a', now() - 30, 'x', '', 'agent-host', 'linux.auth'),
 ('tenant-a', now() - 30, '203.0.113.9', '', 'agent-host', 'linux.auth')" >/dev/null
check "every other dataset is told, counted and ignored as before" "groups=6 not_an_ip=1 truncated=false inserted=5 known=1 ignored=Some(1)" "$(round_of others 'groups|not_an_ip|truncated|inserted|known|ignored')"
check "the machines named" "agent-host journal longer-word no-dataset no-dot upper-case" "$(sql "SELECT string_agg(host_name, ' ' ORDER BY host_name COLLATE \"C\") FROM alerts WHERE tenant = 'tenant-a'")"
check "a second round adds nothing" "inserted=0 known=6" "$(round_of again 'inserted|known')"

echo "--- a failed round names its cause and is retried 300 s after it ended, not after the interval of 3600 s"
printf 'wrong-password' >retry.pw
feeds_file retry.yaml 499 3600 4000
sed -i 's/reader\.pw/retry.pw/' retry.yaml
timeout 600 /tmp/retro_schedule retry.yaml audit-retry.jsonl retry.state 70 2>retry.err >retry.out &
retry_pid=$!
for _ in $(seq 1 60); do grep -q 'retro round failed' retry.err && break; sleep 1; done
printf '%s' 'reader-password-lab' >retry.pw
wait "$retry_pid"
plain retry.err | grep 'retro round\|clock_set_back' | tee rounds.out
cat retry.out
check "one failed round, then one good round" "failed done" "$(grep -o 'retro round [a-z]*' rounds.out | cut -d' ' -f3 | tr '\n' ' ' | sed 's/ $//')"
check "the cause is in the log" "1" "$(grep -c 'cause="the retro run failed: the read was refused: Unauthorized"' rounds.out)"
check "no password in the log" "0" "$(grep -c 'wrong-password\|reader-password-lab' retry.err || true)"
waited="$(($(date -d "$(sed -n 2p rounds.out | cut -d' ' -f1)" +%s) - $(date -d "$(sed -n 1p rounds.out | cut -d' ' -f1)" +%s)))"
check "retried after 300 s (waited $waited s)" "yes" "$( ((waited >= 300 && waited < 330)) && echo yes || echo no)"

echo "failures: $failures"
exit "$failures"
REMOTE
