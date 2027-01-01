#!/usr/bin/env bash
# Usage: crates/hunt-packs/tests/live-intel-run.sh <lab-state-dir>
# Live check of the intel retro run (T958D1) on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>). Needs the musl release builds of
# ostyr-intel and the hunt_intel_run example (cargo build --release --target x86_64-unknown-linux-musl -p hunt-packs --example hunt_intel_run -p intel-feeds --bin ostyr-intel).
# The lab users.d file of ostyr_dict (read-only users) must grant SELECT on ostyr.iocs_ia_v2 and ostyr.iocs_ib_v2.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: live-intel-run.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
target="$here/target/x86_64-unknown-linux-musl/release"
scp "${ssh_options[@]}" "$target/ostyr-intel" "$client_user@$client_address:/tmp/ostyr-intel" >/dev/null
scp "${ssh_options[@]}" "$target/examples/hunt_intel_run" "$client_user@$client_address:/tmp/hunt_intel_run" >/dev/null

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
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert "$DATASTORE_CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
sql() { PGPASSWORD=$POSTGRES_PASSWORD PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -v ON_ERROR_STOP=1 -At "$@"; }
printf 'host: %s\nport: %s\ndatabase: %s\nuser: %s\npassword_file: %s/pg.pw\nca_file: %s\n' "$DATASTORE_DOMAIN" "$POSTGRES_PORT" "$POSTGRES_DATABASE" "$POSTGRES_USER" "$work" "$DATASTORE_CA" >pg.yaml
printf 'url: %s\nuser: %s\npassword_file: %s/ch.pw\nca_file: %s\n' "$url" "$CLICKHOUSE_USER" "$work" "$DATASTORE_CA" >loader.yaml
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
now=$(date +%s)
run() { /tmp/hunt_intel_run pg.yaml loader.yaml "reader-$1.yaml" ostyr events "$2" "$now" 2592000 "${3:-200}"; }

echo "--- setup: events 30 days old for tenants ia and ib, one IOC table and dictionary per tenant, one reader user per tenant"
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events" >/dev/null
ch "CREATE TABLE ostyr.events (tenant String, \`@timestamp\` DateTime('UTC'), \`source.ip\` String, \`destination.ip\` String, \`host.name\` String, \`event.dataset\` LowCardinality(String) MATERIALIZED if(\`host.name\` = 'syslog-host', 'syslog.auth', '')) ENGINE = MergeTree ORDER BY (tenant, \`@timestamp\`)" >/dev/null
ch "INSERT INTO ostyr.events VALUES
 ('ia', now() - 2592000 + 3600, '192.0.2.1', '10.0.0.1', 'a-host'),
 ('ia', now() - 2592000 + 3600, '10.0.0.9', '10.0.0.1', 'a-other'),
 ('ia', now() - 2592000 + 3600, '198.51.100.77', '10.0.0.1', 'syslog-host'),
 ('ib', now() - 2592000 + 3600, '192.0.2.1', '10.0.0.1', 'b-host'),
 ('ib', now() - 2592000 + 3600, '203.0.113.9', '10.0.0.2', 'b-host2')" >/dev/null
for tenant in ia ib; do
    ch "DROP DICTIONARY IF EXISTS ostyr.ioc_trie_$tenant" >/dev/null
    ch "DROP TABLE IF EXISTS ostyr.iocs_${tenant}_v2" >/dev/null
    ch "DROP TABLE IF EXISTS ostyr.iocs_$tenant" >/dev/null
    ch "CREATE USER IF NOT EXISTS hunt_reader_$tenant IDENTIFIED BY 'reader-password-lab'" >/dev/null
    ch "GRANT SELECT ON ostyr.events TO hunt_reader_$tenant" >/dev/null
    ch "GRANT SELECT ON ostyr.iocs_${tenant}_v2 TO hunt_reader_$tenant" >/dev/null
    ch "GRANT dictGet ON ostyr.ioc_trie_$tenant TO hunt_reader_$tenant" >/dev/null
    printf 'url: %s\nuser: hunt_reader_%s\npassword_file: %s/reader.pw\nca_file: %s\ndatabase: ostyr\ntable: iocs_%s\ndictionary: ioc_trie_%s\ndictionary_user: ostyr_dict\ndictionary_port: 9440\ntenant: %s\ntimeout_ms: 60000\n' "$url" "$tenant" "$work" "$DATASTORE_CA" "$tenant" "$tenant" "$tenant" >"reader-$tenant.yaml"
done
printf 'value\n198.51.100.77\n192.0.2.1\n198.51.100.200\n' >ia.csv
printf 'value\n203.0.113.9\n' >ib.csv
for tenant in ia ib; do
    {
        printf 'feeds:\n  - name: lab\n    format: csv\n    path: %s/%s.csv\n    tlp: amber\n    ttl_seconds: 4000000000\n    mapping:\n      value: value\nclickhouse:\n' "$work" "$tenant"
        printf '  url: %s\n  user: %s\n  password_file: %s/ch.pw\n  ca_file: %s\n  database: ostyr\n  table: iocs_%s\n  dictionary: ioc_trie_%s\n  dictionary_user: ostyr_dict\n  dictionary_port: 9440\n  tenant: %s\n' "$url" "$CLICKHOUSE_USER" "$work" "$DATASTORE_CA" "$tenant" "$tenant" "$tenant"
    } >"feeds-$tenant.yaml"
    printf 'feeds_file: %s/feeds-%s.yaml\naudit_file: %s/audit-%s.jsonl\ninterval_seconds: 60\n' "$work" "$tenant" "$work" "$tenant" >"service-$tenant.yaml"
    timeout 300 /tmp/ostyr-intel "service-$tenant.yaml" 2>"run-$tenant.log" &
    pid=$!
    for _ in $(seq 1 120); do grep -q 'intel round' "run-$tenant.log" && break; sleep 1; done
    kill -TERM "$pid"
    wait "$pid" || true
    grep 'intel round' "run-$tenant.log" | cut -c1-200
done
sleep 3
sql -c "DELETE FROM hunt_intel_hunted WHERE tenant IN ('ia', 'ib'); DELETE FROM hunt_intel_alert_budget WHERE tenant IN ('ia', 'ib'); DELETE FROM alert_outbox WHERE tenant IN ('ia', 'ib'); DELETE FROM playbook_outbox WHERE tenant IN ('ia', 'ib'); DELETE FROM alerts WHERE tenant IN ('ia', 'ib')" 2>/dev/null || true
printf 'ipv4\t198.51.100.77\n' >values-1.tsv
printf 'ipv4\t198.51.100.77\nipv4\t192.0.2.1\n' >values-2.tsv
printf 'ipv4\t198.51.100.77\nipv4\t192.0.2.1\nipv4\t198.51.100.200\n' >values-3.tsv
printf 'ipv4\t203.0.113.9\n' >values-b.tsv

echo "--- 1. a first value that only a syslog line claims: recorded, no alert, the whole reservation back"
check "round 1" "new=1 reserved=200 hunted=1 inserted=0 returned=200 batches=1 refused_values=0 over_budget=0 stop=none" "$(run ia values-1.tsv)"
check "round 1 budget" "0" "$(sql -c "SELECT used FROM hunt_intel_alert_budget WHERE tenant = 'ia'")"
echo "--- 2. a new indicator matching one event raises one alert for ia only"
check "round 2" "new=1 reserved=200 hunted=1 inserted=1 returned=199 batches=1 refused_values=0 over_budget=0 stop=none" "$(run ia values-2.tsv)"
check "alerts by tenant" "ia|1" "$(sql -c "SELECT tenant, count(*) FROM alerts WHERE tenant IN ('ia', 'ib') GROUP BY tenant")"
check "alert host" "a-host" "$(sql -c "SELECT host_name FROM alerts WHERE tenant = 'ia'")"
check "hunted rows" "198.51.100.77|complete|t
192.0.2.1|complete|t" "$(sql -c "SELECT value, outcome, hunted_at IS NOT NULL FROM hunt_intel_hunted WHERE tenant = 'ia' ORDER BY first_live_at, value DESC")"
check "budget row read back" "1" "$(sql -c "SELECT used FROM hunt_intel_alert_budget WHERE tenant = 'ia'")"
echo "--- 3. a second round hunts nothing and returns its whole reservation"
check "round 3" "new=0 reserved=200 hunted=0 inserted=0 returned=200 batches=0 refused_values=0 over_budget=0 stop=none" "$(run ia values-2.tsv)"
check "budget after round 3" "1" "$(sql -c "SELECT used FROM hunt_intel_alert_budget WHERE tenant = 'ia'")"
echo "--- 4. tenant ib on the shared events table: its own value, its own alert, nothing of ia's"
check "round ib" "new=1 reserved=200 hunted=1 inserted=1 returned=199 batches=1 refused_values=0 over_budget=0 stop=none" "$(run ib values-b.tsv)"
check "alerts by tenant after ib" "ia|1
ib|1" "$(sql -c "SELECT tenant, count(*) FROM alerts WHERE tenant IN ('ia', 'ib') GROUP BY tenant ORDER BY tenant")"
check "ib alert host" "b-host2" "$(sql -c "SELECT host_name FROM alerts WHERE tenant = 'ib'")"
check "ib rows" "1" "$(sql -c "SELECT count(*) FROM hunt_intel_hunted WHERE tenant = 'ib'")"

echo "--- attack: another tenant's row in ia's IOC table (foreign_dictionary): nothing recorded, the grant returned"
ch "INSERT INTO ostyr.iocs_ia_v2 (tenant, ioc_type, value, feed, feed_version, confidence, tlp, first_seen, last_seen, expires_at, version, checked) VALUES ('ib', 'ipv4', '192.0.2.1', 'evil', '1', 50, 'amber', now(), now(), now() + 86400, 1, 1)" >/dev/null
check "foreign dictionary" "new=1 reserved=200 hunted=0 inserted=0 returned=200 batches=0 refused_values=0 over_budget=0 stop=foreign_dictionary" "$(run ia values-3.tsv)"
check "value left pending" "f" "$(sql -c "SELECT hunted_at IS NOT NULL FROM hunt_intel_hunted WHERE tenant = 'ia' AND value = '198.51.100.200'")"
check "budget unchanged" "1" "$(sql -c "SELECT used FROM hunt_intel_alert_budget WHERE tenant = 'ia'")"
ch "ALTER TABLE ostyr.iocs_ia_v2 DELETE WHERE tenant = 'ib' SETTINGS mutations_sync = 2" >/dev/null

echo "--- attack: SIGKILL at random points of a round, then a clean round: no duplicate alert, no stuck budget"
sql -c "UPDATE hunt_intel_hunted SET hunted_at = NULL, outcome = NULL WHERE tenant = 'ia' AND value = '192.0.2.1'"
for delay in 0.02 0.04 0.06 0.08 0.1 0.12 0.15 0.2 0.3 0.4; do
    timeout -s KILL "$delay" /tmp/hunt_intel_run pg.yaml loader.yaml reader-ia.yaml ostyr events values-2.tsv "$now" 2592000 200 >/dev/null 2>&1 || true
done
echo "clean round after the kills: $(run ia values-2.tsv)"
check "no transaction left open by a killed round" "0" "$(sql -c "SELECT count(*) FROM pg_stat_activity WHERE state LIKE 'idle in transaction%' AND datname = '$POSTGRES_DATABASE'")"
check "no duplicate alert" "1" "$(sql -c "SELECT count(*) FROM alerts WHERE tenant = 'ia'")"
check "distinct ids" "1" "$(sql -c "SELECT count(DISTINCT id) FROM alerts WHERE tenant = 'ia'")"
check "the value is recorded" "t" "$(sql -c "SELECT hunted_at IS NOT NULL FROM hunt_intel_hunted WHERE tenant = 'ia' AND value = '192.0.2.1'")"
echo "budget after the kills (each killed round may leak its reservation until the day ends): $(sql -c "SELECT used FROM hunt_intel_alert_budget WHERE tenant = 'ia'")"

echo "--- attack: two processes on one tenant at once: the daily total never passes the cap, never goes negative"
sql -c "UPDATE hunt_intel_hunted SET hunted_at = NULL, outcome = NULL WHERE tenant = 'ia'" -c "UPDATE hunt_intel_alert_budget SET used = 0 WHERE tenant = 'ia'"
for _ in 1 2 3 4; do
    /tmp/hunt_intel_run pg.yaml loader.yaml reader-ia.yaml ostyr events values-2.tsv "$now" 2592000 600 >"race-$_.out" 2>&1 &
done
wait
cat race-*.out | cut -c1-120
check "budget within the cap and not negative" "t" "$(sql -c "SELECT used BETWEEN 0 AND 1000 FROM hunt_intel_alert_budget WHERE tenant = 'ia'")"
check "no duplicate alert after the race" "1" "$(sql -c "SELECT count(*) FROM alerts WHERE tenant = 'ia'")"
echo "budget row after the race: $(sql -c "SELECT used FROM hunt_intel_alert_budget WHERE tenant = 'ia'")"

echo "--- EXPLAIN (ANALYZE, BUFFERS) of the record statement under stale statistics: a new tenant, and an owner of 250000 rows (no ANALYZE)"
record_sql="$(/tmp/hunt_intel_run sql | awk -F'\t' '$1 == "record" { print $2 }')"
sql -c "ALTER TABLE hunt_intel_hunted SET (autovacuum_enabled = false)"
sql -c "DELETE FROM hunt_intel_hunted WHERE tenant IN ('big', 'fresh')"
sql -c "INSERT INTO hunt_intel_hunted (tenant, ioc_type, value, first_live_at) SELECT 'big', 'ipv4', '10.' || (n / 65536) || '.' || ((n / 256) % 256) || '.' || (n % 256), 1 FROM generate_series(1, 250000) AS n"
types="ARRAY[$(printf "'ipv4',%.0s" $(seq 1 499))'ipv4']"
values="ARRAY[$(for n in $(seq 1 499); do printf "'10.0.%d.%d'," $((n / 256)) $((n % 256)); done)'10.0.9.9']"
for tenant in big fresh; do
    for mode in auto force_generic_plan; do
        echo "tenant $tenant, plan_cache_mode $mode:"
        plan="$(sql <<SQL
BEGIN;
SET plan_cache_mode = $mode;
PREPARE record_plan(text, text[], text[], bigint) AS $record_sql;
EXPLAIN (ANALYZE, BUFFERS) EXECUTE record_plan('$tenant', $types, $values, 1);
ROLLBACK;
SQL
)"
        echo "$plan" | grep -E "Scan on|Scan using|Execution Time" | head -8
        check "no seq scan on hunt_intel_hunted ($tenant, $mode)" "0" "$(echo "$plan" | grep -c 'Seq Scan on hunt_intel_hunted')"
    done
done
sql -c "DELETE FROM hunt_intel_hunted WHERE tenant IN ('big', 'fresh')"
sql -c "ALTER TABLE hunt_intel_hunted RESET (autovacuum_enabled)"
echo "failures: $failures"
exit "$failures"
REMOTE
