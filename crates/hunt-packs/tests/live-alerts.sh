#!/bin/bash
# Run as root on the datastore-pair client VM: live checks of the hunt finding alerts (T959A).
# Usage: [SUPER_SSH="ssh ... ubuntu@<datastore>"] live-alerts.sh <bin-dir with ostyr-hunt, hunt_state, risk_seed, risk_scores> <events-ddl.sql: the first statement creates `events`> <risk-weights.yaml>
# SUPER_SSH reaches the datastore VM: step 7 creates a role there as the postgres superuser (the lab user cannot). Step 7 adds the pg_hba.conf line `hostssl all hunt_min 0.0.0.0/0 scram-sha-256` itself and removes it at the end.
set -euo pipefail
BIN=$1
DDL=$2
WEIGHTS=$3
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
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
EOF
cat >"$WORK/ch.yaml" <<EOF
url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
user: $CLICKHOUSE_USER
password_file: $WORK/ch.password
ca_file: $DATASTORE_CA
timeout_ms: 30000
EOF
cat >"$WORK/module.yaml" <<EOF
name: risk
version: "1"
settings:
  pg_settings: $WORK/pg.yaml
EOF
mkdir "$WORK/packs"
sql() { PGPASSWORD=$POSTGRES_PASSWORD PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -v ON_ERROR_STOP=1 -At "$@"; }
clickhouse() { curl --fail --silent --show-error --cacert "$DATASTORE_CA" --user "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" --data-binary "$1" "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/"; }
clickhouse "$(sed -n '1,/^;$/p' "$DDL" | sed '$d')"
clickhouse "ALTER TABLE events DELETE WHERE tenant LIKE 'tha%' SETTINGS mutations_sync = 2"

END=$(( $(date +%s) / 3600 * 3600 ))
START=$(( END - 3600 ))
row() { printf '{"@timestamp":"%s","tenant":"%s","host.name":"%s","process.executable":"%s","destination.ip":"%s","event.category":["%s"]}\n' \
    "$(date -u -d "@$1" '+%Y-%m-%d %H:%M:%S')" "$2" "$3" "$4" "$5" "$6"; }
{
    for host in h1 h2 h3 h4; do
        row $((START + 100)) thaa "$host" /bin/bash 0.0.0.0 process
        row $((START + 110)) thab "$host" /bin/bash 0.0.0.0 process
    done
    row $((START + 200)) thaa h1 /opt/rare-a.exe 0.0.0.0 process
    row $((START + 210)) thab h9 /opt/rare-b1.exe 0.0.0.0 process
    row $((START + 220)) thab h8 /opt/rare-b2.exe 0.0.0.0 process
    row $((START + 230)) thaa 'CORP\\alice' /opt/corp.exe 0.0.0.0 process
    row $((START + 240)) thaa 'tab\there' /opt/tab.exe 0.0.0.0 process
    row $((START + 300)) thaa h7 '' 10.0.0.9 network
    row $((START + 300)) thab h6 '' 10.0.0.8 network
    row $((START + 100)) thac 'esc\u001b[31mred' /opt/esc.exe 0.0.0.0 process
    row $((START + 110)) thac 'nul\u0000byte' /opt/nul.exe 0.0.0.0 process
    row $((START + 120)) thac 'blank\u3164' /opt/blank.exe 0.0.0.0 process
    row $((START + 130)) thac '-x' /opt/dash.exe 0.0.0.0 process
    row $((START + 140)) thac "$(printf 'k%.0s' $(seq 1 10240))" /opt/long.exe 0.0.0.0 process
    row $((START + 150)) thac "$(printf 'm%.0s' $(seq 1 300))" /opt/cut.exe 0.0.0.0 process
    row $((START + 160)) thac "$(printf 'n%.0s' $(seq 1 1025))" /opt/l1025.exe 0.0.0.0 process
    row $((START + 170)) thac 'rtl\u202eend' /opt/rtl.exe 0.0.0.0 process
} >"$WORK/events.jsonl"
curl --fail --silent --show-error --cacert "$DATASTORE_CA" --user "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" --data-binary "@$WORK/events.jsonl" \
    "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/?query=INSERT%20INTO%20events%20(%60%40timestamp%60%2C%20tenant%2C%20%60host.name%60%2C%20%60process.executable%60%2C%20%60destination.ip%60%2C%20%60event.category%60)%20FORMAT%20JSONEachRow"
echo "--- seeded rows per tenant"
clickhouse "SELECT tenant, count() FROM events WHERE tenant LIKE 'tha%' GROUP BY tenant ORDER BY tenant FORMAT TabSeparated"
echo "--- the value clickhouse-client prints for the two special hosts (TSV, escaped)"
clickhouse "SELECT \`host.name\` FROM events WHERE tenant = 'thaa' AND \`process.executable\` IN ('/opt/corp.exe', '/opt/tab.exe') ORDER BY \`process.executable\` FORMAT TabSeparated"

cat >"$WORK/packs/count.yaml" <<EOF
packs:
  - id: count-net
    title: Network events
    hypothesis: Any network event in the window is a finding
    technique: T1071
    source: clickhouse
    query: >-
      SELECT 1 FROM events WHERE tenant = {tenant:String} AND \`@timestamp\` >= {window_start:DateTime64(3)} AND \`@timestamp\` < {window_end:DateTime64(3)} AND has(\`event.category\`, 'network')
    schedule_seconds: 3600
    window_seconds: 3600
    cost: {max_rows: 100000, max_seconds: 10, max_bytes_read: 100000000}
    baseline: {max_matches: 0}
EOF
WINDOW='AND `@timestamp` >= {window_start:DateTime64(3)} AND `@timestamp` < {window_end:DateTime64(3)}'
cat >"$WORK/hunt.yaml" <<EOF
pg_settings: $WORK/pg.yaml
clickhouse_settings: $WORK/ch.yaml
packs_dir: $WORK/packs
audit_file: $WORK/audit.log
tenants: [thaa, thab, thac]
tick_seconds: 10
stat_hunts:
  - id: rare-process
    entity_kind: host
    statistic:
      rarity:
        max_entities: 1
    query: >-
      SELECT \`host.name\`, \`process.executable\` FROM events WHERE tenant = {tenant:String} $WINDOW AND has(\`event.category\`, 'process')
    schedule_seconds: 3600
    window_seconds: 3600
    cost: {max_rows: 100000, max_seconds: 10, max_bytes_read: 100000000}
    max_rows: 1000
  - id: bulk
    entity_kind: host
    statistic:
      rarity:
        max_entities: 1
    query: >-
      SELECT concat('bulk', toString(number)), concat('key', toString(number)) FROM numbers(50000) WHERE {tenant:String} != '' AND {window_start:DateTime64(3)} < {window_end:DateTime64(3)}
    schedule_seconds: 3600
    window_seconds: 3600
    cost: {max_rows: 10000000, max_seconds: 20, max_bytes_read: 1000000000}
    max_rows: 50000
EOF
reset_state() { sql -c "DELETE FROM hunt_pack_findings WHERE tenant LIKE 'tha%'" -c "DELETE FROM hunt_pack_runs WHERE tenant LIKE 'tha%'" >/dev/null; }
reset_alerts() { sql -c "DELETE FROM alerts WHERE tenant LIKE 'tha%'" -c "DELETE FROM alert_outbox WHERE tenant LIKE 'tha%'" -c "DELETE FROM hunt_alert_budget WHERE tenant LIKE 'tha%'" >/dev/null; }
: >"$WORK/empty.tsv"
echo "--- the alerts namespace is migrated by the alerts module, never by ostyr-hunt"
"$BIN/risk_seed" "$WORK/module.yaml" thaa "$WORK/empty.tsv"
"$BIN/hunt_state" "$WORK/pg.yaml" get thaa x >/dev/null
reset_state
reset_alerts
run_hunt() { timeout "$1" "$BIN/ostyr-hunt" "$WORK/hunt.yaml" >"$WORK/run.log" 2>&1 || true; grep -v ' DEBUG ' "$WORK/run.log" | tail -${2:-8}; }
summary() {
    echo "alerts by tenant and rule"
    sql -F ' ' -c "SELECT tenant, rule_id, severity, count(*) FROM alerts WHERE tenant LIKE 'tha%' GROUP BY 1, 2, 3 ORDER BY 1, 2"
    echo "findings"
    sql -F ' ' -c "SELECT tenant, pack_id, matches FROM hunt_pack_findings WHERE tenant LIKE 'tha%' ORDER BY 1, 2"
    echo "budget"
    sql -F ' ' -c "SELECT tenant, finding_id, used FROM hunt_alert_budget WHERE tenant LIKE 'tha%' ORDER BY 1, 2"
}

echo "=== 1. first run: rarity hunt, bulk hunt and a count pack for three tenants"
run_hunt 30 12
summary
echo "--- entity alerts of tenant thaa (stored text through entity_text)"
sql -F ' ' -c "SELECT rule_id, severity, COALESCE(host_name, '-'), summary FROM alerts WHERE tenant = 'thaa' ORDER BY rule_id, host_name"
echo "--- risk scores: thaa lists its hunt hosts, thab its own, neither lists the other's"
"$BIN/risk_scores" "$WORK/module.yaml" "$WEIGHTS" thaa | cat -v
"$BIN/risk_scores" "$WORK/module.yaml" "$WEIGHTS" thab | cat -v
echo "--- tenant isolation: every hunt alert names its own tenant, no host crosses tenants"
sql -F ' ' -c "SELECT a.tenant, count(*) FROM alerts a WHERE a.rule_id LIKE 'hunt.%' AND a.host_name IN ('h8', 'h9') AND a.tenant <> 'thab' GROUP BY 1"
sql -F ' ' -c "SELECT a.tenant, count(*) FROM alerts a WHERE a.rule_id LIKE 'hunt.%' AND a.host_name = 'h1' AND a.tenant <> 'thaa' GROUP BY 1"

echo "=== 2. a second tick of the same windows adds no alert and no budget (state reset, windows run again)"
BEFORE=$(sql -c "SELECT count(*) FROM alerts WHERE tenant LIKE 'tha%'")
BUDGET_BEFORE=$(sql -c "SELECT COALESCE(sum(used), 0) FROM hunt_alert_budget WHERE tenant LIKE 'tha%'")
reset_state
run_hunt 30 3
AFTER=$(sql -c "SELECT count(*) FROM alerts WHERE tenant LIKE 'tha%'")
BUDGET_AFTER=$(sql -c "SELECT COALESCE(sum(used), 0) FROM hunt_alert_budget WHERE tenant LIKE 'tha%'")
echo "alerts before=$BEFORE after=$AFTER budget before=$BUDGET_BEFORE after=$BUDGET_AFTER"
[ "$BEFORE" = "$AFTER" ] && [ "$BUDGET_BEFORE" = "$BUDGET_AFTER" ] && echo "OK: no duplicate" || echo "FAIL: duplicate"

echo "=== 3. attack: 50 000 matched entities, at most 20 entity alerts per day plus one .more alert, the budget row says 20"
sql -F ' ' -c "SELECT rule_id, count(*) FROM alerts WHERE tenant = 'thaa' AND rule_id LIKE 'hunt.rarity.bulk%' GROUP BY 1 ORDER BY 1"
sql -F ' ' -c "SELECT summary FROM alerts WHERE tenant = 'thaa' AND rule_id = 'hunt.rarity.bulk.more'"

echo "=== 4. attack: alerts locked during a tick, the whole window rolls back and runs again, no duplicate after the release"
reset_state
reset_alerts
( sql -c "BEGIN; LOCK TABLE alerts IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(35); COMMIT;" >/dev/null 2>&1 ) &
LOCKER=$!
sleep 2
run_hunt 25 14
echo "findings and runs while locked (expect none stored for a finding window)"
sql -F ' ' -c "SELECT count(*) FROM hunt_pack_findings WHERE tenant LIKE 'tha%'"
timeout 60 tail --pid=$LOCKER -f /dev/null || true
run_hunt 30 3
summary
AFTER_LOCK=$(sql -c "SELECT count(*) FROM alerts WHERE tenant LIKE 'tha%'")
echo "alerts after release: $AFTER_LOCK (expect the same as the first run)"

echo "=== 5. attack: SIGKILL between the alert insert and record_done leaves nothing, and a restart writes each alert once"
reset_state
reset_alerts
( sql -c "BEGIN; LOCK TABLE hunt_pack_runs IN SHARE MODE; SELECT pg_sleep(40); COMMIT;" >/dev/null 2>&1 ) &
LOCKER=$!
sleep 2
"$BIN/ostyr-hunt" "$WORK/hunt.yaml" >"$WORK/kill.log" 2>&1 &
SERVICE=$!
ARRIVED=0
for attempt in $(seq 1 150); do
    if [ "$(sql -c "SELECT count(*) FROM pg_stat_activity WHERE query LIKE 'INSERT INTO hunt_pack_runs%' AND wait_event_type = 'Lock'")" != 0 ]; then ARRIVED=1; break; fi
    sleep 0.2
done
echo "a state write is waiting on the lock (alerts and finding are written inside the transaction): $ARRIVED"
kill -KILL "$SERVICE"
wait "$SERVICE" 2>/dev/null || true
echo "the service is gone: $(pgrep -x ostyr-hunt | wc -l) ostyr-hunt processes left (expect 0)"
timeout 60 tail --pid=$LOCKER -f /dev/null || true
sleep 5
echo "after the kill and the release: alerts / findings / runs (expect 0 0 0)"
sql -F ' ' -c "SELECT (SELECT count(*) FROM alerts WHERE tenant LIKE 'tha%'), (SELECT count(*) FROM hunt_pack_findings WHERE tenant LIKE 'tha%'), (SELECT count(*) FROM hunt_pack_runs WHERE tenant LIKE 'tha%')"
run_hunt 30 3
summary

echo "=== 6. hostile entities of tenant thac (ESC, NUL, U+3164, U+202E, 300 and 1025 characters, 10 KB, -x): U+FFFD, digest mark or no entity, never raw in the store or the log"
sql -F ' ' -c "SELECT length(host_name), host_name FROM alerts WHERE tenant = 'thac' AND rule_id = 'hunt.rarity.rare-process' ORDER BY host_name" | cat -v | cut -c1-200
echo "raw control bytes in stored host names (expect 0):"
sql -c "SELECT count(*) FROM alerts WHERE tenant LIKE 'tha%' AND host_name ~ '[[:cntrl:]]'"
echo "raw ESC bytes in the service log (expect 0):"
grep -c "$(printf '\033')" "$WORK/run.log" || true
echo "the two special hosts of thaa, stored value:"
sql -F ' ' -c "SELECT host_name FROM alerts WHERE tenant = 'thaa' AND rule_id = 'hunt.rarity.rare-process' AND (host_name LIKE 'CORP%' OR host_name LIKE 'tab%') ORDER BY host_name"
echo "=== 7. the documented minimal role: NOSUPERUSER, only the grants of the crate notes, one tick writes alerts, a statement outside them is refused"
admin() { ${SUPER_SSH:-} sudo -u postgres psql -d "$POSTGRES_DATABASE" -v ON_ERROR_STOP=1 -q "$@"; }
HBA_LINE='hostssl all hunt_min 0.0.0.0/0 scram-sha-256'
HBA_FILE=$(admin -At <<<"SHOW hba_file;" | tr -d '[:space:]')
${SUPER_SSH:-} sudo cat "$HBA_FILE" | grep -qxF "$HBA_LINE" || printf '%s\n' "$HBA_LINE" | ${SUPER_SSH:-} sudo tee -a "$HBA_FILE" >/dev/null
admin <<<"SELECT pg_reload_conf();" >/dev/null
admin >/dev/null 2>&1 <<SQL || true
DROP OWNED BY hunt_min;
DROP ROLE IF EXISTS hunt_min;
SQL
admin <<SQL
CREATE ROLE hunt_min LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD 'hunt-min-pass';
GRANT CONNECT ON DATABASE $POSTGRES_DATABASE TO hunt_min;
GRANT USAGE ON SCHEMA public TO hunt_min;
GRANT SELECT ON public.schema_migrations TO hunt_min;
GRANT INSERT ON alerts, alert_outbox, playbook_outbox TO hunt_min;
GRANT SELECT, UPDATE, DELETE ON playbook_outbox TO hunt_min;
GRANT SELECT, INSERT, UPDATE ON alert_rule_budget TO hunt_min;
GRANT SELECT (tenant, id) ON alerts TO hunt_min;
GRANT SELECT, INSERT, UPDATE ON hunt_pack_findings, hunt_pack_runs TO hunt_min;
GRANT SELECT, INSERT, UPDATE, DELETE ON hunt_alert_budget TO hunt_min;
SQL
printf '%s' 'hunt-min-pass' >"$WORK/min.password"
sed -e "s|^user: .*|user: hunt_min|" -e "s|^password_file: .*|password_file: $WORK/min.password|" "$WORK/pg.yaml" >"$WORK/pg-min.yaml"
sed -e "s|^pg_settings: .*|pg_settings: $WORK/pg-min.yaml|" -e "s|^tenants: .*|tenants: [thaa]|" "$WORK/hunt.yaml" >"$WORK/hunt-min.yaml"
reset_state
reset_alerts
timeout 30 "$BIN/ostyr-hunt" "$WORK/hunt-min.yaml" >"$WORK/min.log" 2>&1 || true
grep -v ' DEBUG ' "$WORK/min.log" | tail -4
echo "alerts written as hunt_min (rule, count):"
sql -F ' ' -c "SELECT rule_id, count(*) FROM alerts WHERE tenant = 'thaa' GROUP BY 1 ORDER BY 1"
echo "a statement outside the grants, as hunt_min (expect permission denied):"
PGPASSWORD=hunt-min-pass PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U hunt_min -d "$POSTGRES_DATABASE" -At \
    -c "DELETE FROM alerts WHERE tenant = 'thaa'" 2>&1 || true
echo "against an existing table the role has no CREATE on public and the tick above started (T1041); the table missing, the start is refused by name (expect RecordTableUncreatable):"
admin <<<"ALTER TABLE public.schema_migrations RENAME TO schema_migrations_held;"
timeout 20 "$BIN/ostyr-hunt" "$WORK/hunt-min.yaml" >"$WORK/min2.log" 2>&1 || true
admin <<<"ALTER TABLE public.schema_migrations_held RENAME TO schema_migrations;"
grep -v ' DEBUG ' "$WORK/min2.log" | tail -2
reset_alerts
reset_state
admin <<<"DROP OWNED BY hunt_min; DROP ROLE hunt_min;"
${SUPER_SSH:-} sudo sed -i /hunt_min/d "$HBA_FILE"
admin <<<"SELECT pg_reload_conf();" >/dev/null
echo "=== done"
