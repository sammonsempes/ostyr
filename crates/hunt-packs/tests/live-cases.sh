#!/bin/bash
# Run as root on the datastore-pair client VM: live checks of the hunt finding cases (T959B).
# Usage: [SUPER_SSH="ssh ... ubuntu@<datastore>"] live-cases.sh <bin-dir with ostyr-hunt, hunt_state, cases_migrate, risk_seed> <events-ddl.sql> <cases-migrations-dir> <hunt-packs-migrations-dir>
# SUPER_SSH reaches the datastore VM: the role of step 9 and the scratch database of step 8 are created there as the postgres superuser.
# The lab pg_hba.conf must admit the role: `hostssl all hunt_min 0.0.0.0/0 scram-sha-256`.
# Env: MUTANT=no-share runs steps 1 to 5 with the FOR SHARE removed from the attach statement of the apply session (step 6 shows the difference).
set -euo pipefail
BIN=$1
DDL=$2
CASES_SQL=$3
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
timeout_ms: 20000
EOF
cat >"$WORK/module.yaml" <<EOF
name: risk
version: "1"
settings:
  pg_settings: $WORK/pg.yaml
EOF
mkdir "$WORK/packs"
sql() { PGPASSWORD=$POSTGRES_PASSWORD PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "${DB:-$POSTGRES_DATABASE}" -v ON_ERROR_STOP=1 -At "$@"; }
clickhouse() { curl --fail --silent --show-error --cacert "$DATASTORE_CA" --user "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" --data-binary "$1" "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/"; }
clickhouse "$(sed -n '1,/^;$/p' "$DDL" | sed '$d')"
clickhouse "ALTER TABLE events DELETE WHERE tenant LIKE 'thc%' SETTINGS mutations_sync = 2"

END=$(( $(date +%s) / 3600 * 3600 ))
START=$(( END - 3600 ))
row() { printf '{"@timestamp":"%s","tenant":"%s","host.name":"%s","process.executable":"%s","destination.ip":"%s","event.category":["%s"]}\n' \
    "$(date -u -d "@$1" '+%Y-%m-%d %H:%M:%S')" "$2" "$3" "$4" "$5" "$6"; }
{
    for tenant in thca thcb; do
        for host in h2 h3 h4; do
            row $((START + 100)) $tenant "$host" /bin/bash 0.0.0.0 process
            row $((START + 110)) $tenant "$host" /bin/bash 0.0.0.0 process
        done
        row $((START + 200)) $tenant h1 /opt/rare.exe 0.0.0.0 process
        row $((START + 210)) $tenant h1 /bin/bash 10.9.9.9 network
        row $((START + 220)) $tenant h1 /bin/bash 10.9.9.8 network
    done
    row $((START + 230)) thca h5 /opt/rare5.exe 0.0.0.0 process
} >"$WORK/events.jsonl"
curl --fail --silent --show-error --cacert "$DATASTORE_CA" --user "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" --data-binary "@$WORK/events.jsonl" \
    "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/?query=INSERT%20INTO%20events%20(%60%40timestamp%60%2C%20tenant%2C%20%60host.name%60%2C%20%60process.executable%60%2C%20%60destination.ip%60%2C%20%60event.category%60)%20FORMAT%20JSONEachRow"

WINDOW='AND `@timestamp` >= {window_start:DateTime64(3)} AND `@timestamp` < {window_end:DateTime64(3)}'
hunt() {
    printf '  - id: %s\n    entity_kind: host\n    statistic:\n      rarity:\n        max_entities: 1\n    query: >-\n      %s\n    schedule_seconds: 3600\n    window_seconds: 3600\n    cost: {max_rows: 100000, max_seconds: 10, max_bytes_read: 100000000}\n    max_rows: 1000\n' "$1" "$2"
}
PROCESS_HUNT="SELECT \`host.name\`, \`process.executable\` FROM events WHERE tenant = {tenant:String} $WINDOW AND has(\`event.category\`, 'process')"
DEST_HUNT="SELECT \`host.name\`, toString(\`destination.ip\`) FROM events WHERE tenant = {tenant:String} $WINDOW AND has(\`event.category\`, 'network')"
THIRD_HUNT="SELECT \`host.name\`, concat('third', \`process.executable\`) FROM events WHERE tenant = {tenant:String} $WINDOW AND \`process.executable\` = '/opt/rare.exe'"
write_config() {
    local tenants=$1 extra=$2 pg=${3:-$WORK/pg.yaml}
    {
        printf 'pg_settings: %s\nclickhouse_settings: %s\npacks_dir: %s\naudit_file: %s\ntenants: [%s]\ntick_seconds: 10\nstat_hunts:\n' "$pg" "$WORK/ch.yaml" "$WORK/packs" "$WORK/audit.log" "$tenants"
        if [ "$extra" != budget ]; then hunt process "$PROCESS_HUNT"; hunt dest "$DEST_HUNT"; fi
        if [ "$extra" = third ]; then hunt third "$THIRD_HUNT"; fi
        for i in 1 2 3 4 5 6; do
            if [ "$extra" = budget ]; then
                hunt "b$i" "SELECT concat('e$i-', toString(number)), concat('k', toString(number)) FROM numbers(20) WHERE {tenant:String} != '' AND {window_start:DateTime64(3)} < {window_end:DateTime64(3)}"
            fi
        done
    } | sed 's/rarity:$/rarity:/' >"$WORK/hunt.yaml"
    if [ "$extra" = budget ]; then
        sed -i 's/max_rows: 1000/max_rows: 50000/' "$WORK/hunt.yaml"
    fi
}
reset_state() { sql -c "DELETE FROM hunt_pack_findings WHERE tenant LIKE 'thc%'" -c "DELETE FROM hunt_pack_runs WHERE tenant LIKE 'thc%'" >/dev/null; }
reset_all() {
    reset_state
    sql -c "DELETE FROM case_alerts WHERE tenant LIKE 'thc%'" -c "DELETE FROM cases WHERE tenant LIKE 'thc%'" -c "DELETE FROM alerts WHERE tenant LIKE 'thc%'" \
        -c "DELETE FROM alert_outbox WHERE tenant LIKE 'thc%'" -c "DELETE FROM hunt_alert_budget WHERE tenant LIKE 'thc%'" -c "DELETE FROM hunt_case_budget WHERE tenant LIKE 'thc%'" >/dev/null
}
run_hunt() { timeout "$1" "$BIN/ostyr-hunt" "$WORK/hunt.yaml" >"$WORK/run.log" 2>&1 || true; grep -v ' DEBUG ' "$WORK/run.log" | { grep 'hunt cases\|hunt tick\|hunt alerts\|WARN\|ERROR' || true; } | tail -${2:-6}; }
cases_of() { sql -F ' ' -c "SELECT tenant, id IS NOT NULL, severity, status, title, open_key IS NOT NULL, (SELECT count(*) FROM case_alerts a WHERE a.tenant = c.tenant AND a.case_id = c.id) FROM cases c WHERE tenant LIKE 'thc%' ORDER BY tenant, created_at, id"; }
close_case() {
    sql -c "PREPARE closing(text, text, text, text) AS $(cat "$CASES_SQL/apply.sql"); EXECUTE closing('$1', '$2', '{\"status\":\"closed\",\"resolution\":\"benign\",\"updated_at\":$(date +%s),\"event\":{\"kind\":\"closed\",\"actor\":\"alice\",\"at\":$(date +%s)},\"version\":$3,\"prior_status\":\"$4\"}', '1000')"
}
reopen_case() {
    sql -c "PREPARE reopening(text, text, text, text) AS $(cat "$CASES_SQL/apply.sql"); EXECUTE reopening('$1', '$2', '{\"status\":\"in_progress\",\"resolution\":null,\"updated_at\":$(date +%s),\"event\":{\"kind\":\"reopened\",\"actor\":\"alice\",\"at\":$(date +%s)},\"version\":$3,\"prior_status\":\"closed\"}', '1000')"
}

echo "=== 0. migrations: the alerts namespace by the alerts module (risk_seed), the cases namespace by cases_migrate, never by ostyr-hunt"
: >"$WORK/empty.tsv"
"$BIN/risk_seed" "$WORK/module.yaml" thca "$WORK/empty.tsv"
"$BIN/cases_migrate" "$WORK/pg.yaml"
"$BIN/hunt_state" "$WORK/pg.yaml" get thca x >/dev/null
sql -F ' ' -c "SELECT namespace, count(*) FROM schema_migrations WHERE namespace IN ('alerts', 'cases', 'hunt_packs') GROUP BY 1 ORDER BY 1"
echo "columns and index of 005:"
sql -F ' ' -c "SELECT column_name FROM information_schema.columns WHERE table_name = 'cases' AND column_name IN ('origin_key', 'open_key') ORDER BY 1"
sql -c "SELECT indexdef FROM pg_indexes WHERE indexname = 'cases_open_key'"
reset_all

echo "=== 1. two findings of one host give one low case with two alerts; tenant thcb has its own case, untouched by thca"
write_config thca,thcb none
run_hunt 40 6
cases_of
echo "alerts of h1 per tenant and rule (expect 2 each):"
sql -F ' ' -c "SELECT tenant, count(*) FROM alerts WHERE tenant LIKE 'thc%' AND host_name = 'h1' GROUP BY 1 ORDER BY 1"
echo "h5 (thca only) has its own case with one alert; thcb has no h5 case:"
sql -F ' ' -c "SELECT c.tenant, count(*) FROM cases c WHERE c.tenant LIKE 'thc%' GROUP BY 1 ORDER BY 1"

echo "=== 2. a replay (state reset, same windows) opens nothing and attaches nothing"
BEFORE=$(sql -c "SELECT (SELECT count(*) FROM cases WHERE tenant LIKE 'thc%') || '/' || (SELECT count(*) FROM case_alerts WHERE tenant LIKE 'thc%')")
reset_state
run_hunt 40 2
AFTER=$(sql -c "SELECT (SELECT count(*) FROM cases WHERE tenant LIKE 'thc%') || '/' || (SELECT count(*) FROM case_alerts WHERE tenant LIKE 'thc%')")
echo "cases/links before=$BEFORE after=$AFTER"
[ "$BEFORE" = "$AFTER" ] && echo "OK: no duplicate" || echo "FAIL: duplicate"

echo "=== 3. the h1 case of thca is closed (apply.sql, the statement behind POST /cases/{id}/actions); a replay stays quiet; a third hunt on h1 opens a second case"
CASE_A=$(sql -c "SELECT id FROM cases WHERE tenant = 'thca' AND open_key IS NOT NULL AND (SELECT count(*) FROM case_alerts a WHERE a.tenant = cases.tenant AND a.case_id = cases.id) = 2")
echo "case A: ${CASE_A:0:12}"
close_case thca "$CASE_A" 1 new
echo "open_key after the close (expect empty):"
sql -c "SELECT coalesce(open_key, 'NULL'), status FROM cases WHERE tenant = 'thca' AND id = '$CASE_A'"
reset_state
run_hunt 40 2
echo "cases of thca after the replay (expect the same count as before, case A still closed):"
sql -F ' ' -c "SELECT count(*), count(*) FILTER (WHERE status = 'closed') FROM cases WHERE tenant = 'thca'"
write_config thca,thcb third
reset_state
run_hunt 40 4
echo "cases of thca h1 (expect two: A closed, B new with the third alert), thcb (expect one case, three alerts):"
cases_of
CASE_B=$(sql -c "SELECT id FROM cases WHERE tenant = 'thca' AND open_key IS NOT NULL AND id <> '$CASE_A' AND (SELECT count(*) FROM case_alerts a WHERE a.tenant = cases.tenant AND a.case_id = cases.id) = 1 AND title LIKE 'Hunt finding: third%' LIMIT 1")
echo "=== 4. reopen A while B is open: succeeds (never a unique violation)"
reopen_case thca "$CASE_A" 2
sql -F ' ' -c "SELECT status, open_key IS NULL FROM cases WHERE tenant = 'thca' AND id = '$CASE_A'"
echo "open keyed cases of thca, one per key (expect no key twice):"
sql -F ' ' -c "SELECT open_key, count(*) FROM cases WHERE tenant = 'thca' AND open_key IS NOT NULL GROUP BY 1 HAVING count(*) > 1"
echo "(end of duplicates)"

echo "=== 5. attack: two ostyr-hunt processes on one entity at once, and an analyst closing during the ticks"
reset_all
write_config thca,thcb third
( for i in $(seq 1 30); do
    for id in $(sql -c "SELECT id FROM cases WHERE tenant = 'thca' AND status <> 'closed'"); do
        close_case thca "$id" "$(sql -c "SELECT version FROM cases WHERE tenant = 'thca' AND id = '$id'")" new >/dev/null 2>&1 || true
    done
    sleep 0.2
  done ) &
CLOSER=$!
timeout 40 "$BIN/ostyr-hunt" "$WORK/hunt.yaml" >"$WORK/run1.log" 2>&1 &
ONE=$!
timeout 40 "$BIN/ostyr-hunt" "$WORK/hunt.yaml" >"$WORK/run2.log" 2>&1 &
TWO=$!
wait "$ONE" "$TWO" "$CLOSER" || true
for log in run1 run2; do grep -c 'case store failed' "$WORK/$log.log" || true; done
echo "alerts, cases, links (thca) and open keyed cases per key (expect at most 1):"
sql -F ' ' -c "SELECT (SELECT count(*) FROM alerts WHERE tenant = 'thca'), (SELECT count(*) FROM cases WHERE tenant = 'thca'), (SELECT count(*) FROM case_alerts WHERE tenant = 'thca')"
sql -F ' ' -c "SELECT count(*) FROM (SELECT open_key FROM cases WHERE tenant = 'thca' AND open_key IS NOT NULL GROUP BY 1 HAVING count(*) > 1) AS twice"
echo "links pointing at a missing case (expect 0):"
sql -c "SELECT count(*) FROM case_alerts l WHERE l.tenant = 'thca' AND NOT EXISTS (SELECT 1 FROM cases c WHERE c.tenant = l.tenant AND c.id = l.case_id)"

echo "=== 6. FOR SHARE: an open attach blocks a close until COMMIT (and the mutant without FOR SHARE does not)"
reset_all
write_config thca third
run_hunt 40 1
CASE_C=$(sql -c "SELECT id FROM cases WHERE tenant = 'thca' AND open_key IS NOT NULL LIMIT 1")
ATTACH_FILE=$CASES_SQL/attach_keyed.sql
if [ "${MUTANT:-}" = no-share ]; then sed 's/ FOR SHARE//' "$CASES_SQL/attach_keyed.sql" >"$WORK/attach_mutant.sql"; ATTACH_FILE=$WORK/attach_mutant.sql; fi
KEY=$(sql -c "SELECT open_key FROM cases WHERE tenant = 'thca' AND id = '$CASE_C'")
ALERT=$(sql -c "SELECT id FROM alerts WHERE tenant = 'thca' LIMIT 1")
( sql -c "BEGIN; PREPARE att(text, text, text, text, text, text) AS $(cat "$ATTACH_FILE"); EXECUTE att('thca', '$KEY', '$ALERT', '1000', '$(date +%s)', 'hunt'); SELECT pg_sleep(8); COMMIT;" >/dev/null 2>&1 ) &
HOLDER=$!
sleep 2
STARTED=$(date +%s.%N)
close_case thca "$CASE_C" 1 new >/dev/null
WAITED=$(echo "$(date +%s.%N) - $STARTED" | bc)
wait "$HOLDER" || true
echo "the close waited $WAITED s (expect about 6 with FOR SHARE, under 1 without)"
echo "the case is closed and open_key cleared:"
sql -F ' ' -c "SELECT status, open_key IS NULL FROM cases WHERE tenant = 'thca' AND id = '$CASE_C'"

echo "=== 7. attacks: 1 000 links on the open case then one more alert (Full, counted, alert kept); another tenant's case with the same key untouched"
reset_all
write_config thca,thcb none
run_hunt 40 1
CASE_F=$(sql -c "SELECT id FROM cases WHERE tenant = 'thca' AND open_key LIKE 'hunt-entity:%' AND (SELECT count(*) FROM case_alerts a WHERE a.tenant = cases.tenant AND a.case_id = cases.id) = 2 LIMIT 1")
sql -c "INSERT INTO case_alerts (tenant, case_id, alert_id, linked_by, linked_at) SELECT 'thca', '$CASE_F', md5(i::text) || md5(i::text || 'x'), 'seed', 1 FROM generate_series(1, 998) AS i" >/dev/null
echo "links on the case before the third finding: $(sql -c "SELECT count(*) FROM case_alerts WHERE tenant = 'thca' AND case_id = '$CASE_F'") (1 000 = full)"
write_config thca,thcb third
reset_state
run_hunt 40 5
echo "the third alert exists (expect 1) and is not linked (expect 0), the case holds 1000:"
sql -F ' ' -c "SELECT (SELECT count(*) FROM alerts WHERE tenant = 'thca' AND rule_id = 'hunt.rarity.third' AND host_name = 'h1'), (SELECT count(*) FROM case_alerts WHERE tenant = 'thca' AND alert_id IN (SELECT id FROM alerts WHERE rule_id = 'hunt.rarity.third')), (SELECT count(*) FROM case_alerts WHERE tenant = 'thca' AND case_id = '$CASE_F')"
echo "thcb (same key, other tenant) kept its 3 links on its own case:"
sql -F ' ' -c "SELECT count(*) FROM case_alerts WHERE tenant = 'thcb'"
echo "the tick line counted it (expect 1 on a full case):"
grep 'hunt cases:' "$WORK/run.log" | head -2

echo "=== 7b. 101 entities in one UTC day: 100 keyed cases plus one overflow case holding the rest"
reset_all
write_config thcc budget
sed -i 's/^tenants: .*/tenants: [thcc]/' "$WORK/hunt.yaml"
run_hunt 60 5
sql -F ' ' -c "SELECT count(*) FILTER (WHERE open_key LIKE 'hunt-entity:%'), count(*) FILTER (WHERE open_key LIKE 'hunt-overflow:%'), count(*) FROM cases WHERE tenant = 'thcc'"
sql -F ' ' -c "SELECT title, (SELECT count(*) FROM case_alerts a WHERE a.tenant = c.tenant AND a.case_id = c.id) FROM cases c WHERE tenant = 'thcc' AND open_key LIKE 'hunt-overflow:%'"
sql -F ' ' -c "SELECT opened FROM hunt_case_budget WHERE tenant = 'thcc'"
echo "alerts of thcc without a link (expect 0):"
sql -c "SELECT count(*) FROM alerts a WHERE a.tenant = 'thcc' AND a.rule_id LIKE 'hunt.%' AND NOT EXISTS (SELECT 1 FROM case_alerts l WHERE l.tenant = a.tenant AND l.alert_id = a.id)"

echo "=== 8. migration 005 at 500 000 rows and the key lookup plan on a new tenant under stale statistics (scratch database, no ANALYZE)"
admin() { ${SUPER_SSH:-} sudo -u postgres psql -v ON_ERROR_STOP=1 -q "$@"; }
SCRATCH=cases_scratch_$$
admin -d postgres <<<"CREATE DATABASE $SCRATCH OWNER $POSTGRES_USER"
trap 'admin -d postgres <<<"DROP DATABASE IF EXISTS $SCRATCH" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
DB=$SCRATCH
sql -c "CREATE TABLE alerts (tenant text, id text)" >/dev/null
for file in 001_cases 002_link_attribution 003_observable_index 004_close_columns; do sql -f "$CASES_SQL/$file.sql" >/dev/null; done
sql -c "INSERT INTO cases (tenant, id, title, severity, status, created_at, updated_at, version, tasks, observables, comments, history) SELECT 'big' || (i % 50), 'c' || i, 't', 'low', 'new', i, i, 1, '[]', '[]', '[]', '[]' FROM generate_series(1, 500000) AS i" >/dev/null
echo "rows: $(sql -c 'SELECT count(*) FROM cases')"
STARTED=$(date +%s.%N)
sql -1 -f "$CASES_SQL/005_hunt_keys.sql" >/dev/null
echo "migration 005 took $(echo "$(date +%s.%N) - $STARTED" | bc) s at 500 000 rows"
sql -c "UPDATE cases SET origin_key = 'hunt-entity:host:' || md5(id), open_key = 'hunt-entity:host:' || md5(id) WHERE tenant = 'big1' AND id LIKE 'c%1'" >/dev/null
echo "keyed rows for big1: $(sql -c "SELECT count(*) FROM cases WHERE open_key IS NOT NULL")"
sql -c "SELECT count(*) FROM pg_stat_user_tables WHERE relname = 'cases' AND last_analyze IS NULL AND last_autoanalyze IS NULL" | sed 's/^/never analysed (expect 1): /'
sql -c "SET plan_cache_mode = force_generic_plan; PREPARE look(text, text) AS SELECT id FROM cases WHERE tenant = \$1 AND open_key = \$2::text FOR SHARE; EXPLAIN (ANALYZE, BUFFERS) EXECUTE look('freshtenant', 'hunt-entity:host:none')" | sed -n '1,8p'
DB=
admin -d postgres <<<"DROP DATABASE IF EXISTS $SCRATCH" >/dev/null

echo "=== 9. the documented minimal role: NOSUPERUSER, only the grants of the crate notes, one tick opens cases, a statement outside them is refused"
admin -d "$POSTGRES_DATABASE" >/dev/null 2>&1 <<SQL || true
DROP OWNED BY hunt_min;
DROP ROLE IF EXISTS hunt_min;
SQL
admin -d "$POSTGRES_DATABASE" <<SQL
CREATE ROLE hunt_min LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD 'hunt-min-pass';
GRANT CONNECT ON DATABASE $POSTGRES_DATABASE TO hunt_min;
GRANT USAGE ON SCHEMA public TO hunt_min;
GRANT SELECT ON public.schema_migrations TO hunt_min;
GRANT INSERT ON alerts, alert_outbox, playbook_outbox TO hunt_min;
GRANT SELECT, UPDATE, DELETE ON playbook_outbox TO hunt_min;
GRANT SELECT, INSERT, UPDATE ON alert_rule_budget TO hunt_min;
GRANT SELECT (tenant, id) ON alerts TO hunt_min;
GRANT SELECT, INSERT, UPDATE ON hunt_pack_findings, hunt_pack_runs TO hunt_min;
GRANT SELECT, INSERT, UPDATE, DELETE ON hunt_alert_budget, hunt_case_budget TO hunt_min;
GRANT INSERT ON cases, case_alerts TO hunt_min;
GRANT SELECT (tenant, id, status, open_key) ON cases TO hunt_min;
GRANT SELECT (tenant, case_id, alert_id) ON case_alerts TO hunt_min;
GRANT UPDATE (open_key) ON cases TO hunt_min;
SQL
printf '%s' 'hunt-min-pass' >"$WORK/min.password"
sed -e "s|^user: .*|user: hunt_min|" -e "s|^password_file: .*|password_file: $WORK/min.password|" "$WORK/pg.yaml" >"$WORK/pg-min.yaml"
reset_all
write_config thca third "$WORK/pg-min.yaml"
timeout 40 "$BIN/ostyr-hunt" "$WORK/hunt.yaml" >"$WORK/min.log" 2>&1 || true
grep -v ' DEBUG ' "$WORK/min.log" | tail -6 | cut -c1-300
echo "cases opened as hunt_min:"
cases_of
echo "a statement outside the grants, as hunt_min (expect permission denied):"
PGPASSWORD=hunt-min-pass PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U hunt_min -d "$POSTGRES_DATABASE" -At \
    -c "UPDATE cases SET title = 'x' WHERE tenant = 'thca'" 2>&1 || true
PGPASSWORD=hunt-min-pass PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U hunt_min -d "$POSTGRES_DATABASE" -At \
    -c "SELECT title FROM cases LIMIT 1" 2>&1 || true
reset_all
admin -d "$POSTGRES_DATABASE" <<<"DROP OWNED BY hunt_min; DROP ROLE hunt_min;"
echo "=== done"
