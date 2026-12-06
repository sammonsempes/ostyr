#!/bin/bash
# Run as root on the datastore-pair client VM: the SLA report read routes over real PostgreSQL (T1156B).
# Usage: live-api.sh <bin-dir with sla_api, sla_store and ostyr-auth>
# Every line is a check; the script exits with the failure count.
set -uo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
trap 'kill "${API_PID:-0}" 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
. "$ENV_FILE"
set +a
umask 077
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
absent() { if [[ "$3" != *"$2"* ]]; then echo "PASS $1: no $2"; else echo "FAIL $1: unexpected [$2] in [$3]"; failures=$((failures + 1)); fi; }
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
cat >"$WORK/pg.yaml" <<EOF
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
EOF
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=$DATASTORE_CA
P() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" "$@"; }
P -c "DROP TABLE IF EXISTS sla_report CASCADE; DROP FUNCTION IF EXISTS sla_report_store(text,text,text,bigint,bigint,text,bigint); DELETE FROM schema_migrations WHERE namespace = 'sla_report'" >/dev/null 2>&1
cat >"$WORK/reports.yaml" <<'EOF'
reports:
  - id: weeka
    tenant: tisoa
    title: Weekly
    services: [web, "=2+2"]
    cadence: weekly
    utc_offset_minutes: 0
    objective_ppm: 999000
    formats: [json]
  - id: weekb
    tenant: tisob
    title: Weekly
    services: [globex-web]
    cadence: weekly
    utc_offset_minutes: 0
    objective_ppm: 999000
    formats: [json]
EOF
NOW1=1793000000
NOW2=$((NOW1 + 604800))
for tenant in tisoa tisob; do
    mkdir "$WORK/out-$tenant"
    "$BIN/sla_store" "$WORK/pg.yaml" "$WORK/reports.yaml" "$WORK/out-$tenant" $NOW1 $tenant 100 "$WORK/state-$tenant.json"
done
"$BIN/sla_store" "$WORK/pg.yaml" "$WORK/reports.yaml" "$WORK/out-tisoa" $NOW2 tisoa 100 "$WORK/state-tisoa.json"
check rows-a "2" "$(P -c "SELECT count(*) FROM sla_report WHERE tenant = 'tisoa'")"
check rows-b "1" "$(P -c "SELECT count(*) FROM sla_report WHERE tenant = 'tisob'")"
IDS_A=$(P -c "SELECT report_id FROM sla_report WHERE tenant = 'tisoa' ORDER BY seq DESC")
ID_B=$(P -c "SELECT report_id FROM sla_report WHERE tenant = 'tisob'")
NEWEST_A=$(head -1 <<<"$IDS_A")
OLDEST_A=$(tail -1 <<<"$IDS_A")
echo "ids A: $IDS_A / B: $ID_B"

echo "--- plans under stale statistics (no ANALYZE yet)"
check never-analyzed "|" "$(P -c "SELECT coalesce(last_analyze::text,'') || '|' || coalesce(last_autoanalyze::text,'') FROM pg_stat_user_tables WHERE relname = 'sla_report'")"
P <<'SQL'
PREPARE l(text, text, text) AS SELECT seq::text, report_id, definition_id, period_start::text, period_end::text, extract(epoch from stored_at)::bigint::text, octet_length(body)::text FROM sla_report WHERE tenant = $1 AND seq < $2::text::bigint ORDER BY sla_report.seq DESC LIMIT $3::text::bigint;
PREPARE g(text, text) AS SELECT body FROM sla_report WHERE tenant = $1 AND report_id = $2;
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE l('brand-new-tenant', '9223372036854775807', '51');
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE g('brand-new-tenant', 'weeka_20261001T000000Z');
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE l('tisoa', '9223372036854775807', '51');
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE g('tisoa', 'weeka_20261001T000000Z');
SQL

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" -out "$WORK/tls.crt" -days 1 -subj /CN=127.0.0.1 -addext 'subjectAltName=IP:127.0.0.1' 2>/dev/null
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
AUTH="$BIN/ostyr-auth $WORK/accounts.json $WORK/auth.log $WORK/store.key $WORK/compromised.txt"
PASSWORD='Lab-Admin-Pass-1'
bootstrap=$($AUTH <<<"bootstrap admin $PASSWORD")
secret=$(awk '$1 == "secret" {print $2}' <<<"$bootstrap")
serve() {
    cat >"$WORK/module.yaml" <<EOF
name: sla
version: "1"
tenant: $1
listen: "127.0.0.1:7470"
settings:
  tls_certificate: $WORK/tls.crt
  tls_key: $WORK/tls.key
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
EOF
    "$BIN/sla_api" "$WORK/module.yaml" "$WORK/pg.yaml" >"$WORK/api-$1.log" 2>&1 &
    API_PID=$!
    for _ in $(seq 1 40); do curl -sk -o /dev/null https://127.0.0.1:7470/ && break; sleep 0.5; done
    code=$($AUTH <<<"totp $secret")
    TOKEN=$(curl -sk -X POST -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$PASSWORD\",\"totp_code\":\"$code\"}" \
        https://127.0.0.1:7470/auth/login | sed 's/.*"token":"\([^"]*\)".*/\1/')
}
stop() { kill "$API_PID" 2>/dev/null; wait "$API_PID" 2>/dev/null; sleep 31; }
H() { curl -sk -H "Authorization: Bearer $TOKEN" "$@"; }
S() { H -o /dev/null -w '%{http_code}' "$@"; }
U=https://127.0.0.1:7470/sla/reports

serve tisoa
echo "--- tenant A"
LIST=$(H "$U")
echo "$LIST"
contains list-newest "\"report_id\":\"$NEWEST_A\"" "$LIST"
contains list-oldest "\"report_id\":\"$OLDEST_A\"" "$LIST"
absent list-other-tenant "$ID_B" "$LIST"
absent list-body '"body"' "$LIST"
absent list-service-names 'globex' "$LIST"
PAGE=$(H "$U?limit=1")
contains page-next '"next_cursor":"' "$PAGE"
CURSOR=$(sed 's/.*"next_cursor":"\([0-9]*\)".*/\1/' <<<"$PAGE")
REST=$(H "$U?limit=1&cursor=$CURSOR")
contains page-two "\"report_id\":\"$OLDEST_A\"" "$REST"
absent page-two-first "\"report_id\":\"$NEWEST_A\"" "$REST"
JSON=$(H "$U/$NEWEST_A")
echo "$JSON"
check json-body "$(P -c "SELECT body FROM sla_report WHERE tenant = 'tisoa' AND report_id = '$NEWEST_A'")" "$JSON"
CSV=$(H -D "$WORK/csv.headers" "$U/$NEWEST_A/csv")
echo "$CSV"
contains csv-neutralised "'=2+2" "$CSV"
contains csv-disposition 'filename="sla-report.csv"' "$(cat "$WORK/csv.headers")"
contains json-nosniff 'x-content-type-options: nosniff' "$(H -D - -o /dev/null "$U/$NEWEST_A" | tr 'A-Z' 'a-z')"
check b-id-json 404 "$(S "$U/$ID_B")"
check b-id-csv 404 "$(S "$U/$ID_B/csv")"
check unknown-id 404 "$(S "$U/weeka_20200101T000000Z")"
check b-and-unknown-same-body "$(H "$U/weeka_20200101T000000Z")" "$(H "$U/$ID_B")"
check traversal 404 "$(S "$U/..%2F..%2Fetc")"
check cursor-zero-lead 400 "$(S "$U?cursor=01")"
check cursor-sign 400 "$(S "$U?cursor=-1")"
check cursor-20-digits 400 "$(S "$U?cursor=10000000000000000000")"
check limit-201 400 "$(S "$U?limit=201")"
check tenant-key 400 "$(S "$U?tenant=tisob")"
check no-token 401 "$(curl -sk -o /dev/null -w '%{http_code}' "$U")"
stop

serve tisob
echo "--- tenant B"
LIST_B=$(H "$U")
contains b-list "\"report_id\":\"$ID_B\"" "$LIST_B"
absent b-list-a "$NEWEST_A" "$LIST_B"
check a-id-for-b 404 "$(S "$U/$NEWEST_A")"
stop

echo "--- numeric order across seq 9 to 10 (tenant C, rows inserted by psql)"
P -c "INSERT INTO sla_report (tenant, report_id, definition_id, period_start, period_end, body) SELECT 'tisoc', 'ord_202601' || lpad(n::text, 2, '0') || 'T000000Z', 'ord', n, n + 1, '{}' FROM generate_series(1, 12) AS n" >/dev/null
P -c "SELECT string_agg(report_id, ',' ORDER BY seq DESC) FROM (SELECT report_id, seq FROM sla_report WHERE tenant = 'tisoc' ORDER BY seq DESC LIMIT 50) AS newest" >"$WORK/expected-order"
serve tisoc
ORDER_GOT=$(H "$U?limit=50" | grep -o '"report_id":"[^"]*"' | sed 's/"report_id":"//; s/"$//' | paste -sd, -)
check numeric-order "$(cat "$WORK/expected-order")" "$ORDER_GOT"
stop

echo "--- tampered body and missing table"
P -c "INSERT INTO sla_report (tenant, report_id, definition_id, period_start, period_end, body) VALUES ('tisoa', 'bad_20200101T000000Z', 'bad', 1, 2, '{\"tenant\":\"MARKER-9\",\"lines\":7}')" >/dev/null
serve tisoa
BAD=$(H "$U/bad_20200101T000000Z")
contains tampered-500 '"internal_error"' "$BAD"
absent tampered-text 'MARKER-9' "$BAD"
absent tampered-log 'MARKER-9' "$(cat "$WORK/api-tisoa.log")"
P -c "ALTER TABLE sla_report RENAME TO sla_report_away" >/dev/null
check missing-table-list 503 "$(S "$U")"
contains missing-table-code '"store"' "$(H "$U")"
absent missing-table-log "relation" "$(cat "$WORK/api-tisoa.log")"
P -c "ALTER TABLE sla_report_away RENAME TO sla_report" >/dev/null
check recovered 200 "$(S "$U")"
stop
echo "failures=$failures"
exit "$failures"
