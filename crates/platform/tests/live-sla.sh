#!/bin/bash
# Run as root on the datastore-pair client VM: the platform `sla` module over real PostgreSQL (T1157A).
# Usage: live-sla.sh <bin-dir with ostyr-platform, sla_store and ostyr-auth>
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
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
EOT
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=$DATASTORE_CA
P() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" "$@"; }
P -c "DROP TABLE IF EXISTS sla_report CASCADE; DROP FUNCTION IF EXISTS sla_report_store(text,text,text,bigint,bigint,text,bigint); DELETE FROM schema_migrations WHERE namespace = 'sla_report'" >/dev/null 2>&1
cat >"$WORK/reports.yaml" <<'EOT'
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
EOT
NOW1=1793000000
for tenant in tisoa tisob; do
    mkdir "$WORK/out-$tenant"
    "$BIN/sla_store" "$WORK/pg.yaml" "$WORK/reports.yaml" "$WORK/out-$tenant" $NOW1 $tenant 100 "$WORK/state-$tenant.json"
done
ID_A=$(P -c "SELECT report_id FROM sla_report WHERE tenant = 'tisoa'")
ID_B=$(P -c "SELECT report_id FROM sla_report WHERE tenant = 'tisob'")
echo "ids A: $ID_A / B: $ID_B"
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
AUTH="$BIN/ostyr-auth $WORK/accounts.json $WORK/auth.log $WORK/store.key $WORK/compromised.txt"
PASSWORD='Lab-Admin-Pass-1'
USERPASS='Lab-User-Pass-123'
bootstrap=$($AUTH <<<"bootstrap admin $PASSWORD")
secret=$(awk '$1 == "secret" {print $2}' <<<"$bootstrap")
CODE=$($AUTH <<<"totp $secret")
coproc AP { $AUTH; }
echo "login admin $PASSWORD 127.0.0.1 $CODE" >&"${AP[1]}"
read -r -t 30 -u "${AP[0]}" _ admin_token
for pair in "alice analyst" "rita responder" "rick reader"; do
    set -- $pair
    echo "create $admin_token $1 $USERPASS $2" >&"${AP[1]}"
    read -r -t 30 -u "${AP[0]}" created
    check "create-$1" ok "$created"
done
exec {AP[1]}>&-
login() { curl -s -X POST -H "Content-Type: application/json" -d "{\"username\":\"$1\",\"password\":\"$USERPASS\"}" http://127.0.0.1:7471/auth/login | sed "s/.*\"token\":\"\([^\"]*\)\".*/\1/"; }
serve() {
    cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: $1
listen: "127.0.0.1:7471"
settings:
  modules: "$2"
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
EOT
    "$BIN/ostyr-platform" "$WORK/module.yaml" >"$WORK/platform-$1.log" 2>&1 &
    API_PID=$!
    for _ in $(seq 1 40); do curl -s -o /dev/null http://127.0.0.1:7471/health && break; sleep 0.5; done
}
stop() { kill "$API_PID" 2>/dev/null; wait "$API_PID" 2>/dev/null; }
U=http://127.0.0.1:7471/sla/reports
H() { curl -s -H "Authorization: Bearer $1" "${@:2}"; }
S() { H "$1" -o /dev/null -w '%{http_code}' "${@:2}"; }
serve tisoa sla
ALICE=$(login alice); RITA=$(login rita); RICK=$(login rick)
echo "--- tenant A, role with metrics.read"
LIST=$(H "$ALICE" "$U"); echo "$LIST"
contains list-own "\"report_id\":\"$ID_A\"" "$LIST"
absent list-other-tenant "$ID_B" "$LIST"
JSON=$(H "$ALICE" "$U/$ID_A")
check json-body "$(P -c "SELECT body FROM sla_report WHERE tenant = 'tisoa' AND report_id = '$ID_A'")" "$JSON"
CSV=$(H "$ALICE" "$U/$ID_A/csv"); echo "$CSV"
contains csv-neutralised "'=2+2" "$CSV"
check reader-role 200 "$(S "$RICK" "$U")"
echo "--- refusals"
for path in "" "/$ID_A" "/$ID_A/csv"; do
    check "no-token$path" 401 "$(curl -s -o /dev/null -w '%{http_code}' "$U$path")"
    check "responder$path" 403 "$(S "$RITA" "$U$path")"
done
check b-id-json 404 "$(S "$ALICE" "$U/$ID_B")"
check b-id-csv 404 "$(S "$ALICE" "$U/$ID_B/csv")"
check unknown-id 404 "$(S "$ALICE" "$U/weeka_20200101T000000Z")"
check b-and-unknown-same-body "$(H "$ALICE" "$U/weeka_20200101T000000Z")" "$(H "$ALICE" "$U/$ID_B")"
check tenant-key 400 "$(S "$ALICE" "$U?tenant=tisob")"
echo "--- store error: fixed body, no database text"
P -c "ALTER TABLE sla_report RENAME TO sla_report_away" >/dev/null
check missing-table 503 "$(S "$ALICE" "$U")"
absent missing-table-body relation "$(H "$ALICE" "$U")"
absent missing-table-log relation "$(cat "$WORK/platform-tisoa.log")"
P -c "ALTER TABLE sla_report_away RENAME TO sla_report" >/dev/null
check recovered 200 "$(S "$ALICE" "$U")"
echo "--- connections are per request: none left open by the module"
sleep 2
check no-idle-client "0" "$(P -c "SELECT count(*) FROM pg_stat_activity WHERE usename = '$POSTGRES_USER' AND pid <> pg_backend_pid() AND state = 'idle'")"
stop
serve tisob sla
ALICE=$(login alice)
echo "--- tenant B"
LIST_B=$(H "$ALICE" "$U")
contains b-list "\"report_id\":\"$ID_B\"" "$LIST_B"
absent b-list-a "$ID_A" "$LIST_B"
check a-id-for-b 404 "$(S "$ALICE" "$U/$ID_A")"
stop
serve tisoa alerts
ALICE=$(login alice)
check module-left-out 403 "$(S "$ALICE" "$U")"
stop
echo "failures=$failures"
exit "$failures"
