#!/bin/bash
# Run as root on the datastore-pair client VM: the platform `cost` module over real ClickHouse and PostgreSQL (T1169).
# Usage: live-cost.sh <bin-dir with ostyr-platform, ostyr-auth, cost_load and cost_read>
set -uo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
trap 'kill ${PIDS:-} 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
. "$ENV_FILE"
set +a
umask 077
failures=0
PIDS=""
P1=${LIVE_PORT_BASE:-7481}
P2=$((P1 + 1))
P3=$((P1 + 2))
DB=t1169
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
absent() { if [[ "$3" != *"$2"* ]]; then echo "PASS $1: no $2"; else echo "FAIL $1: unexpected [$2] in [$3]"; failures=$((failures + 1)); fi; }
CH_URL="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
CA=/etc/ostyr-lab/ca.pem
ch() { curl -sS --fail-with-body --max-time 120 --cacert "$CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$CH_URL/" --data-binary "$1"; }
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
printf '%s' "$CLICKHOUSE_PASSWORD" >"$WORK/admin.pw"
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
EOT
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
for pair in "alice analyst" "rick reader" "rex responder"; do
    set -- $pair
    echo "create $admin_token $1 $USERPASS $2" >&"${AP[1]}"
    read -r -t 30 -u "${AP[0]}" created
    check "create-$1" ok "$created"
done
exec {AP[1]}>&-
login() { curl -s -X POST -H "Content-Type: application/json" -d "{\"username\":\"$2\",\"password\":\"$USERPASS\"}" "http://127.0.0.1:$1/auth/login" | sed "s/.*\"token\":\"\([^\"]*\)\".*/\1/"; }

ch "CREATE DATABASE IF NOT EXISTS $DB" >/dev/null
for t in a b; do
    printf '%s' "rd-$t-$RANDOM-pw" >"$WORK/reader-$t.pw"
    for kind in reader loader writer; do
        user=${kind}_$t
        [[ $kind == writer ]] && user=$CLICKHOUSE_USER
        pw=$WORK/reader-$t.pw
        [[ $kind == writer ]] && pw=$WORK/admin.pw
        cat >"$WORK/$kind-$t.yaml" <<EOT
url: $CH_URL
user: $user
password_file: $pw
ca_file: $CA
database: $DB
table: cloud_cost_daily
tenant: $t
EOT
    done
done
module() {
    cat >"$WORK/module-$1.yaml" <<EOT
name: platform
version: "1"
tenant: $1
listen: "127.0.0.1:$2"
settings:
  modules: "$3"
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit-$1.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  cost.reader_file: ${4:-$WORK/reader-$1.yaml}
  cost.loader_file: ${5:-$WORK/loader-$1.yaml}
EOT
}
serve() {
    module "$1" "$2" "$3" "${4:-}" "${5:-}"
    "$BIN/ostyr-platform" "$WORK/module-$1.yaml" >"$WORK/platform-$1-$2.log" 2>&1 &
    LAST_PID=$!
    PIDS="$PIDS $LAST_PID"
    for _ in $(seq 1 60); do curl -s -o /dev/null "http://127.0.0.1:$2/health" && break; sleep 0.5; done
}
stop() { kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; }
H() { curl -s -H "Authorization: Bearer $1" "${@:2}"; }
S() { H "$1" -o /dev/null -w '%{http_code}' "${@:2}"; }

ch "DROP TABLE IF EXISTS $DB.cloud_cost_daily SYNC" >/dev/null
ch "DROP TABLE IF EXISTS $DB.cloud_cost_daily_load_state SYNC" >/dev/null
header='BilledCost,BillingCurrency,BillingAccountId,ChargePeriodStart,ServiceName,Tags'
printf '%s\n' "$header" '10.5,USD,acct1,2026-11-01T00:00:00Z,compute,"{}"' '4.25,USD,acct1,2026-11-02T00:00:00Z,storage,"{}"' >"$WORK/a.csv"
printf '%s\n' "$header" '99,USD,acctB,2026-11-01T00:00:00Z,compute,"{}"' >"$WORK/b.csv"
"$BIN/cost_load" "$WORK/a.csv" "$WORK/writer-a.yaml" >/dev/null
"$BIN/cost_load" "$WORK/b.csv" "$WORK/writer-b.yaml" >/dev/null
for t in a b; do
    ch "DROP USER IF EXISTS reader_$t" >/dev/null
    ch "CREATE USER reader_$t IDENTIFIED WITH sha256_password BY '$(cat "$WORK/reader-$t.pw")'" >/dev/null
    ch "GRANT SELECT ON $DB.cloud_cost_daily TO reader_$t" >/dev/null
    ch "GRANT SELECT ON $DB.cloud_cost_daily_load_state TO reader_$t" >/dev/null
done
QS="from=2026-11-01&to=2026-11-30&dimension=total"
count_query_log() { ch "SYSTEM FLUSH LOGS" >/dev/null; ch "SELECT count() FROM system.query_log WHERE user = '$1' AND type = 'QueryFinish'"; }

echo "--- two instances, each its own tenant and reader"
serve a ${P1} alerts,cost; PID_A=$LAST_PID
serve b ${P2} cost; PID_B=$LAST_PID
ALICE_A=$(login ${P1} alice); ALICE_B=$(login ${P2} alice); RICK_A=$(login ${P1} rick); REX_A=$(login ${P1} rex)
LIST_A=$(H "$ALICE_A" "http://127.0.0.1:${P1}/costs/daily?$QS")
LIST_B=$(H "$ALICE_B" "http://127.0.0.1:${P2}/costs/daily?$QS")
route_a=$(jq -r '.rows[] | [.day, .account, .source, .dimension, .key1, .key2, .cost, .currency] | join("\t")' <<<"$LIST_A")
route_b=$(jq -r '.rows[] | [.day, .account, .source, .dimension, .key1, .key2, .cost, .currency] | join("\t")' <<<"$LIST_B")
read_a=$("$BIN/cost_read" "$WORK/writer-a.yaml" a 2026-11-01 2026-11-30 total | grep -v '^rows ')
read_b=$("$BIN/cost_read" "$WORK/writer-b.yaml" b 2026-11-01 2026-11-30 total | grep -v '^rows ')
check a-equals-cost_read "$read_a" "$route_a"
check b-equals-cost_read "$read_b" "$route_b"
check a-rows 2 "$(jq '.rows | length' <<<"$LIST_A")"
absent a-sees-no-b acctB "$LIST_A"
absent b-sees-no-a acct1 "$LIST_B"
check reader-role 200 "$(S "$RICK_A" "http://127.0.0.1:${P1}/costs/daily?$QS")"

echo "--- one api.request record per read, route key only"
records=$(grep 'api.request' "$WORK/audit-a.log" | grep -c '/costs/daily')
check audit-records-a 2 "$records"
absent audit-no-query "from=2026" "$(cat "$WORK/audit-a.log")"
contains audit-route "/costs/daily" "$(cat "$WORK/audit-a.log")"

echo "--- 401, 403, tenant key reach no query"
before=$(count_query_log reader_a)
check no-token 401 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${P1}/costs/daily?$QS")"
check responder-403 403 "$(S "$REX_A" "http://127.0.0.1:${P1}/costs/daily?$QS")"
check post-403 403 "$(S "$ALICE_A" -X POST "http://127.0.0.1:${P1}/costs/daily")"
check tenant-query 400 "$(S "$ALICE_A" "http://127.0.0.1:${P1}/costs/daily?$QS&tenant=b")"
check other-instance-token 401 "$(S "$ALICE_A" "http://127.0.0.1:${P2}/costs/daily?$QS")"
after=$(count_query_log reader_a)
check queries-unchanged "$before" "$after"

echo "--- password rotated with no restart"
newpw="rotated-$RANDOM-pw"
ch "ALTER USER reader_a IDENTIFIED WITH sha256_password BY '$newpw'" >/dev/null
check old-password-503 503 "$(S "$ALICE_A" "http://127.0.0.1:${P1}/costs/daily?$QS")"
printf '%s' "$newpw" >"$WORK/reader-a.pw"
check rotated-200 200 "$(S "$ALICE_A" "http://127.0.0.1:${P1}/costs/daily?$QS")"

echo "--- a reload changing a cost file or the tenant is refused and audited"
cp "$WORK/module-a.yaml" "$WORK/module-a.orig"
sed -i "s#reader-a.yaml#reader-b.yaml#" "$WORK/module-a.yaml"
kill -HUP "$PID_A"; sleep 3
contains reload-denied-path denied "$(grep 'config.reload' "$WORK/audit-a.log" | tail -1)"
check old-state-served 200 "$(S "$ALICE_A" "http://127.0.0.1:${P1}/costs/daily?$QS")"
cp "$WORK/module-a.orig" "$WORK/module-a.yaml"
sed -i "s#^tenant: a#tenant: b#" "$WORK/module-a.yaml"
kill -HUP "$PID_A"; sleep 3
contains reload-denied-tenant denied "$(grep 'config.reload' "$WORK/audit-a.log" | tail -1)"
check old-tenant-served 200 "$(S "$ALICE_A" "http://127.0.0.1:${P1}/costs/daily?$QS")"
cp "$WORK/module-a.orig" "$WORK/module-a.yaml"

echo "--- flood from three sources, one pool, alerts stays served"
ch "INSERT INTO $DB.cloud_cost_daily SELECT 'a', 'big', 'bigsource', toDate('2026-11-10'), 'account_service', toString(number), 'k', toDecimal128(1, 9), 'USD', 1 FROM numbers(40000)" >/dev/null
sleep 62
CURLS=""
for src in 127.0.2.2 127.0.2.3 127.0.2.4; do
    for i in $(seq 1 25); do
        (curl -sS --interface "$src" -o "$WORK/par-$src-$i.json" -w '%{http_code}\n' -H "Authorization: Bearer $ALICE_A" \
            "http://127.0.0.1:${P1}/costs/daily?from=2026-11-10&to=2026-11-10&dimension=account_service&account=big" >"$WORK/par-$src-$i.status") &
        CURLS="$CURLS $!"
    done
done
sleep 0.5
ALERTS=$(S "$ALICE_A" http://127.0.0.1:${P1}/alerts)
wait $CURLS
ok=$(cat "$WORK"/par-*.status | grep -c '^200$')
busy=$(cat "$WORK"/par-*.status | grep -c '^429$')
echo "parallel: $ok served, $busy busy, alerts $ALERTS"
check some-busy 1 "$([[ $busy -ge 1 ]] && echo 1 || echo 0)"
check busy-code 1 "$(grep -l cost_busy "$WORK"/par-*.json | head -1 | wc -l)"
check alerts-during-flood 200 "$ALERTS"
absent no-cap-line "platform module connection cap" "$(cat "$WORK/platform-a-${P1}.log")"
contains busy-warn-logged "cost reads refused as busy" "$(cat "$WORK/platform-a-${P1}.log")"
sleep 62
check pool-recovered 200 "$(S "$ALICE_A" "http://127.0.0.1:${P1}/costs/daily?$QS")"
H "$ALICE_A" http://127.0.0.1:${P1}/openapi.json | jq -e '.paths["/costs/daily"].get.responses | has("429") and has("404")' >/dev/null
check openapi-has-route 0 "$?"
stop "$PID_A"; stop "$PID_B"

echo "--- restarted without cost"
cat >"$WORK/module-a.yaml" <<EOT
name: platform
version: "1"
tenant: a
listen: "127.0.0.1:${P1}"
settings:
  modules: "alerts"
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit-a.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
EOT
"$BIN/ostyr-platform" "$WORK/module-a.yaml" >"$WORK/platform-nocost.log" 2>&1 &
PID_N=$!; PIDS="$PIDS $PID_N"
for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:${P1}/health && break; sleep 0.5; done
ALICE_N=$(login ${P1} alice)
check no-cost-403 403 "$(S "$ALICE_N" "http://127.0.0.1:${P1}/costs/daily?$QS")"
check no-cost-401 401 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${P1}/costs/daily?$QS")"
check no-cost-openapi 0 "$(H "$ALICE_N" http://127.0.0.1:${P1}/openapi.json | grep -c '/costs/daily')"
stop "$PID_N"

echo "--- each refused start is named and shows no file text"
MARK=marker-secret-text
refuse() {
    module a ${P3} alerts,cost "$2" "$3"
    timeout 30 "$BIN/ostyr-platform" "$WORK/module-a.yaml" >"$WORK/refuse.log" 2>&1
    code=$?
    LOG=$(cat "$WORK/refuse.log")
    echo "[$1] exit=$code: $(tail -1 "$WORK/refuse.log")"
    check "refuse-$1-exit" 1 "$code"
    absent "refuse-$1-marker" "$MARK" "$LOG"
    absent "refuse-$1-path" "$WORK" "$LOG"
    absent "refuse-$1-url" "$DATASTORE_DOMAIN" "$LOG"
}
refuse reader-other-tenant "$WORK/reader-b.yaml" "$WORK/loader-a.yaml"
refuse loader-other-tenant "$WORK/reader-a.yaml" "$WORK/loader-b.yaml"
sed 's/user: reader_a/user: loader_a/' "$WORK/reader-a.yaml" >"$WORK/r-same.yaml"
refuse reader-is-loader "$WORK/r-same.yaml" "$WORK/loader-a.yaml"
{ cat "$WORK/reader-a.yaml"; echo "timeout_ms: 60001"; } >"$WORK/r-slow.yaml"
refuse timeout-60001 "$WORK/r-slow.yaml" "$WORK/loader-a.yaml"
sed "s#password_file: .*#password_file: $WORK/absent.pw#" "$WORK/reader-a.yaml" >"$WORK/r-nopw.yaml"
refuse missing-password "$WORK/r-nopw.yaml" "$WORK/loader-a.yaml"
mkfifo "$WORK/ca.fifo"
sed "s#ca_file: .*#ca_file: $WORK/ca.fifo#" "$WORK/reader-a.yaml" >"$WORK/r-fifoca.yaml"
refuse fifo-ca "$WORK/r-fifoca.yaml" "$WORK/loader-a.yaml"
mkfifo "$WORK/r-fifo.yaml"
refuse fifo-reader-file "$WORK/r-fifo.yaml" "$WORK/loader-a.yaml"
{ cat "$WORK/reader-a.yaml"; echo "$MARK: 1"; } >"$WORK/r-key.yaml"
refuse unknown-key "$WORK/r-key.yaml" "$WORK/loader-a.yaml"
sed '/cost.reader_file/d' "$WORK/module-a.yaml" >"$WORK/m-nokey.yaml"
timeout 30 "$BIN/ostyr-platform" "$WORK/m-nokey.yaml" >"$WORK/refuse.log" 2>&1
check missing-key-exit 1 "$?"
contains missing-key-named cost.reader_file "$(cat "$WORK/refuse.log")"
ch "DROP DATABASE IF EXISTS $DB SYNC" >/dev/null
echo "failures=$failures"
exit "$failures"
