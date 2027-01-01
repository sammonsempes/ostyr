#!/bin/bash
# Run as root on the datastore-pair client VM: the platform `intel` module over real ClickHouse and PostgreSQL (T1157B).
# Usage: live-intel.sh <bin-dir with ostyr-platform and ostyr-auth> [down]
# Without `down`: everything. With `down` (ClickHouse stopped by the caller): the fixed 503 and its secrets check.
set -uo pipefail
BIN=$1
MODE=${2:-all}
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
trap 'kill ${PIDS:-} 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
. "$ENV_FILE"
set +a
umask 077
failures=0
PIDS=""
P1=${LIVE_PORT_BASE:-7471}
P2=$((P1 + 1))
P3=$((P1 + 2))
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
absent() { if [[ "$3" != *"$2"* ]]; then echo "PASS $1: no $2"; else echo "FAIL $1: unexpected [$2] in [$3]"; failures=$((failures + 1)); fi; }
CH_URL="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
CA=/etc/ostyr-lab/ca.pem
ch() { curl -sS --fail-with-body --cacert "$CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$CH_URL/" --data-binary "$1"; }
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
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
for pair in "alice analyst" "rick reader"; do
    set -- $pair
    echo "create $admin_token $1 $USERPASS $2" >&"${AP[1]}"
    read -r -t 30 -u "${AP[0]}" created
    check "create-$1" ok "$created"
done
exec {AP[1]}>&-
login() { curl -s -X POST -H "Content-Type: application/json" -d "{\"username\":\"$2\",\"password\":\"$USERPASS\"}" "http://127.0.0.1:$1/auth/login" | sed "s/.*\"token\":\"\([^\"]*\)\".*/\1/"; }

for t in a b; do
    printf '%s' "rd-$t-$RANDOM-pw" >"$WORK/reader-$t.pw"
    cat >"$WORK/reader-$t.yaml" <<EOT
url: $CH_URL
user: reader_$t
password_file: $WORK/reader-$t.pw
ca_file: $CA
database: ostyr
table: iocs_$t
EOT
    cat >"$WORK/feeds-$t.yaml" <<EOT
feeds: []
clickhouse:
  url: $CH_URL
  user: loader_$t
  password_file: $WORK/reader-$t.pw
  ca_file: $CA
  database: ostyr
  table: iocs_$t
  dictionary: iocs_${t}_dict
  tenant: $t
EOT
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
  intel.reader_file: ${4:-$WORK/reader-$1.yaml}
  intel.loader_feeds_file: ${5:-$WORK/feeds-$1.yaml}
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

if [[ "$MODE" == down ]]; then
    serve a ${P1} alerts,intel
    ALICE=$(login ${P1} alice)
    check down-status 503 "$(S "$ALICE" "http://127.0.0.1:${P1}/intel/iocs")"
    BODY=$(H "$ALICE" "http://127.0.0.1:${P1}/intel/iocs")
    echo "$BODY"
    contains down-code intel_unavailable "$BODY"
    for text in "$CLICKHOUSE_PASSWORD" "$CLICKHOUSE_HTTPS_PORT" "$DATASTORE_DOMAIN" reader_a "$WORK"; do
        absent "down-body" "$text" "$BODY"
        absent "down-log" "$text" "$(cat "$WORK/platform-a-${P1}.log")"
        absent "down-audit" "$text" "$(cat "$WORK/audit-a.log" 2>/dev/null)"
    done
    stop "$LAST_PID"
    echo "failures=$failures"
    exit "$failures"
fi

for t in a b; do
    ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
    ch "DROP TABLE IF EXISTS ostyr.iocs_${t}_v2" >/dev/null
    ch "CREATE TABLE ostyr.iocs_${t}_v2 (tenant String, ioc_type LowCardinality(String), value String, feed String, feed_version String, confidence UInt8, tlp LowCardinality(String), first_seen DateTime('UTC'), last_seen DateTime('UTC'), expires_at DateTime('UTC'), version UInt32, checked UInt8 DEFAULT 0) ENGINE = ReplacingMergeTree(version) ORDER BY (tenant, ioc_type, value, feed) TTL expires_at DELETE" >/dev/null
    ch "DROP USER IF EXISTS reader_$t" >/dev/null
    ch "CREATE USER reader_$t IDENTIFIED WITH sha256_password BY '$(cat "$WORK/reader-$t.pw")'" >/dev/null
    ch "GRANT SELECT ON ostyr.iocs_${t}_v2 TO reader_$t" >/dev/null
done
row() { printf "('%s', 'domain', '%s', 'f1', 'v', 90, 'amber', now(), now(), now() + 86400, toUInt32(now()), 1)" "$1" "$2"; }
ch "INSERT INTO ostyr.iocs_a_v2 VALUES $(row a a1.example),$(row a a2.example),$(row a a3.example)" >/dev/null
ch "INSERT INTO ostyr.iocs_b_v2 VALUES $(row b b1.example),$(row b b2.example)" >/dev/null
ch "INSERT INTO ostyr.iocs_a_v2 SELECT 'a', 'domain', concat('big', toString(number), '.example'), 'f1', 'v', 90, 'amber', now(), now(), now() + 86400, toUInt32(now()), 1 FROM numbers(200000)" >/dev/null
count_query_log() { ch "SYSTEM FLUSH LOGS" >/dev/null; ch "SELECT count() FROM system.query_log WHERE user = '$1' AND type = 'QueryFinish'"; }

echo "--- two instances, each its own tenant and reader"
serve a ${P1} alerts,intel; PID_A=$LAST_PID
serve b ${P2} intel; PID_B=$LAST_PID
ALICE_A=$(login ${P1} alice); ALICE_B=$(login ${P2} alice); RICK_A=$(login ${P1} rick)
LIST_A=$(H "$ALICE_A" "http://127.0.0.1:${P1}/intel/iocs?limit=500")
LIST_B=$(H "$ALICE_B" "http://127.0.0.1:${P2}/intel/iocs")
contains a-own a1.example "$LIST_A"
absent a-sees-no-b b1.example "$LIST_A"
contains b-own b1.example "$LIST_B"
absent b-sees-no-a a1.example "$LIST_B"
check b-count 2 "$(jq '.items | length' <<<"$LIST_B")"
check a-feed-withheld-or-named f1 "$(jq -r '.items[0].feed' <<<"$LIST_A")"

echo "--- 401 and 403 reach no query"
before=$(count_query_log reader_a)
check no-token 401 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:${P1}/intel/iocs)"
check reader-role 403 "$(S "$RICK_A" http://127.0.0.1:${P1}/intel/iocs)"
check post-403 403 "$(S "$ALICE_A" -X POST http://127.0.0.1:${P1}/intel/iocs)"
check tenant-query 400 "$(S "$ALICE_A" "http://127.0.0.1:${P1}/intel/iocs?tenant=b")"
after=$(count_query_log reader_a)
check queries-unchanged "$before" "$after"

echo "--- 24 parallel reads against 8 permits, alerts stays served"
sleep 62
CURLS=""
for i in $(seq 1 24); do
    (curl -sS -o "$WORK/par-$i.json" -w '%{http_code}\n' -H "Authorization: Bearer $ALICE_A" "http://127.0.0.1:${P1}/intel/iocs?limit=500" >"$WORK/par-$i.status") &
    CURLS="$CURLS $!"
done
sleep 1
ALERTS=$(S "$ALICE_A" http://127.0.0.1:${P1}/alerts)
wait $CURLS
ok=$(cat "$WORK"/par-*.status | grep -c '^200$')
busy=$(cat "$WORK"/par-*.status | grep -c '^503$')
echo "parallel: $ok served, $busy busy, alerts $ALERTS"
check parallel-total 24 "$((ok + busy))"
check some-busy 1 "$([[ $busy -ge 1 ]] && echo 1 || echo 0)"
check busy-code 1 "$(grep -l intel_busy "$WORK"/par-*.json | head -1 | wc -l)"
check alerts-during-flood 200 "$ALERTS"
check pool-recovered 200 "$(S "$ALICE_A" "http://127.0.0.1:${P1}/intel/iocs?limit=1")"
H "$ALICE_A" http://127.0.0.1:${P1}/openapi.json | jq -e '.paths["/intel/iocs"].get.responses | has("503") and has("404")' >/dev/null
check openapi-has-route 0 "$?"
stop "$PID_A"; stop "$PID_B"

echo "--- restarted without intel"
module a ${P1} alerts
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
"$BIN/ostyr-platform" "$WORK/module-a.yaml" >"$WORK/platform-noint.log" 2>&1 &
PID_N=$!; PIDS="$PIDS $PID_N"
for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:${P1}/health && break; sleep 0.5; done
ALICE_N=$(login ${P1} alice)
check no-intel-403 403 "$(S "$ALICE_N" http://127.0.0.1:${P1}/intel/iocs)"
check no-intel-openapi 0 "$(H "$ALICE_N" http://127.0.0.1:${P1}/openapi.json | grep -c '/intel/iocs')"
stop "$PID_N"

echo "--- each refused start is named and shows no file text"
MARK=marker-secret-text
refuse() {
    module a ${P3} alerts,intel "$2" "$3"
    timeout 30 "$BIN/ostyr-platform" "$WORK/module-a.yaml" >"$WORK/refuse.log" 2>&1
    code=$?
    LOG=$(cat "$WORK/refuse.log")
    echo "[$1] exit=$code: $(tail -1 "$WORK/refuse.log")"
    check "refuse-$1-exit" 1 "$code"
    absent "refuse-$1-marker" "$MARK" "$LOG"
    absent "refuse-$1-path" "$WORK" "$LOG"
    absent "refuse-$1-url" "$DATASTORE_DOMAIN" "$LOG"
}
sed 's/user: reader_a/user: loader_a/' "$WORK/reader-a.yaml" >"$WORK/r-same.yaml"
refuse reader-is-loader "$WORK/r-same.yaml" "$WORK/feeds-a.yaml"
{ cat "$WORK/reader-a.yaml"; echo "$MARK: 1"; } >"$WORK/r-key.yaml"
refuse unknown-key "$WORK/r-key.yaml" "$WORK/feeds-a.yaml"
mkfifo "$WORK/r-fifo.yaml"
refuse fifo "$WORK/r-fifo.yaml" "$WORK/feeds-a.yaml"
truncate -s $((8 * 1024 * 1024 + 1)) "$WORK/r-big.yaml"
refuse oversized "$WORK/r-big.yaml" "$WORK/feeds-a.yaml"
refuse loader-other-tenant "$WORK/reader-a.yaml" "$WORK/feeds-b.yaml"
echo "feeds: []" >"$WORK/f-none.yaml"
refuse loader-no-clickhouse "$WORK/reader-a.yaml" "$WORK/f-none.yaml"
sed "s#password_file: .*#password_file: $WORK/absent.pw#" "$WORK/reader-a.yaml" >"$WORK/r-nopw.yaml"
refuse missing-password "$WORK/r-nopw.yaml" "$WORK/feeds-a.yaml"
sed '/intel.reader_file/d' "$WORK/module-a.yaml" >"$WORK/m-nokey.yaml"
timeout 30 "$BIN/ostyr-platform" "$WORK/m-nokey.yaml" >"$WORK/refuse.log" 2>&1
check missing-key-exit 1 "$?"
contains missing-key-named intel.reader_file "$(cat "$WORK/refuse.log")"
echo "failures=$failures"
exit "$failures"
