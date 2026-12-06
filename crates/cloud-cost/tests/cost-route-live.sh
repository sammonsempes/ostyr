#!/usr/bin/env bash
# Usage: crates/cloud-cost/tests/cost-route-live.sh <task-id> [bin-dir]
# Live proof (T1165) on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task-id>): `GET /costs/daily` served by the cost_api example for tenant a,
# compared with cost_read, tenant b never served, a module tenant that is not the settings tenant refused with no ClickHouse query, a killed load giving 409,
# 50 001 rows giving 422, a loader user refused at start, then ClickHouse stopped.
# bin-dir holds the musl cost_load, cost_read and cost_api examples (default target/x86_64-unknown-linux-musl/debug/examples).
# Every ssh, scp, curl and remote run is bounded by the constants below, so a dead peer ends the script with a named failure.
set -euo pipefail

readonly SSH_CONNECT_TIMEOUT_SECONDS=10
readonly SSH_ALIVE_INTERVAL_SECONDS=5
readonly SSH_ALIVE_COUNT_MAX=3
readonly REMOTE_STEP_TIMEOUT_SECONDS=120
readonly REMOTE_TOTAL_TIMEOUT_SECONDS=1200

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

task_id="${1:?usage: cost-route-live.sh <task-id> [bin-dir]}"
bin_dir="${2:-$REPO_DIR/target/x86_64-unknown-linux-musl/debug/examples}"
lab_state="$(state_dir "$task_id")"
read -r _ client_user client_address <<<"$(grep '^client ' "$lab_state/vms.txt")"
read -r _ store_user store_address <<<"$(grep '^datastore ' "$lab_state/vms.txt")"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o ConnectTimeout="$SSH_CONNECT_TIMEOUT_SECONDS" -o ServerAliveInterval="$SSH_ALIVE_INTERVAL_SECONDS" -o ServerAliveCountMax="$SSH_ALIVE_COUNT_MAX")
remote_dir="/tmp/t1165"

timeout "$REMOTE_STEP_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$client_user@$client_address" "rm -rf $remote_dir && mkdir $remote_dir"
timeout "$REMOTE_STEP_TIMEOUT_SECONDS" scp "${ssh_options[@]}" "$bin_dir/cost_load" "$bin_dir/cost_read" "$bin_dir/cost_api" "$client_user@$client_address:$remote_dir/"
remote_failures=0
timeout "$REMOTE_TOTAL_TIMEOUT_SECONDS" ssh "${ssh_options[@]}" "$client_user@$client_address" "bash -s" <<'REMOTE' || remote_failures=$?
set -euo pipefail
cd /tmp/t1165
umask 077
url="https://datastore.lab.test:8443"
sudo grep '^CLICKHOUSE_PASSWORD=' /etc/ostyr-lab/datastore.env | cut -d= -f2- | tr -d '\n' >ch.password
reader_password="rd-$RANDOM-$RANDOM-pw"
printf '%s' "$reader_password" >reader.password
ch() { curl -sS --fail-with-body --connect-timeout 5 --max-time 60 --cacert /etc/ostyr-lab/ca.pem -u "ostyr:$(cat ch.password)" "$url/" --data-binary "$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
settings() {
    cat >"$1" <<YAML
url: $url
user: $2
password_file: /tmp/t1165/$3
ca_file: /etc/ostyr-lab/ca.pem
database: t1165
table: cloud_cost_daily
tenant: $4
YAML
}
settings writer-a.yaml ostyr ch.password a
settings writer-b.yaml ostyr ch.password b
settings reader-a.yaml cost_reader reader.password a
settings reader-b.yaml cost_reader reader.password b

ch 'DROP DATABASE IF EXISTS t1165 SYNC'
ch 'CREATE DATABASE t1165'
header='BilledCost,BillingCurrency,BillingAccountId,ChargePeriodStart,ServiceName,Tags'
printf '%s\n' "$header" '10.5,USD,acct1,2026-11-01T00:00:00Z,compute,"{}"' '4.25,USD,acct1,2026-11-02T00:00:00Z,storage,"{}"' \
    "7,USD,CORP\\x,2026-11-02T00:00:00Z,compute,\"{}\"" >a.csv
printf '%s\n' "$header" '99,USD,acctB,2026-11-01T00:00:00Z,compute,"{}"' >b.csv
timeout 60 ./cost_load a.csv writer-a.yaml >/dev/null
timeout 60 ./cost_load b.csv writer-b.yaml >/dev/null
ch "DROP USER IF EXISTS cost_reader"
ch "CREATE USER cost_reader IDENTIFIED WITH sha256_password BY '$reader_password'"
ch "GRANT SELECT ON t1165.cloud_cost_daily TO cost_reader"
ch "GRANT SELECT ON t1165.cloud_cost_daily_load_state TO cost_reader"

port=$((20000 + RANDOM % 20000))
serve_api() {
    timeout 600 ./cost_api "127.0.0.1:$1" "$2" "$3" "$4" >"api-$1.log" 2>&1 &
    sleep 1
}
api() { curl -sS --max-time 60 -o body.json -w '%{http_code}' "http://127.0.0.1:$1$2"; }
tsv_of_body() { jq -r '.rows[] | [.day, .account, .source, .dimension, .key1, .key2, .cost, .currency] | join("\t")' body.json; }

serve_api "$port" reader-a.yaml - -
check "tenant a total over the month" 200 "$(api "$port" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total")"
tsv_of_body | sed 's/CORP\\x/CORP\\u{5c}x/' >route.tsv
timeout 60 ./cost_read writer-a.yaml a 2026-11-01 2026-11-30 total | grep -v '^rows ' >read.tsv
echo "--- route"; cat route.tsv; echo "--- cost_read"; cat read.tsv
check "route rows equal cost_read output" "$(cat read.tsv)" "$(cat route.tsv)"
check "three rows" 3 "$(jq '.rows | length' body.json)"
check "row cap" 50000 "$(jq '.row_cap' body.json)"
check "tenant b rows never served" 0 "$(grep -c 'acctB' body.json || true)"
check "account filter keeps only that account" 2 "$(api "$port" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total&account=acct1" >/dev/null; jq '.rows | length' body.json)"
serve_api "$((port + 3))" reader-b.yaml - -
check "tenant b serves its own row" acctB "$(api "$((port + 3))" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total" >/dev/null; jq -r '.rows[].account' body.json)"
check "tenant key refused" 400 "$(api "$port" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total&tenant=b")"
check "empty account refused" 400 "$(api "$port" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total&account=")"
check "repeated key refused" 400 "$(api "$port" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total&fr%6Fm=2026-11-01")"
check "span over the cap refused" 400 "$(api "$port" "/costs/daily?from=2025-01-01&to=2026-11-30&dimension=total")"
check "to before from refused" 400 "$(api "$port" "/costs/daily?from=2026-11-30&to=2026-11-01&dimension=total")"
check "oversized account refused" 400 "$(api "$port" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total&account=$(head -c 4000 /dev/zero | tr '\0' a)")"

echo "=== a module tenant that is not the settings tenant: 404 and no query by the reader"
ch "SYSTEM FLUSH LOGS"
before="$(ch "SELECT count() FROM system.query_log WHERE user = 'cost_reader'")"
serve_api "$((port + 1))" reader-a.yaml - b
check "identity tenant b on settings tenant a" 404 "$(api "$((port + 1))" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total")"
grep -q cost_not_configured body.json && echo "PASS fixed code cost_not_configured"
ch "SYSTEM FLUSH LOGS"
check "no ClickHouse query by the reader for the 404" "$before" "$(ch "SELECT count() FROM system.query_log WHERE user = 'cost_reader'")"

echo "=== a loader user as the reader is refused at start"
serve_api "$((port + 2))" writer-a.yaml ostyr - || true
sleep 1
check "no listener for the loader user" 000 "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$((port + 2))/costs/daily" 2>/dev/null || true)"
cat "api-$((port + 2)).log"

echo "=== 50 001 rows give 422"
ch "INSERT INTO t1165.cloud_cost_daily SELECT 'a', 'big', 'bigsource', toDate('2026-11-10'), 'account_service', toString(number), 'k', toDecimal128(1, 9), 'USD', 1 FROM numbers(50001)" 2>&1 \
    || ch "SHOW CREATE TABLE t1165.cloud_cost_daily"
check "50 001 rows" 422 "$(api "$port" "/costs/daily?from=2026-11-10&to=2026-11-10&dimension=account_service&account=big")"
cat body.json; echo
check "422 has no rows" null "$(jq -r '.rows' body.json)"
ch "ALTER TABLE t1165.cloud_cost_daily DELETE WHERE tenant = 'a' AND account = 'big' SETTINGS mutations_sync = 2"
check "after narrowing the table the span reads again" 200 "$(api "$port" "/costs/daily?from=2026-11-10&to=2026-11-10&dimension=account_service&account=big")"

echo "=== a killed load gives 409"
awk 'BEGIN { print "BilledCost,BillingCurrency,BillingAccountId,ChargePeriodStart,ServiceName,Tags"; for (d = 1; d <= 28; d++) for (s = 0; s < 3500; s++) printf "1,USD,killed,2026-12-%02dT00:00:00Z,svc-%d,\"{}\"\n", d, s }' >big.csv
timeout 120 ./cost_load big.csv writer-a.yaml >load.log 2>&1 &
load_pid=$!
seen=0
for _ in $(seq 1 600); do
    if [[ "$(ch "SELECT count() FROM t1165.cloud_cost_daily_load_state FINAL WHERE tenant = 'a' AND state = 'in_progress'")" == 1 ]]; then seen=1; break; fi
    sleep 0.1
done
kill -9 "$load_pid" || true
wait "$load_pid" 2>/dev/null || true
check "the load was seen in progress and killed" 1 "$seen"
check "killed load: 409" 409 "$(api "$port" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total")"
cat body.json; echo
check "409 carries no rows" null "$(jq -r '.rows' body.json)"
digest="$(sha256sum big.csv | cut -d' ' -f1)"
ch "ALTER TABLE t1165.cloud_cost_daily_load_state DELETE WHERE tenant = 'a' AND source = '$digest' SETTINGS mutations_sync = 2"
check "after clearing the dead row" 200 "$(api "$port" "/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total")"

echo "failures: $failures"
echo "$failures" >failures.txt
REMOTE

echo "=== clickhouse stopped"
store="$store_user@$store_address"
timeout "$REMOTE_STEP_TIMEOUT_SECONDS" ssh "${ssh_options[@]}" "$store" "sudo systemctl stop clickhouse-server"
timeout "$REMOTE_TOTAL_TIMEOUT_SECONDS" ssh "${ssh_options[@]}" "$client_user@$client_address" "bash -s" <<'DOWN' || true
set -euo pipefail
cd /tmp/t1165
down_port=$((20000 + RANDOM % 20000))
timeout 60 ./cost_api "127.0.0.1:$down_port" reader-a.yaml - - >down.log 2>&1 &
sleep 1
status=$(curl -sS --max-time 30 -o body.json -w '%{http_code}' "http://127.0.0.1:$down_port/costs/daily?from=2026-11-01&to=2026-11-30&dimension=total")
echo "status with clickhouse stopped: $status"
cat body.json; echo
if [[ "$status" == 503 ]] && grep -q cost_unavailable body.json && ! grep -qi 'clickhouse\|connection\|refused\|datastore\|lab.test' body.json; then echo "PASS fixed 503 cost_unavailable"; else echo "FAIL the clickhouse-stopped answer"; fi
wait
DOWN
timeout "$REMOTE_STEP_TIMEOUT_SECONDS" ssh "${ssh_options[@]}" "$store" "sudo systemctl start clickhouse-server"
timeout "$REMOTE_STEP_TIMEOUT_SECONDS" ssh "${ssh_options[@]}" "$store" "sudo systemctl is-active clickhouse-server"
exit "$remote_failures"
