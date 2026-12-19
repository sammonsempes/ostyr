#!/usr/bin/env bash
# Usage: crates/vuln-match/tests/read-stop-live.sh <lab-state-dir> [devices]
# Live check of F051 on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl ostyr-vuln reads the inventory of DEVICES devices (default 200)
# from a scratch ClickHouse database whose row policy for the reader sleeps 2 s per block (every call of the read takes at least 2 s); SIGTERM arrives while
# the read is in flight and the service must exit within one call of the signal, with vuln_findings unchanged.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: read-stop-live.sh <lab-state-dir> [devices]}"
devices="${2:-200}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "datastore and client VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-vuln"
[[ -x "$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p vuln-match --bin ostyr-vuln" >&2; exit 2; }

scratch="$(mktemp -d "$here/target/readstop-live.XXXXXX")"
database="vuln_stop_$$"
chdb="stop_$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists $database" || true; rm -rf "$scratch"' EXIT

(cd "$here" && cargo run -q -p siem-schema --example print_compose_schema) | awk '/CREATE TABLE IF NOT EXISTS `metric_samples`/{exit} {print}' | sed 's/;[[:space:]]*$//' >"$scratch/events.sql"
python3 -I - "$scratch" <<'PY'
import hashlib, sys, zipfile
out = sys.argv[1]
record = '{"id":"DSA-1","aliases":["CVE-2024-1234"],"affected":[{"package":{"ecosystem":"Debian:12","name":"curl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"7.88.1-11"}]}]}]}'
with zipfile.ZipFile(out + "/osv.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("DSA-1.json", record)
open(out + "/kev.json", "w").write('{"catalogVersion":"1","dateReleased":"2026-01-01","count":1,"vulnerabilities":[{"cveID":"CVE-2024-1234","dateAdded":"2024-01-01","dueDate":"2024-02-01","knownRansomwareCampaignUse":"Unknown"}]}')
open(out + "/epss.csv", "w").write("#model_version:v1,score_date:2026-01-01T00:00:00Z\ncve,epss,percentile\nCVE-2024-1234,0.5,0.9\n")
open(out + "/osv.sha256", "w").write(hashlib.sha256(open(out + "/osv.zip", "rb").read()).hexdigest())
PY

target="$client_user@$client_address"
ssh "${ssh_options[@]}" "$target" "rm -rf /tmp/vuln-stop && mkdir /tmp/vuln-stop"
scp "${ssh_options[@]}" "$binary" "$target:/tmp/ostyr-vuln"
scp "${ssh_options[@]}" "$scratch/events.sql" "$scratch/osv.zip" "$scratch/kev.json" "$scratch/epss.csv" "$scratch/osv.sha256" "$target:/tmp/vuln-stop/"
ssh "${ssh_options[@]}" "$target" "DATABASE=$database CHDB=$chdb DEVICES=$devices bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
service_pid=""
cleanup() {
    [[ -n "$service_pid" ]] && kill -9 "$service_pid" 2>/dev/null || true
    ch_admin "DROP DATABASE IF EXISTS $CHDB" "" >/dev/null 2>&1 || true
    ch_admin "DROP USER IF EXISTS stoprd" "" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
ch_admin() {
    curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -H "X-ClickHouse-User: $CLICKHOUSE_USER" -H "X-ClickHouse-Key: $CLICKHOUSE_PASSWORD" \
        --data-binary "$1" "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/?$2"
}
mkdir -p "$work/inventory"
printf '%s' "$POSTGRES_PASSWORD" >"$work/password"
chmod 600 "$work/password"
cat >"$work/pg.yaml" <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $work/password
ca_file: /etc/ostyr-lab/ca.pem
YAML
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" -c "$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

ch_admin "CREATE DATABASE $CHDB" ""
ch_admin "$(cat /tmp/vuln-stop/events.sql)" "database=$CHDB"
reader_pass="rd-$$-pass"
ch_admin "CREATE USER stoprd IDENTIFIED WITH sha256_password BY '$reader_pass'" ""
ch_admin "GRANT SELECT ON $CHDB.events TO stoprd" ""
ch_admin "GRANT SELECT ON system.settings TO stoprd" ""
ch_admin "CREATE ROW POLICY stop_a ON $CHDB.events FOR SELECT USING tenant = 'a' TO stoprd" ""
printf '%s' "$reader_pass" >"$work/reader.pass"
chmod 600 "$work/reader.pass"
cat >"$work/reader.yaml" <<YAML
url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
user: stoprd
password_file: $work/reader.pass
ca_file: /etc/ostyr-lab/ca.pem
database: $CHDB
YAML

stamp="$(date -u -d "@$(( $(date +%s) - 300 ))" +'%F %T.123')"
for i in $(seq 1 "$DEVICES"); do
    printf '{"tenant":"a","event.dataset":"ostyr.packages.summary","agent.id":"dev-%s","@timestamp":"%s","ostyr.package.run_id":7,"ostyr.package.count":1,"ostyr.package.outcome":"ok","ostyr.package.truncated":0,"host.os.platform":"debian","host.os.version":"12"}\n' "$i" "$stamp"
    printf '{"tenant":"a","event.dataset":"ostyr.packages","agent.id":"dev-%s","@timestamp":"%s","ostyr.package.run_id":7,"package.name":"curl","package.architecture":"amd64","package.version":"7.88.1-10","ostyr.package.source_name":"curl","ostyr.package.source_version":"7.88.1-10"}\n' "$i" "$stamp"
done >"$work/rows.jsonl"
ch_admin "$(cat "$work/rows.jsonl")" "database=$CHDB&query=INSERT%20INTO%20events%20FORMAT%20JSONEachRow" >/dev/null
check "rows inserted" "$DEVICES" "$(ch_admin "SELECT count(DISTINCT \`agent.id\`) FROM events WHERE tenant = 'a'" "database=$CHDB")"

cp /tmp/vuln-stop/osv.zip /tmp/vuln-stop/kev.json /tmp/vuln-stop/epss.csv "$work/"
cat >"$work/service.yaml" <<YAML
tenant: a
pg_settings: $work/pg.yaml
audit_file: $work/audit.log
inventory_dir: $work/inventory
inventory_source: "clickhouse:$work/reader.yaml"
kev_file: $work/kev.json
epss_file: $work/epss.csv
round_seconds: 10
feeds:
  - osv_archive: $work/osv.zip
    sha256: $(cat /tmp/vuln-stop/osv.sha256)
    prefix_licences:
      "DSA-": CC0-1.0
    allowed_licences: [CC0-1.0]
YAML
digest() { sql "SELECT count(*) || ' ' || coalesce(md5(string_agg(asset || package || record_id || first_seen_micros || coalesce(resolved_micros::text, 'N') || last_seen_micros, ',' ORDER BY asset, package, record_id)), '') FROM vuln_findings WHERE tenant = 'a'"; }

echo "--- round 1 without delay: $DEVICES devices scanned"
/tmp/ostyr-vuln "$work/service.yaml" 2>"$work/service.log" &
service_pid=$!
for attempt in $(seq 1 300); do
    grep -q "round done" "$work/service.log" && break
    sleep 1
done
check "every device has its finding" "$DEVICES" "$(sql "SELECT count(*) FROM vuln_findings WHERE tenant = 'a' AND resolved_micros IS NULL")"
before="$(digest)"
echo "findings before: $before"

echo "--- every call now takes at least 2 s (row policy sleeps 2 s per block); SIGTERM mid-read"
ch_admin "ALTER ROW POLICY stop_a ON $CHDB.events USING tenant = 'a' AND sleep(2) = 0 TO stoprd" ""
rounds_before="$(grep -c "round done" "$work/service.log" || true)"
for attempt in $(seq 1 300); do
    [[ "$(ch_admin "SELECT count() FROM system.processes WHERE user = 'stoprd'" "")" -ge 1 ]] && break
    sleep 0.2
done
sleep 5
check "no round finished while the read was in flight" "$rounds_before" "$(grep -c "round done" "$work/service.log" || true)"
signal_at="$(date +%s.%N)"
echo "SIGTERM at $(date -u +%T.%N)"
kill -TERM "$service_pid"
status=0
wait "$service_pid" || status=$?
exit_at="$(date +%s.%N)"
service_pid=""
elapsed="$(awk -v a="$signal_at" -v b="$exit_at" 'BEGIN { printf "%.1f", b - a }')"
echo "exit status $status after $elapsed s"
check "exit status 0" "0" "$status"
check "exit within 30 s (one call)" "1" "$(awk -v e="$elapsed" 'BEGIN { print (e < 30) ? 1 : 0 }')"
check "the cut is logged" "1" "$(( $(grep -c 'a stop cut the inventory read' "$work/service.log") > 0 ? 1 : 0 ))"
check "no 'cannot be read' warning" "0" "$(grep -c 'cannot be read from ClickHouse' "$work/service.log" || true)"
check "no tenant data or ClickHouse text in the cut line" "0" "$(grep 'a stop cut' "$work/service.log" | grep -c 'dev-\|ClickHouse text\|DB::' || true)"
check "the password never reaches the log" "0" "$(grep -c "$reader_pass" "$work/service.log" || true)"
after="$(digest)"
check "vuln_findings unchanged" "$before" "$after"
grep -E "stop cut|round (done|incomplete)" "$work/service.log" | tail -4
echo "failures=$failures"
[[ "$failures" -eq 0 ]]
REMOTE
