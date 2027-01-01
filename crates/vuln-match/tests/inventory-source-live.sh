#!/usr/bin/env bash
# Usage: crates/vuln-match/tests/inventory-source-live.sh <lab-state-dir>
# Live check of the `inventory_source` setting (T1177B) on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl ostyr-vuln runs on the
# client VM against a scratch PostgreSQL database and a scratch ClickHouse database holding the real events table (siem-schema's compose DDL); a Debian
# device's package run reaches findings and a KEV alert through `clickhouse:`, a device whose newest run is incomplete keeps its findings and is named in
# `round incomplete`, a device left with no complete run is `stale`, a profile constraint is named `reader_profile_changed` and changes nothing, and the
# source switches live from `dir:` to `clickhouse:` and back, each switch audited. Runs stored with another date (`ostyr.sent_at`, R01SE9C) never replace a kept one:
# seven devices, looked at twice; a binary from before R01SE9C fails on dev-a, dev-b, dev-d, dev-e and dev-f.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: inventory-source-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "datastore and client VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-vuln"
[[ -x "$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p vuln-match --bin ostyr-vuln" >&2; exit 2; }

scratch="$(mktemp -d "$here/target/inventory-live.XXXXXX")"
database="vuln_inv_$$"
chdb="inv_$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists $database" || true; rm -rf "$scratch"' EXIT

(cd "$here" && cargo run -q -p siem-schema --example print_compose_schema) | awk '$0 == ";" {exit} {print}' >"$scratch/events.sql"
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
ssh "${ssh_options[@]}" "$target" "rm -rf /tmp/vuln-inv && mkdir /tmp/vuln-inv"
scp "${ssh_options[@]}" "$binary" "$target:/tmp/ostyr-vuln"
scp "${ssh_options[@]}" "$scratch/events.sql" "$scratch/osv.zip" "$scratch/kev.json" "$scratch/epss.csv" "$scratch/osv.sha256" "$target:/tmp/vuln-inv/"
ssh "${ssh_options[@]}" "$target" "DATABASE=$database CHDB=$chdb bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
service_pid=""
cleanup() {
    [[ -n "$service_pid" ]] && kill "$service_pid" 2>/dev/null || true
    ch_admin "DROP DATABASE IF EXISTS $CHDB" "" >/dev/null 2>&1 || true
    for user in invrd invcon; do ch_admin "DROP USER IF EXISTS $user" "" >/dev/null 2>&1 || true; done
    ch_admin "DROP SETTINGS PROFILE IF EXISTS invcon_profile" "" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
ch_admin() {
    curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -H "X-ClickHouse-User: $CLICKHOUSE_USER" -H "X-ClickHouse-Key: $CLICKHOUSE_PASSWORD" \
        --data-binary "$1" "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/?$2"
}
mkdir -p "$work/inventory" "$work/stage"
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
ch_admin "$(cat /tmp/vuln-inv/events.sql)" "database=$CHDB"
reader_pass="rd-$$-pass"
ch_admin "CREATE USER invrd IDENTIFIED WITH sha256_password BY '$reader_pass'" ""
ch_admin "GRANT SELECT ON $CHDB.events TO invrd" ""
ch_admin "GRANT SELECT ON system.settings TO invrd" ""
ch_admin "CREATE ROW POLICY inv_a ON $CHDB.events FOR SELECT USING tenant = 'a' TO invrd" ""
ch_admin "CREATE USER invcon IDENTIFIED WITH sha256_password BY '$reader_pass'" ""
ch_admin "GRANT SELECT ON $CHDB.events TO invcon" ""
ch_admin "GRANT SELECT ON system.settings TO invcon" ""
ch_admin "CREATE ROW POLICY inv_con ON $CHDB.events FOR SELECT USING tenant = 'a' TO invcon" ""
ch_admin "CREATE SETTINGS PROFILE invcon_profile SETTINGS max_execution_time = 5 CONST TO invcon" ""
printf '%s' "$reader_pass" >"$work/reader.pass"
chmod 600 "$work/reader.pass"
reader_file() {
    cat >"$work/$1.yaml" <<YAML
url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
user: $2
password_file: $work/reader.pass
ca_file: /etc/ostyr-lab/ca.pem
database: $CHDB
YAML
}
reader_file reader invrd
reader_file reader_con invcon

ts() { date -u -d "@$(( $(date +%s) - $1 ))" +'%F %T.123'; }
summary() {
    printf '{"tenant":"a","event.dataset":"ostyr.packages.summary","agent.id":"%s","@timestamp":"%s","ostyr.package.run_id":%s,"ostyr.package.count":%s,"ostyr.package.outcome":"ok","ostyr.package.truncated":%s,"host.os.platform":"debian","host.os.version":"12"}\n' "$1" "$2" "$3" "$4" "$5"
}
package() {
    printf '{"tenant":"a","event.dataset":"ostyr.packages","agent.id":"%s","@timestamp":"%s","ostyr.package.run_id":%s,"package.name":"%s","package.architecture":"amd64","package.version":"%s","ostyr.package.source_name":"%s","ostyr.package.source_version":"%s"}\n' "$1" "$2" "$3" "$4" "$5" "$4" "$5"
}
insert() { ch_admin "$1" "database=$CHDB&query=INSERT%20INTO%20events%20FORMAT%20JSONEachRow" >/dev/null; }

old="$(ts 3600)"
new="$(ts 300)"
{
    summary dev-ok "$new" 7 2 0
    package dev-ok "$new" 7 curl 7.88.1-10
    package dev-ok "$new" 7 bash 5.2.15-2
    summary dev-inc "$old" 3 1 0
    package dev-inc "$old" 3 curl 7.88.1-10
    summary dev-gone "$old" 4 1 0
    package dev-gone "$old" 4 curl 7.88.1-10
} >"$work/rows.jsonl"
insert "$(cat "$work/rows.jsonl")"
check "events inserted for tenant a" "3" "$(ch_admin "SELECT count(DISTINCT \`agent.id\`) FROM events WHERE \`event.dataset\` = 'ostyr.packages.summary'" "database=$CHDB")"

cp /tmp/vuln-inv/osv.zip "$work/osv.zip"
cp /tmp/vuln-inv/kev.json "$work/kev.json"
cp /tmp/vuln-inv/epss.csv "$work/epss.csv"
write_settings() {
    cat >"$work/service.yaml" <<YAML
tenant: a
pg_settings: $work/pg.yaml
audit_file: $work/audit.log
inventory_dir: $work/inventory
${1:-}
kev_file: $work/kev.json
epss_file: $work/epss.csv
round_seconds: 10
feeds:
  - osv_archive: $work/osv.zip
    sha256: $(cat /tmp/vuln-inv/osv.sha256)
    prefix_licences:
      "DSA-": CC0-1.0
    allowed_licences: [CC0-1.0]
YAML
}
rounds() { grep -c "round done" "$work/service.log" || true; }
wait_rounds() {
    local target="$1" attempt
    for attempt in $(seq 1 180); do
        [[ "$(rounds)" -ge "$target" ]] && return 0
        sleep 1
    done
    echo "FAIL: $target rounds never completed"; cat "$work/service.log"; exit 1
}
open_of() { sql "SELECT coalesce(string_agg(package || ' ' || record_id, ',' ORDER BY package, record_id), '') FROM vuln_findings WHERE tenant = 'a' AND asset = '$1' AND resolved_micros IS NULL"; }
last_line() { grep -E "round (complete|incomplete)" "$work/service.log" | tail -1; }

echo "--- round 1: dir source (default), one file web-1"
printf '[{"ecosystem":"Debian:12","name":"curl","version":"7.88.1-10"}]' >"$work/inventory/web-1.json"
write_settings ""
/tmp/ostyr-vuln "$work/service.yaml" 2>"$work/service.log" &
service_pid=$!
wait_rounds 1
check "web-1 found through the directory" "curl DSA-1" "$(open_of web-1)"
check "no ClickHouse device yet" "0" "$(sql "SELECT count(*) FROM vuln_findings WHERE asset LIKE 'dev-%'")"

echo "--- live switch to clickhouse: (SIGHUP), audited"
write_settings "inventory_source: \"clickhouse:$work/reader.yaml\""
kill -HUP "$service_pid"
wait_rounds 3
check "dev-ok reaches findings through ClickHouse" "curl DSA-1" "$(open_of dev-ok)"
check "dev-inc found from its complete run" "curl DSA-1" "$(open_of dev-inc)"
check "KEV alert for dev-ok" "1" "$(sql "SELECT count(*) FROM alerts WHERE tenant = 'a' AND rule_id = 'vuln.kev' AND event_ids::text LIKE '%dev-ok%'")"
check "only tenant a holds rows" "a" "$(sql "SELECT string_agg(DISTINCT tenant, ',') FROM vuln_findings")"
check "web-1 untouched by the ClickHouse rounds" "curl DSA-1" "$(open_of web-1)"
check "the switch to clickhouse is audited" "1" "$(( $(grep -c 'inventory_source' "$work/audit.log") > 0 ? 1 : 0 ))"
check "the round is complete" "1" "$(last_line | grep -c 'round complete')"
last_line

echo "--- a newest run that is incomplete: the device keeps its findings and is named"
bad_new="$(ts 120)"
{
    summary dev-inc "$bad_new" 9 5 1
    package dev-inc "$bad_new" 9 curl 7.88.1-12
} >"$work/rows2.jsonl"
insert "$(cat "$work/rows2.jsonl")"
before="$(rounds)"
wait_rounds "$((before + 2))"
check "dev-inc keeps its finding" "curl DSA-1" "$(open_of dev-inc)"
check "the round names dev-inc under newest_truncated" "1" "$(last_line | grep -c 'round incomplete.*newest_truncated=1 first="dev-inc"')"
last_line

echo "--- a device left with no complete run is stale, its findings stay"
ch_admin "ALTER TABLE events DELETE WHERE \`agent.id\` = 'dev-gone'" "database=$CHDB&mutations_sync=2" >/dev/null
ch_admin "ALTER TABLE events DELETE WHERE \`agent.id\` = 'dev-inc' AND \`ostyr.package.truncated\` = 0" "database=$CHDB&mutations_sync=2" >/dev/null
before="$(rounds)"
wait_rounds "$((before + 2))"
check "dev-gone is not in the events any more" "0" "$(ch_admin "SELECT count() FROM events WHERE \`agent.id\` = 'dev-gone'" "database=$CHDB")"
check "dev-inc (only an incomplete run left) keeps its finding" "curl DSA-1" "$(open_of dev-inc)"
check "dev-gone keeps its finding (absence is no scan)" "curl DSA-1" "$(open_of dev-gone)"
check "dev-inc is named stale" "1" "$(last_line | grep -c 'stale=1 first="dev-inc"')"
last_line

echo "--- runs stored with another date (ostyr.sent_at): never before a kept one, never silent"
far="$(date -u -d "@$(($(date +%s) - 3456000))" +'%F %T.123')"
moved() { sed "s/}\$/,\"ostyr.sent_at\":\"${1:-$far}\"}/"; }
installed_of() { sql "SELECT coalesce(string_agg(installed_version, ',' ORDER BY installed_version), '') FROM vuln_findings WHERE tenant = 'a' AND asset = '$1' AND resolved_micros IS NULL"; }
run_of() {
    summary "$1" "$2" "$3" 1 0
    package "$1" "$2" "$3" curl "$4"
}
shared="$(ts 3600)"
{
    run_of dev-a "$(ts 3600)" 2 7.88.1-9
    run_of dev-a "$(ts 10)" 1 7.88.1-8 | moved
    run_of dev-b "$(ts 20)" 7 7.88.1-8 | moved
    run_of dev-c "$(ts 7200)" 1 7.88.1-8
    run_of dev-c "$(ts 3600)" 2 7.88.1-9
    run_of dev-d "$(ts 7200)" 1 7.88.1-9
    summary dev-d "$(ts 3600)" 2 1 1
    run_of dev-d "$(ts 10)" 0 7.88.1-8 | moved
    run_of dev-e "$shared" 5 7.88.1-9
    package dev-e "$shared" 5 curl 7.88.1-8 | moved
    summary dev-f "$shared" 6 1 0
    package dev-f "$shared" 6 curl 7.88.1-8 | moved
    run_of dev-g "$shared" 8 7.88.1-9 | moved "1970-01-01 00:00:00.000"
} >"$work/rows3.jsonl"
insert "$(cat "$work/rows3.jsonl")"
for look in first second; do
    before="$(rounds)"
    wait_rounds "$((before + 2))"
    check "$look look: dev-a keeps its run of an hour ago, not the old one that came late" "7.88.1-9" "$(installed_of dev-a)"
    check "$look look: dev-b, moved runs only, is not scanned" "" "$(installed_of dev-b)"
    check "$look look: dev-c, ordinary, has its newest run" "7.88.1-9" "$(installed_of dev-c)"
    check "$look look: dev-d has its newest complete kept run" "7.88.1-9" "$(installed_of dev-d)"
    check "$look look: dev-e, same date and run id, reads its kept package only" "7.88.1-9" "$(installed_of dev-e)"
    check "$look look: dev-f, a kept summary over moved packages, reads none of them" "" "$(installed_of dev-f)"
    check "$look look: dev-g, 1970-01-01 exactly, reads as kept" "7.88.1-9" "$(installed_of dev-g)"
    check "$look look: dev-b alone is named newest_moved" "1" "$(last_line | grep -c 'newest_moved=1 first="dev-b"')"
    check "$look look: dev-b and dev-inc are stale" "1" "$(last_line | grep -c '[=,]stale=2 first="dev-b"')"
    check "$look look: dev-d and dev-inc are named newest_truncated" "1" "$(last_line | grep -c 'newest_truncated=2 first="dev-d"')"
    check "$look look: dev-f is named count_mismatch" "1" "$(last_line | grep -c 'count_mismatch=1 first="dev-f"')"
    last_line
done

echo "--- a profile constraint is named and changes nothing"
write_settings "inventory_source: \"clickhouse:$work/reader_con.yaml\""
kill -HUP "$service_pid"
before="$(rounds)"
wait_rounds "$((before + 2))"
check "a profile refusal is named" "1" "$(( $(grep -c 'reader_profile_changed: 1 setting' "$work/service.log") > 0 ? 1 : 0 ))"
check "dev-ok findings unchanged" "curl DSA-1" "$(open_of dev-ok)"
check "the round is incomplete (skipped)" "1" "$(last_line | grep -c 'skipped=true')"

echo "--- live switch back to dir:, audited"
write_settings "inventory_source: \"dir:$work/inventory\""
kill -HUP "$service_pid"
before="$(rounds)"
wait_rounds "$((before + 2))"
check "the round is complete again" "1" "$(last_line | grep -c 'round complete')"
check "dev-ok findings stay open after the switch back (assets left over)" "curl DSA-1" "$(open_of dev-ok)"
check "three reloads audited with the new source" "1" "$(( $(grep -c 'inventory_source' "$work/audit.log") >= 3 ? 1 : 0 ))"
grep inventory_source "$work/audit.log" | cut -c1-400
check "the service still runs" "1" "$(kill -0 "$service_pid" && echo 1)"
check "the reader password never reaches the log" "0" "$(grep -c "$reader_pass" "$work/service.log" || true)"
kill -TERM "$service_pid"
wait "$service_pid" || true
service_pid=""
echo "failures=$failures"
[[ "$failures" -eq 0 ]]
REMOTE
