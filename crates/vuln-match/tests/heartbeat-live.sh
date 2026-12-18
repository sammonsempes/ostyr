#!/usr/bin/env bash
# Usage: crates/vuln-match/tests/heartbeat-live.sh <lab-state-dir>
# Live proof of the ostyr-vuln heartbeat (T1196) on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl ostyr-vuln and the real
# ostyr-healthcheck run on the client VM against a scratch PostgreSQL database and a scratch ClickHouse database; a stale file is removed at start, a
# REVOKE on the events table and a blocked PostgreSQL port each make the file stale (a GRANT and the port back make it fresh), a statement held on a table
# lock keeps it stale, and hostile objects planted at the heartbeat path or a path inside the secret directory never reach a secret.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: heartbeat-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "datastore and client VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-vuln"
health="$here/target/x86_64-unknown-linux-musl/release/ostyr-healthcheck"
(cd "$here" && cargo build -q --release --target x86_64-unknown-linux-musl -p vuln-match --bin ostyr-vuln -p healthcheck --bin ostyr-healthcheck)
[[ -x "$binary" && -x "$health" ]] || { echo "ostyr-vuln and ostyr-healthcheck were not built for x86_64-unknown-linux-musl" >&2; exit 2; }

scratch="$(mktemp -d "$here/target/heartbeat-live.XXXXXX")"
database="vuln_hb_$$"
chdb="hb_$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists --force $database" || true; rm -rf "$scratch"' EXIT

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
ssh "${ssh_options[@]}" "$target" "rm -rf /tmp/vuln-hb && mkdir /tmp/vuln-hb"
scp "${ssh_options[@]}" "$binary" "$target:/tmp/ostyr-vuln"
scp "${ssh_options[@]}" "$health" "$target:/tmp/ostyr-healthcheck"
scp "${ssh_options[@]}" "$scratch/events.sql" "$scratch/osv.zip" "$scratch/kev.json" "$scratch/epss.csv" "$scratch/osv.sha256" "$target:/tmp/vuln-hb/"
ssh "${ssh_options[@]}" "$target" "DATABASE=$database CHDB=$chdb bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
hb_dir=/run/ostyr-vuln-hb
hb="$hb_dir/beat"
max_age=40
service_pid=""
ch_admin() {
    curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -H "X-ClickHouse-User: $CLICKHOUSE_USER" -H "X-ClickHouse-Key: $CLICKHOUSE_PASSWORD" \
        --data-binary "$1" "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/?$2"
}
cleanup() {
    [[ -n "$service_pid" ]] && kill "$service_pid" 2>/dev/null || true
    sudo iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP 2>/dev/null || true
    ch_admin "DROP DATABASE IF EXISTS $CHDB" "" >/dev/null 2>&1 || true
    ch_admin "DROP USER IF EXISTS hbrd" "" >/dev/null 2>&1 || true
    sudo rm -rf "$hb_dir" "$work"
}
trap cleanup EXIT
sudo install -d -o "$(id -un)" -m 700 "$hb_dir"
mkdir -p "$work/inventory"
umask 077
printf '%s' "$POSTGRES_PASSWORD" >"$work/password"
cat >"$work/pg.yaml" <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $work/password
ca_file: /etc/ostyr-lab/ca.pem
connect_timeout_secs: 5
YAML
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" -c "$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
same_as_password() { [[ "$(cat "$1")" == "$POSTGRES_PASSWORD" ]] && echo intact || echo changed; }
fresh() { /tmp/ostyr-healthcheck file-age "$hb" "$max_age" >/dev/null 2>&1 && echo fresh || echo stale; }
wait_state() {
    local want="$1" attempt
    for attempt in $(seq 1 60); do
        [[ "$(fresh)" == "$want" ]] && { echo "$want"; return 0; }
        sleep 3
    done
    echo "never $want"
}
start() { /tmp/ostyr-vuln "$work/service.yaml" 2>"$work/service.log" & service_pid=$!; }
stop() { kill -TERM "$service_pid"; wait "$service_pid" && echo "  exit 0" || echo "  exit $?"; service_pid=""; }
wait_log() {
    local pattern="$1" attempt
    for attempt in $(seq 1 120); do grep -q "$pattern" "$work/service.log" && return 0; sleep 1; done
    echo "FAIL: never saw [$pattern]"; tail -n 20 "$work/service.log"; exit 1
}

ch_admin "CREATE DATABASE $CHDB" ""
ch_admin "$(cat /tmp/vuln-hb/events.sql)" "database=$CHDB"
reader_pass="rd-$$-pass"
ch_admin "CREATE USER hbrd IDENTIFIED WITH sha256_password BY '$reader_pass'" ""
ch_admin "GRANT SELECT ON $CHDB.events TO hbrd" ""
ch_admin "GRANT SELECT ON system.settings TO hbrd" ""
ch_admin "CREATE ROW POLICY hb_a ON $CHDB.events FOR SELECT USING tenant = 'a' TO hbrd" ""
printf '%s' "$reader_pass" >"$work/reader.pass"
cat >"$work/reader.yaml" <<YAML
url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
user: hbrd
password_file: $work/reader.pass
ca_file: /etc/ostyr-lab/ca.pem
database: $CHDB
YAML
ts=$(date -u -d "@$(( $(date +%s) - 300 ))" +'%F %T.123')
{
    printf '{"tenant":"a","event.dataset":"ostyr.packages.summary","agent.id":"dev-ok","@timestamp":"%s","ostyr.package.run_id":7,"ostyr.package.count":1,"ostyr.package.outcome":"ok","ostyr.package.truncated":0,"host.os.platform":"debian","host.os.version":"12"}\n' "$ts"
    printf '{"tenant":"a","event.dataset":"ostyr.packages","agent.id":"dev-ok","@timestamp":"%s","ostyr.package.run_id":7,"package.name":"curl","package.architecture":"amd64","package.version":"7.88.1-10","ostyr.package.source_name":"curl","ostyr.package.source_version":"7.88.1-10"}\n' "$ts"
} >"$work/rows.jsonl"
ch_admin "$(cat "$work/rows.jsonl")" "database=$CHDB&query=INSERT%20INTO%20events%20FORMAT%20JSONEachRow" >/dev/null

cp /tmp/vuln-hb/osv.zip /tmp/vuln-hb/kev.json /tmp/vuln-hb/epss.csv "$work/"
write_settings() {
    cat >"$work/service.yaml" <<YAML
tenant: a
pg_settings: $work/pg.yaml
audit_file: $work/audit.log
inventory_dir: $work/inventory
inventory_source: "clickhouse:$work/reader.yaml"
kev_file: $work/kev.json
epss_file: $work/epss.csv
round_seconds: 10
$1
feeds:
  - osv_archive: $work/osv.zip
    sha256: $(cat /tmp/vuln-hb/osv.sha256)
    prefix_licences:
      "DSA-": CC0-1.0
    allowed_licences: [CC0-1.0]
YAML
}

echo "--- A: a stale file is removed at start, nothing is written while the store cannot be reached"
write_settings "heartbeat_file: $hb"
: >"$hb"
touch -d '2 hours ago' "$hb"
sudo iptables -I OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
start
wait "$service_pid" || true
service_pid=""
check "the stale file is gone and nothing replaced it" "absent" "$([[ -e "$hb" ]] && echo present || echo absent)"
check "health is stale with no file" "stale" "$(fresh)"
sudo iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP

echo "--- B: healthy once a round completes"
start
wait_log "round done"
sleep 2
check "fresh after the first healthy round" "fresh" "$(fresh)"
check "still fresh 25 s later" "fresh" "$(sleep 25; fresh)"
check "the file is empty and private" "0 600" "$(stat -c '%s %a' "$hb")"

echo "--- C: ClickHouse REVOKE makes the file stale, GRANT makes it fresh"
ch_admin "REVOKE SELECT ON $CHDB.events FROM hbrd" ""
check "stale after the REVOKE" "stale" "$(wait_state stale)"
check "log names the class once" "1" "$(grep -c -E 'class="?inventory_unreadable' "$work/service.log")"
ch_admin "GRANT SELECT ON $CHDB.events TO hbrd" ""
check "fresh after the GRANT" "fresh" "$(wait_state fresh)"
check "resumed twice (first healthy round, then after the GRANT)" "2" "$(grep -c 'heartbeat resumed' "$work/service.log")"

echo "--- D: PostgreSQL down makes the file stale, back makes it fresh"
sudo iptables -I OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
check "stale with the store port dropped" "stale" "$(wait_state stale)"
check "log names store_unreachable once" "1" "$(grep -c -E 'class="?store_unreachable' "$work/service.log")"
sudo iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j DROP
check "fresh with the port back" "fresh" "$(wait_state fresh)"

echo "--- E: a statement held on a table lock keeps the file stale"
timeout 100 psql -X -q -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" <<'SQL' &
BEGIN;
LOCK TABLE vuln_findings IN ACCESS EXCLUSIVE MODE;
SELECT pg_sleep(90);
COMMIT;
SQL
locker=$!
sleep $((max_age + 25))
check "statements waiting behind the lock" "1" "$(( $(sql "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'") > 0 ? 1 : 0 ))"
check "stale while the scan is held" "stale" "$(fresh)"
wait "$locker" || true
check "fresh again after the lock is released" "fresh" "$(wait_state fresh)"
check "the passwords never reach the log" "0" "$(grep -c -e "$reader_pass" -e "$POSTGRES_PASSWORD" "$work/service.log" || true)"
grep -E 'heartbeat (paused|resumed)' "$work/service.log" | sed 's/^[^ ]* //'
stop

echo "--- F: hostile objects at the heartbeat path at start never reach a secret"
secret="$work/password"
rm -f "$hb"
ln -s "$secret" "$hb"
start
wait_log "round done"
check "the planted symlink is removed and the secret is intact" "1 intact" "$([[ -L "$hb" ]] && echo 0 || echo 1) $(same_as_password "$secret")"
stop
rm -f "$hb"
mkfifo -m 600 "$hb"
start
wait_log "round done"
check "the planted FIFO is removed" "1" "$([[ -p "$hb" ]] && echo 0 || echo 1)"
stop
rm -f "$hb"
secret="$hb_dir/secret"
printf %s "$POSTGRES_PASSWORD" >"$secret"
ln "$secret" "$hb"
if /tmp/ostyr-vuln "$work/service.yaml" 2>"$work/hl.log"; then echo "FAIL: started on a hard link"; failures=$((failures + 1)); fi
check "a hard link to a secret is refused at start" "1" "$(grep -c 'heartbeat' "$work/hl.log")"
check "the secret is intact" "intact" "$(same_as_password "$secret")"
rm -f "$hb"
write_settings "heartbeat_file: $work/beat-inside-secret-dir"
if /tmp/ostyr-vuln "$work/service.yaml" 2>"$work/in.log"; then echo "FAIL: started inside the secret directory"; failures=$((failures + 1)); fi
check "a path below the secret directory is refused" "1" "$(grep -c 'inside a directory of the secrets' "$work/in.log")"
write_settings "heartbeat_file: relative-beat"
if /tmp/ostyr-vuln "$work/service.yaml" 2>"$work/rel.log"; then echo "FAIL: started on a relative path"; failures=$((failures + 1)); fi
check "a relative path is refused" "1" "$(grep -c 'must be an absolute path' "$work/rel.log")"
echo "failures=$failures"
[[ "$failures" -eq 0 ]]
REMOTE
