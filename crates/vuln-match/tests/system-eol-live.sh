#!/usr/bin/env bash
# Usage: crates/vuln-match/tests/system-eol-live.sh <lab-state-dir>
# Live check of R01AY5 on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl ostyr-vuln, with no feed on disk, judges the systems
# named by package summaries in a scratch ClickHouse database against a table of end dates, and stores its alerts in a scratch PostgreSQL database.
# Then the attacks: a machine that changes its system again and again, a hostile table, 10 000 machines.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: system-eol-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "datastore and client VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-vuln"
[[ -x "$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p vuln-match --bin ostyr-vuln" >&2; exit 2; }

scratch="$(mktemp -d "$here/target/system-eol-live.XXXXXX")"
database="vuln_eol_$$"
chdb="eol_$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists $database" || true; rm -rf "$scratch"' EXIT
(cd "$here" && cargo run -q -p siem-schema --example print_compose_schema) | awk '$0 == ";" {exit} {print}' >"$scratch/events.sql"

target="$client_user@$client_address"
ssh "${ssh_options[@]}" "$target" "rm -rf /tmp/vuln-eol && mkdir /tmp/vuln-eol"
scp "${ssh_options[@]}" "$binary" "$scratch/events.sql" "$target:/tmp/vuln-eol/"
ssh "${ssh_options[@]}" "$target" "DATABASE=$database CHDB=$chdb timeout 1500 bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
service_pid=""
ch_admin() {
    curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -H "X-ClickHouse-User: $CLICKHOUSE_USER" -H "X-ClickHouse-Key: $CLICKHOUSE_PASSWORD" \
        --data-binary "$1" "https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT/?$2"
}
stop_service() {
    if [[ -n "$service_pid" ]]; then
        kill -TERM "$service_pid" 2>/dev/null || true
        wait "$service_pid" || true
        service_pid=""
    fi
}
cleanup() {
    stop_service
    ch_admin "DROP DATABASE IF EXISTS $CHDB" "" >/dev/null 2>&1 || true
    ch_admin "DROP USER IF EXISTS eolrd" "" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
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
ch_admin "$(cat /tmp/vuln-eol/events.sql)" "database=$CHDB"
reader_pass="rd-$$-pass"
ch_admin "CREATE USER eolrd IDENTIFIED WITH sha256_password BY '$reader_pass'" ""
ch_admin "GRANT SELECT ON $CHDB.events TO eolrd" ""
ch_admin "GRANT SELECT ON system.settings TO eolrd" ""
printf '%s' "$reader_pass" >"$work/reader.pass"
chmod 600 "$work/reader.pass"
cat >"$work/reader.yaml" <<YAML
url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
user: eolrd
password_file: $work/reader.pass
ca_file: /etc/ostyr-lab/ca.pem
database: $CHDB
YAML
summary() { # tenant agent platform version seconds-ago
    local stamp
    stamp="$(date -u -d "@$(($(date +%s) - $5))" +'%F %T.123')"
    ch_admin "{\"tenant\":\"$1\",\"event.dataset\":\"ostyr.packages.summary\",\"agent.id\":\"$2\",\"@timestamp\":\"$stamp\",\"ostyr.package.run_id\":7,\"ostyr.package.count\":60000,\"ostyr.package.outcome\":\"ok\",\"ostyr.package.truncated\":0,\"host.os.platform\":\"$3\",\"host.os.version\":\"$4\"}" \
        "database=$CHDB&query=INSERT%20INTO%20events%20FORMAT%20JSONEachRow" >/dev/null
}
table() { # end date of Debian 13
    cat >"$work/eol.new" <<YAML
checked: 2026-12-24
entries:
  - product: debian
    cycle: "11"
    end_date: 2026-08-31
    source: https://www.debian.org/releases/
  - product: debian
    cycle: "12"
    end_date: 2028-06-30
    source: https://www.debian.org/releases/
  - product: debian
    cycle: "13"
    end_date: $1
    source: https://www.debian.org/releases/
  - product: ubuntu
    cycle: "22.04"
    end_date: 2026-12-01
    source: https://ubuntu.com/about/release-cycle
YAML
    mv "$work/eol.new" "$work/eol.yaml"
}
settings() { # file, last lines
    cat >"$1" <<YAML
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
    sha256: $(printf '0%.0s' $(seq 1 64))
    allowed_licences: [CC0-1.0]
$2
YAML
}
start() { # settings file, log
    timeout 1200 /tmp/vuln-eol/ostyr-vuln "$1" 2>"$2" &
    service_pid=$!
}
rounds() { grep -c "round done" "$1" || true; }
more_rounds() { # log, how many
    local wanted=$(($(rounds "$1") + $2))
    for _attempt in $(seq 1 900); do
        [[ "$(rounds "$1")" -ge "$wanted" ]] && break
        sleep 0.2
    done
    [[ "$(rounds "$1")" -ge "$wanted" ]] || { echo "FAIL no round in time"; tail -5 "$1"; exit 1; }
}
alerts() { sql "SELECT coalesce(string_agg(host_name || ' ' || severity, ',' ORDER BY created, host_name, severity), 'none') FROM alerts WHERE tenant = 'a' AND rule_id = 'vuln.system_eol'"; }
mkdir -p "$work/inventory"
table 2030-06-30
settings "$work/service.yaml" "eol_file: $work/eol.yaml"

summary a pc-deb11 debian 11 300
summary a pc-deb13 debian 13 300
summary a pc-fedora fedora 43 300
summary b pc-other debian 11 300
echo "--- a real reply of the summaries' columns that the test double imitates"
ch_admin "SELECT \`agent.id\`, \`host.os.platform\`, \`host.os.version\`, \`ostyr.sent_at\` FROM events ORDER BY tenant, \`agent.id\` FORMAT JSONEachRow" "database=$CHDB"

echo "--- first round, no feed on disk"
log="$work/one.log"
start "$work/service.yaml" "$log"
more_rounds "$log" 1
check "the machine past its end is told, the two others are not" "pc-deb11 high" "$(alerts)"
check "the unknown system is counted and its machine named" "1" "$(grep -c 'systems_unknown=1 first="pc-fedora" system_alerts=1 system_alerts_failed=false' "$log" || true)"
check "the system's text is not in the log" "0" "$(grep -ci 'fedora 43\|platform' "$log" || true)"
check "the feeds are really missing" "1" "$(($(grep -c 'a feed is not loaded' "$log") > 0))"
sql "SELECT rule_title || ' | ' || summary::text || ' | ' || event_ids::text FROM alerts WHERE rule_id = 'vuln.system_eol'"
more_rounds "$log" 1
check "a second round tells nothing more" "pc-deb11 high" "$(alerts)"
stop_service
start "$work/service.yaml" "$log.2"
more_rounds "$log.2" 1
check "a restart tells nothing more" "pc-deb11 high" "$(alerts)"
check "nothing is stored for the other tenant" "0" "$(sql "SELECT count(*) FROM alerts WHERE tenant <> 'a' OR host_name = 'pc-other'")"

echo "--- the date of Debian 13 comes nearer, live"
table "$(date -u -d '+45 days' +%F)"
more_rounds "$log.2" 2
check "45 days before: medium" "pc-deb11 high,pc-deb13 medium" "$(alerts)"
table "$(date -u -d 'yesterday' +%F)"
more_rounds "$log.2" 2
check "the day after: high as well" "pc-deb11 high,pc-deb13 medium,pc-deb13 high" "$(alerts)"

echo "--- attack 4: a hostile table while the service runs"
python3 -I -c 'print("checked: 2026-12-24\nentries:\n" + "- " * 32000)' >"$work/eol.yaml"
summary a pc-late debian 11 200
more_rounds "$log.2" 2
check "nested lists: refused, the old table still judges" "1" "$(sql "SELECT count(*) FROM alerts WHERE host_name = 'pc-late'")"
grep 'feed="eol"' "$log.2" | tail -1
python3 -I -c 'print("checked: 2026-12-24\nentries:\n  - " + "[" * 65000)' >"$work/eol.yaml"
more_rounds "$log.2" 2
grep 'feed="eol"' "$log.2" | tail -1
head -c 1048576 /dev/zero | tr '\0' '\n' >"$work/eol.yaml"
more_rounds "$log.2" 2
grep 'feed="eol"' "$log.2" | tail -1
check "one warning a round, no more" "1" "$(($(grep -c 'feed="eol"' "$log.2") <= $(rounds "$log.2")))"
check "the peak memory is small (kB)" "1" "$(($(awk '/VmHWM/ {print $2}' "/proc/$(pgrep -P "$service_pid")/status") < 100000))"
table 2030-06-30

echo "--- attack 1: one machine says 11, 12, 22.04, again and again"
ago=190
for _turn in 1 2 3; do
    for claim in "debian 11" "debian 12" "ubuntu 22.04"; do
        read -r platform version <<<"$claim"
        summary a pc-liar "$platform" "$version" "$ago"
        ago=$((ago - 10))
        more_rounds "$log.2" 2
    done
done
check "nine claims, one alert for each system past its end" "2" "$(sql "SELECT count(*) FROM alerts WHERE host_name = 'pc-liar'")"
stop_service

echo "--- attack 3: 10 000 machines"
ch_admin "INSERT INTO events (tenant, \`event.dataset\`, \`agent.id\`, \`@timestamp\`, \`ostyr.package.run_id\`, \`ostyr.package.count\`, \`ostyr.package.outcome\`, \`host.os.platform\`, \`host.os.version\`) SELECT 'a', 'ostyr.packages.summary', concat('m-', toString(number)), now64(3) - 100, 7, 60000, 'ok', 'debian', '11' FROM numbers(9990)" "database=$CHDB"
settings "$work/without.yaml" ""
stamps() { awk '/round done/ {print $1}' "$1" | head -3 | tr '\n' ' '; }
start "$work/without.yaml" "$log.3"
more_rounds "$log.3" 3
stop_service
start "$work/service.yaml" "$log.4"
more_rounds "$log.4" 3
stop_service
echo "round ends without the check: $(stamps "$log.3")"
echo "round ends with the check:    $(stamps "$log.4")"
grep -h "systems_unknown" "$log.4" | grep -o "systems_unknown.*" | head -3
echo "alerts stored: $(sql "SELECT count(*) FROM alerts WHERE rule_id = 'vuln.system_eol'")"
check "the passwords never reach a log" "0" "$(cat "$log" "$log".* | grep -cF -e "$reader_pass" -e "$POSTGRES_PASSWORD" || true)"
echo "failures=$failures"
[[ "$failures" -eq 0 ]]
REMOTE
