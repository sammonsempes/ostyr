#!/usr/bin/env bash
# Usage: crates/intel-feeds/tests/migrate-live.sh <lab-state-dir>
# Live check of the start step on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): under the exact grants of the docs the legacy table is copied through
# this start's own staging table and two full rounds run, a leftover staging table is dropped, a purge stays purged, two starts racing on one table never give a `<t>_v2`
# with fewer rows than the legacy table, and a ClickHouse killed mid-copy never leaves a `<t>_v2` that hides a legacy red row. Outputs go under `target/migrate-live.*`.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds --bins --examples
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: migrate-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
read -r _ store_user store_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$client_address" && -n "$store_address" ]] || { echo "client and datastore VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$musl/ostyr-intel" && -x "$musl/examples/intel_read" ]] || { echo "build first, see the header" >&2; exit 2; }
scp "${ssh_options[@]}" "$musl/ostyr-intel" "$musl/examples/intel_read" "$client_user@$client_address:/tmp/" >/dev/null
rows="${ROWS:-30000000}"
client() { ssh "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
store() { ssh "${ssh_options[@]}" "$store_user@$store_address" "$@"; }
scenario() { client "ROWS='$rows' bash /tmp/migrate-live-remote.sh $*"; }

client "cat >/tmp/migrate-live-remote.sh" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work=/tmp/migrate-live-work
mkdir -p "$work"
cd "$work"
umask 077
printf '%s' "$CLICKHOUSE_PASSWORD" >ch.pw
printf '%s' 'loader-pass-T909E' >loader.pw
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; echo x >>failures; fi
}
legacy_ddl="CREATE TABLE ostyr.iocs (tenant String, ioc_type LowCardinality(String), value String, feed String, feed_version String, confidence UInt8, tlp LowCardinality(String), first_seen DateTime('UTC'), last_seen DateTime('UTC'), expires_at DateTime('UTC'), version UInt32, checked UInt8 DEFAULT 0) ENGINE = ReplacingMergeTree(version) ORDER BY (tenant, ioc_type, value) TTL expires_at DELETE"
drop_staging() {
    for leftover in $(ch "SELECT name FROM system.tables WHERE database = 'ostyr' AND startsWith(name, 'iocs_v2_staging')"); do ch "DROP TABLE IF EXISTS ostyr.$leftover SYNC" >/dev/null; done
}
staging_tables() { ch "SELECT count() FROM system.tables WHERE database = 'ostyr' AND startsWith(name, 'iocs_v2_staging')"; }
reset() {
    for leftover in $(ch "SELECT name FROM system.dictionaries WHERE database = 'ostyr'"); do ch "DROP DICTIONARY IF EXISTS ostyr.$leftover" >/dev/null; done
    ch "DROP DICTIONARY IF EXISTS ostyr.ioc_trie" >/dev/null
    ch "DROP TABLE IF EXISTS ostyr.iocs SYNC" >/dev/null
    ch "DROP TABLE IF EXISTS ostyr.iocs_v2 SYNC" >/dev/null
    drop_staging
    ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
    ch "$legacy_ddl" >/dev/null
    ch "INSERT INTO ostyr.iocs VALUES ('tenant-a', 'ipv4', '203.0.113.30', 'pub', 'v1', 90, 'red', now(), now(), now() + 86400, toUInt32(now()), 1), ('tenant-a', 'ipv4', '203.0.113.31', 'tx', 'v1', 90, 'red', now(), now(), now() + 86400, toUInt32(now()), 1)"
}
write_settings() {
    local user="$1" password_file="$2"
    mkdir -p feeds
    printf '203.0.113.30\n203.0.113.6\n' >feeds/pub.txt
    cat >feeds/feeds.yaml <<YAML
feeds:
  - name: pub
    format: crowdsec
    path: pub.txt
    tlp: amber
    ttl_seconds: 100000
clickhouse:
  url: $url
  user: $user
  password_file: $password_file
  ca_file: /etc/ostyr-lab/ca.pem
  database: ostyr
  table: iocs
  dictionary: ioc_trie
  dictionary_user: ostyr_dict
  dictionary_port: 9440
  timeout_ms: 120000
  tenant: tenant-a
YAML
    printf 'feeds_file: %s/feeds/feeds.yaml\naudit_file: %s/audit.jsonl\ninterval_seconds: 60\n' "$work" "$work" >service.yaml
}
one_start() {
    local rounds="${1:-1}" settings="${2:-service.yaml}" log="${3:-run.log}" pid
    : >"$log"
    timeout 300 /tmp/ostyr-intel "$settings" 2>"$log" &
    pid=$!
    for _ in $(seq 1 480); do
        grep -q ERROR "$log" && break
        [[ "$(grep -c -E 'intel round (done|failed)' "$log" || true)" -ge "$rounds" ]] && break
        sleep 0.5
    done
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    grep -E 'ERROR|WARN|intel (service|round)' "$log" | cut -c1-260 || true
}
tlp_published() {
    /tmp/intel_read feeds/feeds.yaml >read.out 2>read.err || true
    grep "\"value\":\"$1\"" read.out | sed -n 's/.*"tlp":"\([a-z_]*\)".*/\1/p' | head -1
}
exists_v2() { ch "EXISTS TABLE ostyr.iocs_v2"; }

case "$1" in
grants)
    rm -f failures
    ch "DROP USER IF EXISTS ostyr_mig" >/dev/null
    ch "CREATE USER ostyr_mig IDENTIFIED WITH sha256_password BY 'loader-pass-T909E'" >/dev/null
    ch "GRANT CREATE DATABASE ON ostyr.* TO ostyr_mig" >/dev/null
    ch "GRANT SELECT, CREATE TABLE, ALTER ADD COLUMN ON ostyr.iocs TO ostyr_mig" >/dev/null
    ch "GRANT SELECT, INSERT, CREATE TABLE, DROP TABLE ON ostyr.iocs_v2_staging_* TO ostyr_mig" >/dev/null
    ch "GRANT SELECT, INSERT, CREATE TABLE ON ostyr.iocs_v2 TO ostyr_mig" >/dev/null
    ch "GRANT CREATE DICTIONARY, DROP DICTIONARY, dictGet ON ostyr.ioc_trie TO ostyr_mig" >/dev/null
    echo "grants: $(ch "SHOW GRANTS FOR ostyr_mig" | tr '\n' ';')"
    echo "=== the loader under the documented grants: a fresh start copies the legacy red rows through staging, then two full rounds run"
    reset
    write_settings ostyr_mig "$work/loader.pw"
    one_start 2
    check "two rounds are done under the documented grants" 2 "$(grep -c 'intel round done' run.log || true)"
    check "no round failed" 0 "$(grep -c 'intel round failed' run.log || true)"
    check "no error line" 0 "$(grep -c 'ERROR' run.log || true)"
    check "v2 exists after the start" 1 "$(exists_v2)"
    check "no staging table is left after the rename" 0 "$(staging_tables)"
    check "the dictionary is loaded" 1 "$(ch "SELECT count() FROM system.dictionaries WHERE database = 'ostyr' AND name = 'ioc_trie'")"
    check "no replace leftover depends on v2" 0 "$(ch "SELECT count() FROM system.dictionaries WHERE database = 'ostyr' AND name != 'ioc_trie'")"
    check "the legacy red row is kept under its reserved name" 1 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE value = '203.0.113.30' AND feed = 'legacy:pub' AND tlp = 'red'")"
    check "the legacy red value is published red" red "$(tlp_published 203.0.113.30)"
    ;;
leftover)
    echo "=== a leftover staging table of another schema is dropped and the copy redone"
    reset
    ch "CREATE TABLE ostyr.iocs_v2_staging_fedcba9876543210 (junk String) ENGINE = MergeTree ORDER BY junk" >/dev/null
    ch "INSERT INTO ostyr.iocs_v2_staging_fedcba9876543210 VALUES ('leftover')" >/dev/null
    write_settings "$CLICKHOUSE_USER" "$work/ch.pw"
    one_start
    check "v2 exists" 1 "$(exists_v2)"
    check "v2 has the real schema" 1 "$(ch "SELECT count() FROM system.columns WHERE database = 'ostyr' AND table = 'iocs_v2' AND name = 'feed'")"
    check "no staging table is left" 0 "$(staging_tables)"
    check "the legacy red value is red" red "$(tlp_published 203.0.113.30)"
    ;;
nodrop)
    echo "=== a loader without DROP TABLE on the staging table: the start stops by name, v2 never appears, the next start with the grant copies"
    reset
    ch "CREATE TABLE ostyr.iocs_v2_staging_fedcba9876543210 (junk String) ENGINE = MergeTree ORDER BY junk" >/dev/null
    ch "REVOKE DROP TABLE ON ostyr.iocs_v2_staging_* FROM ostyr_mig" >/dev/null
    write_settings ostyr_mig "$work/loader.pw"
    one_start
    check "the start stopped on the drop" 1 "$(grep -c 'leftover staging table could not be dropped' run.log || true)"
    check "v2 does not exist" 0 "$(exists_v2)"
    ch "GRANT DROP TABLE ON ostyr.iocs_v2_staging_* TO ostyr_mig" >/dev/null
    one_start
    check "v2 exists once the grant is back" 1 "$(exists_v2)"
    check "the legacy red value is red" red "$(tlp_published 203.0.113.30)"
    ;;
purge)
    echo "=== purge then restart: the purged rows stay purged"
    ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE feed LIKE 'legacy:%' SETTINGS mutations_sync = 2" >/dev/null
    write_settings "$CLICKHOUSE_USER" "$work/ch.pw"
    one_start
    check "no legacy row came back" 0 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE feed LIKE 'legacy:%'")"
    ;;
crash-setup)
    reset
    ch "INSERT INTO ostyr.iocs SELECT 'tenant-a', 'ipv4', concat('x', toString(number)), 'pub', 'v1', 90, 'amber', now(), now(), now() + 86400, toUInt32(number), 1 FROM numbers($ROWS)" >/dev/null
    echo "legacy rows: $(ch 'SELECT count() FROM ostyr.iocs')"
    write_settings "$CLICKHOUSE_USER" "$work/ch.pw"
    ;;
race)
    sed "s#/audit.jsonl#/audit2.jsonl#" service.yaml >service2.yaml
    one_start 1 service.yaml raceA.log >raceA.out &
    first=$!
    if [[ "$2" == during ]]; then
        for _ in $(seq 1 600); do
            [[ "$(ch "SELECT count() FROM system.processes WHERE query LIKE 'INSERT INTO %iocs_v2_staging%' AND query NOT LIKE '%system.processes%'" 2>/dev/null || echo 0)" == 1 ]] && break
            sleep 0.2
        done
    fi
    one_start 1 service2.yaml raceB.log >raceB.out &
    second=$!
    wait "$first" "$second" || true
    echo "start A:"; cat raceA.out
    echo "start B:"; cat raceB.out
    echo "start C (cleans what the others left):"
    one_start
    legacy_live="$(ch "SELECT count() FROM ostyr.iocs FINAL WHERE expires_at > now()")"
    check "v2 exists after the race" 1 "$(exists_v2)"
    check "v2 holds every live legacy row, never fewer" "$legacy_live" "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE feed LIKE 'legacy:%'")"
    check "no staging table is left" 0 "$(staging_tables)"
    ;;
ready)
    ch "SELECT 1" >/dev/null
    ;;
copying)
    ch "SELECT count() FROM system.processes WHERE query LIKE 'INSERT INTO %iocs_v2_staging%' AND query NOT LIKE '%system.processes%'" 2>/dev/null || echo 0
    ;;
start)
    echo "start begun: $(date -u +%FT%T.%6NZ)"
    one_start
    ;;
crash-check)
    echo "v2 exists: $(exists_v2)"
    echo "v2 rows for 203.0.113.30: $(ch "SELECT feed, tlp, checked FROM ostyr.iocs_v2 FINAL WHERE value = '203.0.113.30' FORMAT TSV" | tr '\n' ';')"
    check "v2 exists after the recovery start" 1 "$(exists_v2)"
    check "no staging table is left" 0 "$(staging_tables)"
    check "the legacy red value has one stored row, red" "1 0" "$(ch "SELECT count(), countIf(tlp != 'red') FROM ostyr.iocs_v2 FINAL WHERE value = '203.0.113.30' FORMAT TSV" | tr '\t' ' ')"
    check "every live legacy row was copied" "$ROWS" "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE feed LIKE 'legacy:%' AND value LIKE 'x%'")"
    ;;
cleanup)
    ch "DROP DICTIONARY IF EXISTS ostyr.ioc_trie" >/dev/null || true
    ch "DROP TABLE IF EXISTS ostyr.iocs SYNC" >/dev/null || true
    ch "DROP TABLE IF EXISTS ostyr.iocs_v2 SYNC" >/dev/null || true
    drop_staging || true
    ;;
failures)
    if [[ -f failures ]]; then echo "failures: $(wc -l <failures)"; else echo "failures: 0"; fi
    ;;
esac
REMOTE

scenario grants
scenario leftover
scenario nodrop
scenario purge

scratch="$(mktemp -d "$here/target/migrate-live.XXXXXX")"
race_rows="${RACE_ROWS:-3000000}"
for mode in during together; do
    echo "=== two starts racing on one legacy table ($mode)"
    rows="$race_rows" scenario crash-setup
    rows="$race_rows" scenario race "$mode"
done

echo "=== ClickHouse killed mid-copy (the T909ES c2 crash)"
scenario crash-setup
scenario start >"$scratch/crash-start1.out" &
start_pid=$!
for _ in $(seq 1 600); do
    [[ "$(scenario copying | tail -1)" == "1" ]] && break
    sleep 0.3
done
store "sudo systemctl kill -s KILL --kill-whom=main clickhouse-server"
wait "$start_pid" || true
echo "start 1 (killed mid-copy):"
cat "$scratch/crash-start1.out"
echo "start 2 while ClickHouse is down:"
scenario start || true
store "sudo systemctl start clickhouse-server"
for _ in $(seq 1 120); do
    scenario ready >/dev/null 2>&1 && break
    sleep 2
done
echo "start 3 after ClickHouse is back:"
scenario start
scenario crash-check
scenario cleanup
scenario failures
