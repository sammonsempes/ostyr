#!/usr/bin/env bash
# Usage: crates/intel-feeds/tests/retro-values-live.sh <lab-state-dir>
# Live check of retro::statements_for on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): one IOC of each IP form is loaded by one ostyr-intel round,
# the retro_run example runs with values=..., and the hex round trip is read back with clickhouse over HTTP.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: retro-values-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
target="$here/target/x86_64-unknown-linux-musl/release"
scp "${ssh_options[@]}" "$target/ostyr-intel" "$client_user@$client_address:/tmp/ostyr-intel" >/dev/null
scp "${ssh_options[@]}" "$target/examples/retro_run" "$client_user@$client_address:/tmp/retro_run" >/dev/null
scp "${ssh_options[@]}" "$target/examples/retro_url" "$client_user@$client_address:/tmp/retro_url" >/dev/null

ssh "${ssh_options[@]}" "$client_user@$client_address" bash -s <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
umask 077
printf '%s' "$CLICKHOUSE_PASSWORD" >ch.pw
printf '%s' 'reader-password-lab' >reader.pw
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
clickhouse_block() {
    cat <<YAML
  url: $url
  user: $1
  password_file: $work/$2
  ca_file: /etc/ostyr-lab/ca.pem
  database: ostyr
  table: iocs
  dictionary: ioc_trie
  dictionary_user: ostyr_dict
  dictionary_port: 9440
  tenant: tenant-a
YAML
}

echo "--- setup: reader user, events, IOCs of every IP form"
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "CREATE USER IF NOT EXISTS retro_reader IDENTIFIED BY 'reader-password-lab'" >/dev/null
ch "GRANT SELECT ON ostyr.events TO retro_reader" >/dev/null
ch "GRANT SELECT ON ostyr.iocs_v2 TO retro_reader" >/dev/null
ch "GRANT dictGet ON ostyr.ioc_trie TO retro_reader" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events" >/dev/null
ch "CREATE TABLE ostyr.events (tenant String, \`@timestamp\` DateTime('UTC'), \`source.ip\` String, \`destination.ip\` String, \`host.name\` String, \`event.dataset\` LowCardinality(String) MATERIALIZED if(startsWith(\`host.name\`, 'syslog-'), 'syslog.auth', '')) ENGINE = MergeTree ORDER BY (tenant, \`@timestamp\`)" >/dev/null
ch "INSERT INTO ostyr.events VALUES
 ('tenant-a', now() - 60, '192.0.2.1', '10.0.0.1', 'v4-host'),
 ('tenant-a', now() - 60, '10.0.0.2', '2001:db8::1', 'v6-host'),
 ('tenant-a', now() - 60, '198.51.100.7', '10.0.0.3', 'v4net-host'),
 ('tenant-a', now() - 60, '2001:db8:1::5', '10.0.0.3', 'v6net-host'),
 ('tenant-a', now() - 60, '192.0.2.1', '10.0.0.1', 'syslog-shared'),
 ('tenant-a', now() - 60, '192.0.2.7', '10.0.0.1', 'syslog-alone'),
 ('tenant-b', now() - 60, '192.0.2.1', '10.0.0.1', 'tenant-b-host')" >/dev/null
printf 'value\n192.0.2.1\n192.0.2.7\n2001:db8::1\n198.51.100.0/24\n2001:db8:1::/48\n' >ips.csv
{
    printf 'feeds:\n  - name: lab\n    format: csv\n    path: %s/ips.csv\n    tlp: amber\n    ttl_seconds: 4000000000\n    mapping:\n      value: value\nclickhouse:\n' "$work"
    clickhouse_block "$CLICKHOUSE_USER" ch.pw
} >feeds.yaml
printf 'feeds_file: %s/feeds.yaml\naudit_file: %s/audit.jsonl\ninterval_seconds: 60\n' "$work" "$work" >service.yaml
timeout 300 /tmp/ostyr-intel service.yaml 2>run.log &
pid=$!
for _ in $(seq 1 120); do grep -q 'intel round' run.log && break; sleep 1; done
kill -TERM "$pid"
wait "$pid"
grep 'intel round' run.log | cut -c1-300
sleep 3
echo "dictionary status: $(ch "SELECT status FROM system.dictionaries WHERE name = 'ioc_trie'")"
echo "stored indicators (hex round trip read-back):"
ch "SELECT value, hex(value), lower(hex(value)) FROM ostyr.iocs_v2 FINAL ORDER BY value FORMAT TSV"

{
    printf 'feeds: []\nclickhouse:\n'
    clickhouse_block retro_reader reader.pw
} >reader.yaml
start="$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)"
end="$(date -u -d '+1 minute' +%Y-%m-%dT%H:%M:%SZ)"
run_values() { /tmp/retro_run reader.yaml ostyr events "$start" "$end" "values=$1"; }
hosts_of() { grep '"host"' | sed 's/.*"host": "\([^"]*\)".*/\1/' | sort | tr '\n' ' '; }

echo "--- one value of each IP form, then all four, then hostile values"
check "ipv4" "v4-host " "$(run_values 192.0.2.1 | hosts_of)"
check "ipv6" "v6-host " "$(run_values 2001:db8::1 | hosts_of)"
check "ipv4 cidr" "v4net-host " "$(run_values 198.51.100.0/24 | hosts_of)"
check "ipv6 cidr" "v6net-host " "$(run_values 2001:db8:1::/48 | hosts_of)"
check "all four" "v4-host v4net-host v6-host v6net-host " "$(run_values 192.0.2.1,2001:db8::1,198.51.100.0/24,2001:db8:1::/48 | hosts_of)"
check "mapped form canonicalised" "v4-host " "$(run_values ::ffff:192.0.2.1 | hosts_of)"
check "a value not in the dictionary matches nothing" "" "$(run_values 192.0.2.99 | hosts_of)"
check "a listed address that only a syslog line claims matches nothing" "" "$(run_values 192.0.2.7 | hosts_of)"
check "no tenant-b row" "0" "$(run_values 192.0.2.1,2001:db8::1 | grep -c 'tenant-b' || true)"
out="$(run_values "a'b,x\\y,],},192.0.2.1,$(printf '1%.0s' $(seq 1 44)),10.0.0.0/4")"
echo "$out" | head -1
check "hostile values refused alone, the good one runs" "v4-host " "$(echo "$out" | hosts_of)"
check "hostile values are named by index and reason" "6" "$(echo "$out" | head -1 | grep -o 'reason: [A-Za-z]*' | wc -l)"
echo "--- reader-side order (foreign DESC, indicator, first_time, ...)"
run_values 192.0.2.1,2001:db8::1,198.51.100.0/24,2001:db8:1::/48 | grep '"indicator"' | sed 's/^ *//'
echo "--- request size (T958A c2): the checked URL builder, never a panic"
worst='ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120'
list_of() { local count=$1 out="" i; for ((i = 0; i < count; i++)); do out+="${out:+,}$worst"; done; printf '%s' "$out"; }
out500="$(run_values "$(list_of 500)" 2>&1)"; code500=$?
echo "$out500" | grep -c '"groups"' | sed 's/^/500 values, result objects: /'
check "500 worst-case values run" "0" "$code500"
set +e
out501="$(run_values "$(list_of 501)" 2>&1)"; code501=$?
set -e
echo "501 values: $out501" | cut -c1-200
check "501 values are TooManyValues before any query" "1" "$(echo "$out501" | grep -c 'TooManyValues')"
for count in 700 1000; do
    set +e
    outbypass="$(/tmp/retro_url reader.yaml "$count" 2>&1)"; codebypass=$?
    set -e
    echo "$outbypass" | cut -c1-200
    check "$count values through the count bypass: exit 0" "0" "$codebypass"
    check "$count values through the count bypass: UrlTooLong" "1" "$(echo "$outbypass" | grep -c 'UrlTooLong')"
    check "$count values through the count bypass: no panic" "0" "$(echo "$outbypass" | grep -c 'panicked')"
done
echo "failures: $failures"
exit "$failures"
REMOTE
