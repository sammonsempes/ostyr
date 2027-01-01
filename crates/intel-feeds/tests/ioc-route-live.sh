#!/usr/bin/env bash
# Usage: crates/intel-feeds/tests/ioc-route-live.sh <lab-state-dir>
# Live check of T1155 on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): `GET /intel/iocs` served by the intel_iocs example against ClickHouse,
# paged for tenant a and tenant b, compared with an independent query, then the query plan for a new and a 250 000-row tenant, then ClickHouse stopped.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds --example intel_iocs
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: ioc-route-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
read -r _ store_user store_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$client_address" && -n "$store_address" ]] || { echo "a client and a datastore VM are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$musl/examples/intel_iocs" ]] || { echo "build first, see the header" >&2; exit 2; }
binary="/tmp/intel_iocs-$$"
scp "${ssh_options[@]}" "$musl/examples/intel_iocs" "$client_user@$client_address:$binary" >/dev/null

remote_failures=0
ssh "${ssh_options[@]}" "$client_user@$client_address" "BIN=$binary bash -s" <<'REMOTE' || remote_failures=$?
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
umask 077
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

reader_password="rd-$RANDOM-$RANDOM-pw"
printf '%s' "$reader_password" >reader.pw
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.iocs_v2" >/dev/null
ch "CREATE TABLE ostyr.iocs_v2 (tenant String, ioc_type LowCardinality(String), value String, feed String, feed_version String, confidence UInt8, tlp LowCardinality(String), first_seen DateTime('UTC'), last_seen DateTime('UTC'), expires_at DateTime('UTC'), version UInt32, checked UInt8 DEFAULT 0) ENGINE = ReplacingMergeTree(version) ORDER BY (tenant, ioc_type, value, feed) TTL expires_at DELETE" >/dev/null
ch "DROP USER IF EXISTS ioc_reader" >/dev/null
ch "CREATE USER ioc_reader IDENTIFIED WITH sha256_password BY '$reader_password'" >/dev/null
ch "GRANT SELECT ON ostyr.iocs_v2 TO ioc_reader" >/dev/null

row() {
    printf "('%s', '%s', %s, '%s', 'v', %s, '%s', now(), now(), now() + %s, toUInt32(now()), %s)" "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8"
}
rows=(
    "$(row a domain "'d1.example'" f1 90 amber 86400 1)"
    "$(row a domain "'d1.example'" f2 95 red 86400 1)"
    "$(row a domain "'d2.example'" f1 90 green 86400 1)"
    "$(row a domain "'d3.example'" f1 90 clear 86400 1)"
    "$(row a domain "'d4.example'" f1 90 amber_strict 86400 1)"
    "$(row a domain "'d5.example'" f1 90 amber 86400 1)"
    "$(row a domain "'unchecked.example'" f1 90 amber 86400 0)"
    "$(row a domain "'expired.example'" f1 90 amber -100 1)"
    "$(row a domain "'com'" f1 90 amber 86400 1)"
    "$(row a domain "'A.Example'" f1 90 amber 86400 1)"
    "$(row a domain "unhex('FFFE')" f1 90 amber 86400 1)"
    "$(row a domain "'weird.example'" 'bad name' 90 amber 86400 1)"
    "$(row a ipv4 "'203.0.113.5'" f1 90 amber 86400 1)"
    "$(row a url "'http://h.example/a'" f1 90 purple 86400 1)"
    "$(row a url "'http://h.example/b'" legacy:old 90 amber 86400 1)"
    "$(row b domain "'b-only.example'" f1 90 amber 86400 1)"
    "$(row b domain "'d1.example'" f1 90 green 86400 1)"
)
ch "INSERT INTO ostyr.iocs_v2 VALUES $(IFS=,; echo "${rows[*]}")" >/dev/null

port=$((20000 + RANDOM % 20000))
serve() {
    timeout 240 "$BIN" "127.0.0.1:$1" "$2" "$url" ioc_reader "$work/reader.pw" /etc/ostyr-lab/ca.pem ostyr iocs >"$work/serve-$2.log" 2>&1 &
    sleep 1
}
api() { curl -sS -o body.json -w '%{http_code}' "http://127.0.0.1:$1$2"; }
jq_values() { jq -r '.items[].value' body.json | sort | tr '\n' ' ' | sed 's/ $//'; }
walk() {
    local base="$1" size="$2" cursor="" collected="" pages=0 status
    while [[ $pages -lt 30 ]]; do
        pages=$((pages + 1))
        status=$(api "$base" "/intel/iocs?limit=$size${cursor:+&cursor=$cursor}")
        [[ "$status" == 200 ]] || { echo "status $status"; return 1; }
        collected="$collected $(jq -r '.items[].value' body.json | tr '\n' ' ')"
        cursor=$(jq -r '.next_cursor // empty' body.json)
        [[ -n "$cursor" ]] || break
    done
    echo "$collected" | tr ' ' '\n' | grep -v '^$' | sort | tr '\n' ' ' | sed 's/ $//'
}

serve "$port" a
expected_a="203.0.113.5 d1.example d2.example d3.example d4.example d5.example http://h.example/a http://h.example/b weird.example"
for size in 1 2 3 500; do
    check "tenant a, limit $size: every live checked value once" "$expected_a" "$(walk "$port" "$size")"
done
echo "=== page 1 and page 2 as tenant a (limit 3)"
api "$port" "/intel/iocs?limit=3" >/dev/null
jq -c '{values: [.items[].value], tlp: [.items[].tlp], next: (.next_cursor != null), skipped}' body.json
cursor=$(jq -r '.next_cursor' body.json)
api "$port" "/intel/iocs?limit=3&cursor=$cursor" >/dev/null
jq -c '{values: [.items[].value], tlp: [.items[].tlp], next: (.next_cursor != null), skipped}' body.json
check "tenant b rows never appear for tenant a" 0 "$(api "$port" "/intel/iocs?limit=500" >/dev/null; grep -c 'b-only' body.json || true)"
api "$port" "/intel/iocs?limit=500" >/dev/null
check "d1.example keeps the red of its other feed" red "$(jq -r '.items[] | select(.value == "d1.example") | .tlp' body.json)"
check "the winner feed of d1.example is the red row's" f2 "$(jq -r '.items[] | select(.value == "d1.example") | .feed' body.json)"
check "d4.example is amber_strict" amber_strict "$(jq -r '.items[] | select(.value == "d4.example") | .tlp' body.json)"
check "an unknown stored tlp is served as red" red "$(jq -r '.items[] | select(.value == "http://h.example/a") | .tlp' body.json)"
check "a non grammar feed is withheld and counted" "null 1" "$(jq -r '(.items[] | select(.value == "weird.example") | .feed | tostring) + " " + (.skipped.unnamed_feed | tostring)' body.json)"
check "the legacy feed is served" legacy:old "$(jq -r '.items[] | select(.value == "http://h.example/b") | .feed' body.json)"
check "skipped counts: not_utf8 1, too_broad 1, not_canonical 1" "1 1 1" "$(jq -r '[.skipped.not_utf8, .skipped.too_broad, .skipped.not_canonical] | map(tostring) | join(" ")' body.json)"
check "kind=url" "http://h.example/a http://h.example/b" "$(api "$port" "/intel/iocs?kind=url" >/dev/null; jq_values)"
check "a tenant query key is refused" 400 "$(api "$port" "/intel/iocs?tenant=b")"
check "a repeated key is refused" 400 "$(api "$port" "/intel/iocs?limit=1&limit=2")"
check "a shell cursor is refused" 400 "$(api "$port" "/intel/iocs?cursor=%3Bid")"
check "a limit of 501 is refused" 400 "$(api "$port" "/intel/iocs?limit=501")"
independent=$(ch "SELECT count() FROM (SELECT ioc_type, value FROM ostyr.iocs_v2 FINAL WHERE tenant = 'a' AND expires_at > now() AND length(value) <= 2048 GROUP BY ioc_type, value HAVING max(checked) = 1)")
api "$port" "/intel/iocs?limit=500" >/dev/null
check "served plus skipped equals an independent clickhouse count" "$independent" "$(jq -r '(.items | length) + .skipped.not_utf8 + .skipped.too_broad + .skipped.not_canonical' body.json)"

echo "=== tenant b through its own driver"
serve "$((port + 1))" b
check "tenant b serves only its own values" "b-only.example d1.example" "$(walk "$((port + 1))" 500)"
api "$((port + 1))" "/intel/iocs?limit=500" >/dev/null
check "tenant b d1.example is green, not a's red" green "$(jq -r '.items[] | select(.value == "d1.example") | .tlp' body.json)"
serve "$((port + 2))" nobody
check "a tenant with no rows serves an empty page" 0 "$(api "$((port + 2))" "/intel/iocs" >/dev/null; jq '.items | length' body.json)"

echo "=== the plan for a new tenant and a 250 000-row tenant"
ch "INSERT INTO ostyr.iocs_v2 SELECT 'big', 'domain', concat('h', toString(number), '.example'), 'f1', 'v', 90, 'amber', now(), now(), now() + 86400, toUInt32(now()), 1 FROM numbers(250000)" >/dev/null
for tenant in newcomer big; do
    echo "--- EXPLAIN indexes = 1 for tenant $tenant"
    ch "EXPLAIN indexes = 1 SELECT s.ioc_type, s.value FROM ostyr.iocs_v2 AS s FINAL WHERE s.tenant = '$tenant' AND s.ioc_type IN ('domain') AND s.expires_at > now() AND length(s.value) <= 2048 AND (s.ioc_type, s.value) > ('domain', unhex('')) GROUP BY s.ioc_type, s.value HAVING max(s.checked) = 1 ORDER BY s.ioc_type, s.value LIMIT 101" | grep -E "PrimaryKey|Keys|tenant|Condition|Parts|Granules" | head -12
done
serve "$((port + 3))" big
started=$(date +%s)
check "the big tenant's first page answers" 200 "$(api "$((port + 3))" "/intel/iocs?limit=500")"
echo "big tenant first page seconds: $(( $(date +%s) - started )), rows $(jq '.items | length' body.json)"
big_cursor=$(jq -r '.next_cursor' body.json)
check "the big tenant's second page answers" 200 "$(api "$((port + 3))" "/intel/iocs?limit=500&cursor=$big_cursor")"

echo "=== concurrency: 24 parallel reads of the big tenant against 8 permits"
for i in $(seq 1 24); do
    (curl -sS -o "par-$i.json" -w '%{http_code}\n' "http://127.0.0.1:$((port + 3))/intel/iocs?limit=500" >"par-$i.status") &
done
wait
ok=$(cat par-*.status | grep -c '^200$' || true)
busy=$(cat par-*.status | grep -c '^503$' || true)
check "every parallel read is a 200 or a fixed 503" 24 "$((ok + busy))"
check "some parallel read was refused as busy" 1 "$([[ $busy -ge 1 ]] && echo 1 || echo 0)"
check "the refused body is the fixed intel_busy" 1 "$(grep -l intel_busy par-*.json | head -1 | wc -l)"
check "some parallel read was served" 1 "$([[ $ok -ge 1 ]] && echo 1 || echo 0)"
echo "parallel: $ok served, $busy busy"
echo "failures: $failures"
exit "$failures"
REMOTE

echo "=== clickhouse stopped"
store="$store_user@$store_address"
ssh "${ssh_options[@]}" "$store" "sudo systemctl stop clickhouse-server"
ssh "${ssh_options[@]}" "$store" "sudo systemctl is-active clickhouse-server || true"
ssh "${ssh_options[@]}" "$client_user@$client_address" "BIN=$binary bash -s" <<'DOWN' || true
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf 'x' >"$work/reader.pw"
chmod 600 "$work/reader.pw"
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
down_port=$((20000 + RANDOM % 20000))
timeout 60 "$BIN" 127.0.0.1:$down_port a "$url" ioc_reader "$work/reader.pw" /etc/ostyr-lab/ca.pem ostyr iocs >"$work/serve.log" 2>&1 &
sleep 1
status=$(curl -sS -o "$work/body.json" -w '%{http_code}' "http://127.0.0.1:$down_port/intel/iocs")
echo "status with clickhouse stopped: $status"
cat "$work/body.json"; echo
if [[ "$status" == 503 ]] && grep -q intel_unavailable "$work/body.json" && ! grep -qi 'clickhouse\|connection\|refused\|datastore' "$work/body.json"; then echo "PASS fixed 503 intel_unavailable"; else echo "FAIL the clickhouse-stopped answer"; fi
wait
DOWN
ssh "${ssh_options[@]}" "$store" "sudo systemctl start clickhouse-server"
ssh "${ssh_options[@]}" "$store" "sudo systemctl is-active clickhouse-server"
exit "$remote_failures"
