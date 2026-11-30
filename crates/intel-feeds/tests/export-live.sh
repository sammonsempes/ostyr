#!/usr/bin/env bash
# Usage: crates/intel-feeds/tests/export-live.sh <lab-state-dir>
# Live check of T957A on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the export page statement against ClickHouse, walked by the intel_export example
# at several page sizes, with the rank rule, the ceiling, the keyset, added_after, hand-made hostile rows and hostile reader profiles.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds --examples
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: export-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$musl/examples/intel_export" ]] || { echo "build first, see the header" >&2; exit 2; }
scp "${ssh_options[@]}" "$musl/examples/intel_export" "$client_user@$client_address:/tmp/" >/dev/null

ssh "${ssh_options[@]}" "$client_user@$client_address" "bash -s" <<'REMOTE'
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
ch "ALTER TABLE ostyr.iocs_v2 REMOVE TTL" >/dev/null
for name in export_reader export_limit export_filter export_block export_exception; do ch "DROP USER IF EXISTS $name" >/dev/null; done
ch "CREATE USER export_reader IDENTIFIED WITH sha256_password BY '$reader_password'" >/dev/null
ch "GRANT SELECT ON ostyr.iocs_v2 TO export_reader" >/dev/null
ch "CREATE USER export_limit IDENTIFIED WITH sha256_password BY '$reader_password' SETTINGS limit = 2, offset = 1" >/dev/null
ch "CREATE USER export_filter IDENTIFIED WITH sha256_password BY '$reader_password' SETTINGS additional_result_filter = '1 = 0', filter = '1 = 0'" >/dev/null
ch "CREATE USER export_block IDENTIFIED WITH sha256_password BY '$reader_password' SETTINGS max_block_size = 2, max_result_bytes = 300, http_write_exception_in_output_format = 1" >/dev/null
ch "CREATE USER export_exception IDENTIFIED WITH sha256_password BY '$reader_password' SETTINGS http_write_exception_in_output_format = 1" >/dev/null
for name in export_limit export_filter export_block export_exception; do ch "GRANT SELECT ON ostyr.iocs_v2 TO $name" >/dev/null; done

row() {
    printf "('%s', '%s', %s, '%s', 'v', %s, '%s', now(), now(), now() + %s, toUInt32(now()) - %s, %s)" "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9"
}
rows=(
    "$(row a domain "'ok1.example'" f1 90 amber 86400 1000 1)"
    "$(row a domain "'ok2.example'" f1 90 green 86400 900 1)"
    "$(row a domain "'ok3.example'" f1 90 clear 86400 800 1)"
    "$(row a domain "'mix.example'" f1 90 amber 86400 700 1)"
    "$(row a domain "'mix.example'" f2 90 red 86400 600 1)"
    "$(row a domain "'unchecked.example'" f1 90 amber 86400 500 1)"
    "$(row a domain "'unchecked.example'" f2 90 red 86400 400 0)"
    "$(row a domain "'onlyunchecked.example'" f1 90 amber 86400 300 0)"
    "$(row a domain "'lapsed.example'" f1 90 amber 86400 200 1)"
    "$(row a domain "'lapsed.example'" f2 90 red -100 100 1)"
    "$(row a domain "'newer.example'" f1 90 red 86400 150 1)"
    "$(row a domain "'newer.example'" f2 90 amber 86400 60 1)"
    "$(row a domain "'expiredonly.example'" f1 90 amber -100 50 1)"
    "$(row a domain "'purple.example'" f1 90 purple 86400 40 1)"
    "$(row a domain "'Red.example'" f1 90 ' red' 86400 30 1)"
    "$(row a domain "'lowconf.example'" f1 10 amber 86400 20 1)"
    "$(row a domain "'com'" f1 90 amber 86400 10 1)"
    "$(row a domain "'A.Example'" f1 90 amber 86400 9 1)"
    "$(row a domain "unhex('FFFE')" f1 90 amber 86400 8 1)"
    "$(row a url "'foo://h/a\tb'" f1 90 amber 86400 7 1)"
    "$(row a url "'http://h/a\\\\b'" f1 90 amber 86400 6 1)"
    "$(row a mystery "'x'" f1 90 amber 86400 5 1)"
    "$(row a ipv4 "'203.0.113.5'" f1 90 amber 86400 4 1)"
    "$(row a cidr "'203.0.113.5/32'" f1 90 red 86400 3 1)"
    "$(row a ipv6 "'2001:db8::5'" f1 90 amber 86400 2 1)"
    "$(row a cidr "'2001:db8::5/128'" f1 90 red 86400 1 1)"
    "$(row a cidr "'198.51.100.0/24'" f1 90 amber 86400 1 1)"
    "$(row a ipv4 "'198.51.100.7'" f1 90 amber_strict 86400 1 1)"
    "$(row b domain "'b-only.example'" f1 90 amber 86400 1000 1)"
    "$(row b domain "'ok1.example'" f1 90 red 86400 1000 1)"
)
ch "INSERT INTO ostyr.iocs_v2 VALUES $(IFS=,; echo "${rows[*]}")" >/dev/null

write_settings() {
    local user="$1" password_file="$2" policy="$3"
    printf 'clickhouse:\n  url: %s\n  user: %s\n  password_file: %s/%s\n  ca_file: /etc/ostyr-lab/ca.pem\n  database: ostyr\n  table: iocs\n  timeout_ms: 60000\n%s' \
        "$url" "$user" "$work" "$password_file" "$policy" >"settings-$user.yaml"
}
write_settings export_reader reader.pw ""
write_settings export_limit reader.pw ""
write_settings export_filter reader.pw ""
write_settings export_block reader.pw ""
write_settings export_exception reader.pw ""

walk() { /tmp/intel_export "$@" >walk.out 2>walk.err || true; }
values() { cut -f2 walk.out | sort | tr '\n' ' ' | sed 's/ $//'; }
expected_default="198.51.100.0/24 lowconf.example ok1.example ok2.example ok3.example"

echo "=== default policy (amber ceiling): the walk at several page sizes serves the same list"
for size in 1 2 3 500; do
    walk settings-export_reader.yaml a "$size"
    check "limit $size serves the exportable values of a" "$expected_default" "$(values)"
    check "limit $size serves each value once" "$(wc -l <walk.out)" "$(cut -f2 walk.out | sort -u | wc -l)"
    check "limit $size walk is complete" 1 "$(grep -c 'complete=true' walk.err)"
done
walk settings-export_reader.yaml a 1
echo "limit 1 walk: $(cat walk.err)"
check "the order is date_added ascending (oldest first)" "$(cut -f4 walk.out | sort -n | tr '\n' ' ')" "$(cut -f4 walk.out | tr '\n' ' ')"
check "amber_strict is above the amber ceiling" 0 "$(grep -c '198.51.100.7.*AmberStrict' walk.out || true)"
check "the skipped rows are counted, not served" 1 "$(grep -c 'not_utf8: 1, too_broad: 1, not_canonical: 3' walk.err || true)"
walk settings-export_reader.yaml b 500
check "tenant b serves only its own value (a's red b row of ok1 is b's)" "b-only.example" "$(values)"
walk settings-export_reader.yaml nobody 500
check "an unknown tenant serves nothing" "" "$(values)"

independent=$(ch "SELECT count() FROM (SELECT ioc_type, value, max(multiIf(tlp = 'clear', 0, tlp = 'green', 1, tlp = 'amber', 2, tlp = 'amber_strict', 3, 4)) AS r, countIf(checked = 1 AND expires_at > now()) AS l, max(confidence) AS c FROM ostyr.iocs_v2 FINAL WHERE tenant = 'a' AND ioc_type IN ('ipv4', 'ipv6', 'cidr', 'domain', 'url', 'md5', 'sha1', 'sha256') GROUP BY ioc_type, value) WHERE r <= 2 AND l > 0 AND value NOT IN ('203.0.113.5', '203.0.113.5/32', '2001:db8::5', '2001:db8::5/128')")
walk settings-export_reader.yaml a 500
skipped_total=$(sed -n 's/.*not_utf8: \([0-9]*\), too_broad: \([0-9]*\), not_canonical: \([0-9]*\).*/\1 \2 \3/p' walk.err | awk '{print $1 + $2 + $3}')
check "served plus skipped equals an independent clickhouse query with the same rule" "$independent" "$(( $(wc -l <walk.out) + skipped_total ))"

echo "=== the ceiling, the confidence and the type list"
write_settings export_reader reader.pw "policy:
  max_tlp: green
"
walk settings-export_reader.yaml a 500
check "ceiling green" "ok2.example ok3.example" "$(values)"
write_settings export_reader reader.pw "policy:
  max_tlp: clear
"
walk settings-export_reader.yaml a 500
check "ceiling clear" "ok3.example" "$(values)"
write_settings export_reader reader.pw "policy:
  max_tlp: amber_strict
"
walk settings-export_reader.yaml a 500
check "ceiling amber_strict adds the amber_strict address" "198.51.100.0/24 198.51.100.7 lowconf.example ok1.example ok2.example ok3.example" "$(values)"
write_settings export_reader reader.pw "policy:
  min_confidence: 50
"
walk settings-export_reader.yaml a 500
check "minimum confidence 50 drops the low one" "198.51.100.0/24 ok1.example ok2.example ok3.example" "$(values)"
write_settings export_reader reader.pw "policy:
  types: [domain]
"
walk settings-export_reader.yaml a 500
check "types domain" "lowconf.example ok1.example ok2.example ok3.example" "$(values)"
write_settings export_reader reader.pw "policy:
  max_tlp: red
"
walk settings-export_reader.yaml a 500
check "a red ceiling is refused before any request" 0 "$(wc -l <walk.out)"
echo "red: $(head -c 200 walk.err)"
write_settings export_reader reader.pw ""

echo "=== added_after and a forged next"
walk settings-export_reader.yaml a 500
newest=$(cut -f4 walk.out | sort -n | tail -1)
cutoff=$(date -u -d "@$((newest - 1))" +%Y-%m-%dT%H:%M:%SZ)
newer=$(awk -F'\t' -v n="$newest" '$4 > n - 1 {print $2}' walk.out | sort | tr '\n' ' ' | sed 's/ $//')
walk settings-export_reader.yaml a 500 "$cutoff"
check "added_after keeps only the strictly newer rows" "$newer" "$(values)"
future=$(date -u -d "@$((newest + 100))" +%Y-%m-%dT%H:%M:%SZ)
walk settings-export_reader.yaml a 500 "$future"
check "added_after in the future serves nothing" "" "$(values)"
forged=$(printf '%s:%s:%s' 0 "$(printf 'domain' | xxd -p -u)" "$(printf 'b-only.example' | xxd -p -u)" | basenc --base64url | tr -d '=\n')
walk settings-export_reader.yaml a 500 - "$forged"
check "a next naming another tenant's value serves only a's later rows, never b's" 0 "$(grep -c 'b-only' walk.out || true)"
check "that walk is complete" 1 "$(grep -c 'complete=true' walk.err)"
walk settings-export_reader.yaml a 500 - "not-base64!"
echo "bad next: $(head -c 200 walk.err)"
check "a bad next serves nothing" 0 "$(wc -l <walk.out)"

echo "=== hostile reader profiles"
walk settings-export_limit.yaml a 500
check "a profile limit and offset cannot cut the list" "$expected_default" "$(values)"
walk settings-export_filter.yaml a 500
check "a profile filter and additional_result_filter cannot hide rows" "$expected_default" "$(values)"
walk settings-export_block.yaml a 500
echo "block: $(head -c 200 walk.err)"
check "and serves nothing" 0 "$(wc -l <walk.out)"
walk settings-export_exception.yaml a 500
check "a profile writing exceptions into the body is refused or serves the full list" "$expected_default" "$(values)"

echo "failures: $failures"
exit "$failures"
REMOTE
