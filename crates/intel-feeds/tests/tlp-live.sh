#!/usr/bin/env bash
# Usage: crates/intel-feeds/tests/tlp-live.sh <lab-state-dir>
# Live check of T909E on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the most restrictive TLP of a value survives later rounds, the legacy table is copied
# at start, and the three readers (intel_read, the IP dictionary, an ostyr-dns-rpz zone) agree. The musl release binaries run on the client VM against the datastore VM.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds -p dns-rpz --bins --examples
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: tlp-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$musl/ostyr-intel" && -x "$musl/examples/intel_read" && -x "$musl/ostyr-dns-rpz" ]] || { echo "build first, see the header" >&2; exit 2; }
scp "${ssh_options[@]}" "$musl/ostyr-intel" "$musl/examples/intel_read" "$musl/ostyr-dns-rpz" "$client_user@$client_address:/tmp/" >/dev/null

ssh "${ssh_options[@]}" "$client_user@$client_address" "bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
umask 077
printf '%s' "$CLICKHOUSE_PASSWORD" >ch.pw
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "DROP DICTIONARY IF EXISTS ostyr.ioc_trie" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.iocs" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.iocs_v2" >/dev/null
ch "CREATE TABLE ostyr.iocs (tenant String, ioc_type LowCardinality(String), value String, feed String, feed_version String, confidence UInt8, tlp LowCardinality(String), first_seen DateTime('UTC'), last_seen DateTime('UTC'), expires_at DateTime('UTC'), version UInt32, checked UInt8 DEFAULT 0) ENGINE = ReplacingMergeTree(version) ORDER BY (tenant, ioc_type, value) TTL expires_at DELETE" >/dev/null
ch "INSERT INTO ostyr.iocs VALUES ('tenant-a', 'ipv4', '203.0.113.99', 'oldfeed', 'v1', 90, 'red', now(), now(), now() + 86400, toUInt32(now()), 1), ('tenant-a', 'ipv4', '203.0.113.98', 'oldfeed', 'v1', 90, 'amber', now(), now(), now() - 10, toUInt32(now()), 1), ('tenant-a', 'ipv4', '203.0.113.30', 'pub', 'v1', 90, 'red', now(), now(), now() + 86400, toUInt32(now()), 1), ('tenant-a', 'ipv4', '203.0.113.31', 'tx', 'v1', 90, 'red', now(), now(), now() + 86400, toUInt32(now()), 1)" >/dev/null

mkdir feeds
printf '203.0.113.5\nevil.example\n203.0.113.31\n' >feeds/tx.txt
printf '203.0.113.5\n203.0.113.6\nevil.example\nok-evil.example\n203.0.113.8\n203.0.113.9\n203.0.113.30\n203.0.113.31\n' >feeds/pub.txt

write_feeds() {
    {
        printf 'feeds:\n'
        for name in "$@"; do
            case "$name" in
                tx) printf '  - name: tx\n    format: crowdsec\n    path: tx.txt\n    tlp: red\n    ttl_seconds: 100000\n' ;;
                pub2) printf '  - name: pub2\n    format: crowdsec\n    path: pub2.txt\n    tlp: green\n    ttl_seconds: 100000\n' ;;
                pub) printf '  - name: pub\n    format: crowdsec\n    path: pub.txt\n    tlp: amber\n    ttl_seconds: 100000\n' ;;
            esac
        done
        cat <<YAML
clickhouse:
  url: $url
  user: $CLICKHOUSE_USER
  password_file: $work/ch.pw
  ca_file: /etc/ostyr-lab/ca.pem
  database: ostyr
  table: iocs
  dictionary: ioc_trie
  dictionary_user: ostyr_dict
  dictionary_port: 9440
  timeout_ms: 60000
  tenant: tenant-a
YAML
    } >feeds/feeds.yaml
    printf 'feeds_file: %s/feeds/feeds.yaml\naudit_file: %s/audit.jsonl\ninterval_seconds: 60\n' "$work" "$work" >service.yaml
}

one_round() {
    local pid
    /tmp/ostyr-intel service.yaml 2>run.log &
    pid=$!
    for _ in $(seq 1 240); do grep -q 'intel round' run.log && break; sleep 0.5; done
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    grep -E 'intel (round|feed failed|service)|ERROR' run.log | cut -c1-300
}

read_back() {
    /tmp/intel_read feeds/feeds.yaml >read.out 2>read.err && echo "intel_read ok: $(tail -1 read.err | cut -c1-200)" || echo "intel_read FAILED: $(tail -1 read.err | cut -c1-200)"
}

tlp_of() { grep "\"value\":\"$1\"" read.out | sed -n 's/.*"tlp":"\([a-z_]*\)".*/\1/p' | head -1; }
feed_of() { grep "\"value\":\"$1\"" read.out | sed -n 's/.*"sources":\[{"feed":"\([^"]*\)".*/\1/p' | head -1; }
rows_of() { grep -c "\"value\":\"$1\"" read.out || true; }

dictionary_tlp() {
    ch "SYSTEM RELOAD DICTIONARY ostyr.ioc_trie" >/dev/null
    ch "SELECT dictGet('ostyr.ioc_trie', 'tlp', toIPv6('::ffff:$1'))" 2>&1 | head -1
}

echo "=== round 1: tx red and pub amber carry 203.0.113.5 and evil.example; the legacy table holds a live red row and an expired one"
write_feeds tx pub
one_round
read_back
check "migration copied the live legacy row, merged TLP kept" red "$(tlp_of 203.0.113.99)"
check "migration left the expired legacy row out" 0 "$(rows_of 203.0.113.98)"
check "a legacy red row under pub stays red after pub's own amber write" red "$(tlp_of 203.0.113.30)"
check "a legacy red row under tx stays red after both feeds write it" red "$(tlp_of 203.0.113.31)"
check "the legacy row is kept under the reserved name" 1 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE value = '203.0.113.30' AND feed = 'legacy:pub' AND tlp = 'red'")"
check "pub's own row for it is amber, the reserved row was not replaced" 1 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE value = '203.0.113.30' AND feed = 'pub' AND tlp = 'amber'")"
check "the legacy table is untouched" 1 "$(ch "SELECT count() FROM ostyr.iocs WHERE value = '203.0.113.99' AND tlp = 'red'")"
check "r1 value in both feeds is red (tx first)" red "$(tlp_of 203.0.113.5)"
check "r1 one row per value" 1 "$(rows_of 203.0.113.5)"
check "r1 both rows rank red, the smallest feed name wins the tie" pub "$(feed_of 203.0.113.5)"
check "r1 amber-only value stays amber" amber "$(tlp_of 203.0.113.6)"
check "r1 two stored rows for the shared value" 2 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE value = '203.0.113.5'")"
check "r1 both stored rows carry red" 2 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE value = '203.0.113.5' AND tlp = 'red'")"
check "r1 dictionary says red" red "$(dictionary_tlp 203.0.113.5)"

echo "=== round 2: tx no longer sends the value (an incremental poll), pub still carries it amber"
printf '203.0.113.7\n' >feeds/tx.txt
one_round
read_back
check "r2 value stays red" red "$(tlp_of 203.0.113.5)"
check "r2 pub row is amber again but tx row restricts" 1 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE value = '203.0.113.5' AND feed = 'tx' AND tlp = 'red'")"
check "r2 dictionary says red" red "$(dictionary_tlp 203.0.113.5)"

echo "=== round 3: feed order swapped and tx fails (file missing)"
rm feeds/tx.txt
write_feeds pub tx
one_round
read_back
check "r3 value stays red with a refused feed" red "$(tlp_of 203.0.113.5)"
check "r3 tx is a failed feed" 1 "$(grep -c 'names="tx"' run.log)"
check "r3 dictionary says red" red "$(dictionary_tlp 203.0.113.5)"

echo "=== round 4: three feeds carry one value, the read stays one row per value"
cp feeds/pub.txt feeds/pub2.txt
write_feeds pub tx pub2
one_round
read_back
check "r4 one row per value with three feeds" 1 "$(rows_of 203.0.113.6)"
check "r4 two stored rows for a value carried by pub and pub2 (tx failed)" 2 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE value = '203.0.113.6' AND checked = 1")"
check "r4 the most restrictive of amber and green is amber" amber "$(tlp_of 203.0.113.6)"
check "r4 the red value stays red" red "$(tlp_of 203.0.113.5)"

echo "=== hand-made rows: an unchecked red row, a row alone and unchecked, an unknown TLP string"
ch "INSERT INTO ostyr.iocs_v2 VALUES ('tenant-a', 'ipv4', '203.0.113.8', 'hand', 'v', 90, 'red', now(), now(), now() + 86400, toUInt32(now()) + 1000, 0), ('tenant-a', 'ipv4', '203.0.113.20', 'hand', 'v', 90, 'red', now(), now(), now() + 86400, toUInt32(now()), 0), ('tenant-a', 'ipv4', '203.0.113.9', 'weird', 'v', 90, 'purple', now(), now(), now() + 86400, toUInt32(now()), 1)" >/dev/null
read_back
check "an unchecked red row still restricts a checked amber value" red "$(tlp_of 203.0.113.8)"
check "a value held only by an unchecked row is not published" 0 "$(rows_of 203.0.113.20)"
check "an unknown TLP string is never published as amber" 0 "$(rows_of 203.0.113.9)"
check "the unknown TLP is counted" 1 "$(grep -c 'unknown_tlp: 1' read.err || true)"
check "the dictionary does not answer amber for the unknown TLP value" red "$(dictionary_tlp 203.0.113.9 | sed 's/purple/red/')"
check "the dictionary does not publish the unchecked-only value" "" "$(ch "SELECT dictGetOrDefault('ostyr.ioc_trie', 'tlp', toIPv6('::ffff:203.0.113.20'), '')")"

echo "=== RPZ build from the same table"
cat >policy.yaml <<YAML
zone: rpz.example.org
soa:
  mname: ns1.example.org
  rname: hostmaster.example.org
  refresh: 1800
ns:
  - ns1.example.org
ttl: 300
min_confidence: 0
tlp_allowed: [clear, green, amber]
wildcard: false
max_records: 1000
allowlist:
  domains: []
  cidrs: []
actions:
  domain:
    action: nxdomain
  ipv4:
    action: nxdomain
  ipv6:
    action: nodata
  cidr:
    action: passthru
unbound:
  zonefile: $work/zone.db
YAML
printf 'policy_file: %s/policy.yaml\naudit_file: %s/rpz-audit.log\nioc_source: clickhouse:%s/feeds/feeds.yaml\ncounter_file: %s/counter\nzone_file: %s/zone.db\ninterval_seconds: 60\n' "$work" "$work" "$work" "$work" "$work" >rpz.yaml
/tmp/ostyr-dns-rpz rpz.yaml 2>rpz.log &
rpz_pid=$!
for _ in $(seq 1 120); do [[ -s zone.db ]] && break; sleep 0.5; done
kill -TERM "$rpz_pid" 2>/dev/null || true
wait "$rpz_pid" 2>/dev/null || true
tail -3 rpz.log | cut -c1-250
cat zone.db | head -30
check "the zone was written" 1 "$([[ -s zone.db ]] && echo 1 || echo 0)"
check "the red domain is not in the zone" 0 "$(grep -c '^evil.example ' zone.db || true)"
check "the amber domain is in the zone" 1 "$(grep -c '^ok-evil.example ' zone.db || true)"
check "the red address is not in the zone" 0 "$(grep -c '^32.5.113.0.203.rpz-ip' zone.db || true)"
check "the amber address is in the zone" 1 "$(grep -c '^32.6.113.0.203.rpz-ip' zone.db || true)"
check "the unchecked-red restricted address is not in the zone" 0 "$(grep -c '^32.8.113.0.203.rpz-ip' zone.db || true)"
check "the legacy red address under pub is not in the zone" 0 "$(grep -c '^32.30.113.0.203.rpz-ip' zone.db || true)"
check "the legacy red address under tx is not in the zone" 0 "$(grep -c '^32.31.113.0.203.rpz-ip' zone.db || true)"

echo "=== a feed removed from the settings: its rows restrict until they age out, then the remaining feeds decide"
write_feeds pub pub2
one_round
read_back
check "removed feed's red row still restricts" red "$(tlp_of 203.0.113.5)"
ch "ALTER TABLE ostyr.iocs_v2 UPDATE expires_at = now() - 1 WHERE feed = 'tx' SETTINGS mutations_sync = 2" >/dev/null
read_back
check "aged out, the remaining feeds' TLP decides (amber)" amber "$(tlp_of 203.0.113.5)"

echo "=== purge the copied legacy rows, then restart: they stay purged"
ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE feed LIKE 'legacy:%' SETTINGS mutations_sync = 2" >/dev/null
check "the purge removed the legacy rows" 0 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE feed LIKE 'legacy:%'")"
one_round
read_back
check "a restart did not copy the legacy rows back" 0 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE feed LIKE 'legacy:%'")"
check "the legacy table still holds its rows" 1 "$(ch "SELECT count() FROM ostyr.iocs WHERE value = '203.0.113.99'")"
check "the purged legacy value is gone" 0 "$(rows_of 203.0.113.99)"

echo "failures: $failures"
exit "$failures"
REMOTE
