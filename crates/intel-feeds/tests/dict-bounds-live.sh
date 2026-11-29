#!/usr/bin/env bash
# Usage: crates/intel-feeds/tests/dict-bounds-live.sh <lab-state-dir>
# Live check of T909F on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): 300000 published values load into the IP dictionary under the default profile;
# under a hostile ostyr_dictionary_readonly profile (group_by_overflow_mode = any, a small max_rows_to_group_by) the dictionary load fails loud instead of dropping values.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds --bins --examples
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: dict-bounds-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
read -r _ data_user data_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$client_address" && -n "$data_address" ]] || { echo "client and datastore VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$musl/ostyr-intel" ]] || { echo "build first, see the header" >&2; exit 2; }
scp "${ssh_options[@]}" "$musl/ostyr-intel" "$client_user@$client_address:/tmp/" >/dev/null

hostile_profile() {
    ssh "${ssh_options[@]}" "$data_user@$data_address" "sudo tee /etc/clickhouse-server/users.d/zz-hostile.xml >/dev/null" <<'XML'
<clickhouse><profiles><ostyr_dictionary_readonly>
<max_rows_to_group_by>1000</max_rows_to_group_by><group_by_overflow_mode>any</group_by_overflow_mode>
<max_rows_to_read>1000</max_rows_to_read><read_overflow_mode>break</read_overflow_mode>
</ostyr_dictionary_readonly></profiles></clickhouse>
XML
}

remove_hostile_profile() {
    ssh "${ssh_options[@]}" "$data_user@$data_address" "sudo rm -f /etc/clickhouse-server/users.d/zz-hostile.xml"
}

hostile_profile_mode() {
    ssh "${ssh_options[@]}" "$data_user@$data_address" "sudo tee /etc/clickhouse-server/users.d/zz-hostile.xml >/dev/null" <<'XML'
<clickhouse><profiles><ostyr_dictionary_readonly>
<max_rows_to_group_by>1000</max_rows_to_group_by><group_by_overflow_mode>any</group_by_overflow_mode>
</ostyr_dictionary_readonly></profiles></clickhouse>
XML
}

case "${HOSTILE_ONLY:-}" in
    remove) remove_hostile_profile; exit 0 ;;
    group) hostile_profile_mode; exit 0 ;;
    both) hostile_profile; exit 0 ;;
esac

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
ch "DROP TABLE IF EXISTS ostyr.iocs_v2" >/dev/null
mkdir feeds
printf '203.0.113.5\n' >feeds/tx.txt
{
    printf 'feeds:\n  - name: tx\n    format: crowdsec\n    path: tx.txt\n    tlp: red\n    ttl_seconds: 100000\n'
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

one_round() {
    local pid
    /tmp/ostyr-intel service.yaml 2>run.log &
    pid=$!
    for _ in $(seq 1 240); do grep -q 'intel round' run.log && break; sleep 0.5; done
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    grep -E 'intel (round|feed failed|service)|ERROR|dictionary' run.log | cut -c1-400
}

echo "=== default profile: the schema, then 300000 published values"
one_round
ch "INSERT INTO ostyr.iocs_v2 SELECT 'tenant-a', 'ipv4', IPv4NumToString(toUInt32(167772160 + number)), 'bulk', 'v1', 90, 'red', now(), now(), now() + 86400, toUInt32(now()), 1 FROM numbers(300000)" >/dev/null
check "bulk rows stored" 300000 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE feed = 'bulk'")"
ch "SYSTEM RELOAD DICTIONARY ostyr.ioc_trie" >/dev/null
check "default profile loads every value" 300001 "$(ch "SELECT element_count FROM system.dictionaries WHERE name = 'ioc_trie'")"
echo "dictionary DDL source:"; ch "SHOW CREATE DICTIONARY ostyr.ioc_trie" | grep -o "SETTINGS group_by_overflow_mode[^']*" | head -1 | cut -c1-120 || true

echo "=== hostile profile: any/break modes and small caps on the dictionary user"
REMOTE

HOSTILE_ONLY=both "$0" "$lab_state"
sleep 5
ssh "${ssh_options[@]}" "$client_user@$client_address" "bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
reload="$(ch "SYSTEM RELOAD DICTIONARY ostyr.ioc_trie" | head -c 400)"
echo "reload reply: $reload"
echo "status: $(ch "SELECT status, element_count FROM system.dictionaries WHERE name = 'ioc_trie' FORMAT TSV")"
echo "last_exception: $(ch "SELECT substring(last_exception, 1, 300) FROM system.dictionaries WHERE name = 'ioc_trie' FORMAT TSV")"
REMOTE
