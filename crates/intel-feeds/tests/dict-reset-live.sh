#!/usr/bin/env bash
# Usage: PHASE=<all|setup|attack|scan> crates/intel-feeds/tests/dict-reset-live.sh <lab-state-dir>
# Live check of T909F cycle 3 on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>):
#  setup: 300001 published values in the table and the IP dictionary (default profile);
#  attack: under each hostile ostyr_dictionary_readonly profile setting the dictionary loads every value or fails loud (reload and fresh dictionary);
#  scan: with more than 250001 live values one ostyr-intel round and intel_read give a named result, never a cut body.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds --bins --examples
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: dict-reset-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
read -r _ data_user data_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$client_address" && -n "$data_address" ]] || { echo "client and datastore VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$musl/ostyr-intel" && -x "$musl/examples/intel_read" ]] || { echo "build first, see the header" >&2; exit 2; }
scp "${ssh_options[@]}" "$musl/ostyr-intel" "$musl/examples/intel_read" "$client_user@$client_address:/tmp/" >/dev/null

on_client() { ssh "${ssh_options[@]}" "$client_user@$client_address" "bash -s"; }

set_profile() {
    ssh "${ssh_options[@]}" "$data_user@$data_address" "sudo tee /etc/clickhouse-server/users.d/zz-hostile.xml >/dev/null" \
        <<<"<clickhouse><profiles><ostyr_dictionary_readonly>$1</ostyr_dictionary_readonly></profiles></clickhouse>"
    sleep 6
}

clear_profile() {
    ssh "${ssh_options[@]}" "$data_user@$data_address" "sudo rm -f /etc/clickhouse-server/users.d/zz-hostile.xml"
    sleep 6
}

lib='
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
one_round() {
    cd /tmp/dl
    local pid
    /tmp/ostyr-intel service.yaml 2>run.log &
    pid=$!
    for _ in $(seq 1 240); do grep -q "intel round" run.log && break; sleep 0.5; done
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    grep -E "intel (round|feed failed|service)|ERROR" run.log | cut -c1-500
}
'

phase="${PHASE:-all}"

if [[ "$phase" == all || "$phase" == setup ]]; then
    clear_profile
    on_client <<REMOTE
$lib
rm -rf /tmp/dl; mkdir /tmp/dl; cd /tmp/dl; umask 077
printf '%s' "\$CLICKHOUSE_PASSWORD" >ch.pw
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "DROP DICTIONARY IF EXISTS ostyr.ioc_trie" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.iocs_v2" >/dev/null
mkdir feeds
printf '203.0.113.5\n' >feeds/tx.txt
{
    printf 'feeds:\n  - name: tx\n    format: crowdsec\n    path: tx.txt\n    tlp: red\n    ttl_seconds: 100000\n'
    cat <<YAML
clickhouse:
  url: \$url
  user: \$CLICKHOUSE_USER
  password_file: /tmp/dl/ch.pw
  ca_file: /etc/ostyr-lab/ca.pem
  database: ostyr
  table: iocs
  dictionary: ioc_trie
  dictionary_user: ostyr_dict
  dictionary_port: 9440
  timeout_ms: 120000
  tenant: tenant-a
YAML
} >feeds/feeds.yaml
printf 'feeds_file: /tmp/dl/feeds/feeds.yaml\naudit_file: /tmp/dl/audit.jsonl\ninterval_seconds: 60\n' >service.yaml
one_round
ch "INSERT INTO ostyr.iocs_v2 SELECT 'tenant-a', 'ipv4', IPv4NumToString(toUInt32(167772160 + number)), 'bulk', 'v1', 90, 'red', now(), now(), now() + 86400, toUInt32(now()), 1 FROM numbers(300000)" >/dev/null
echo "bulk rows: \$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE feed = 'bulk'")"
ch "SYSTEM RELOAD DICTIONARY ostyr.ioc_trie" >/dev/null
echo "default profile: element_count=\$(ch "SELECT element_count FROM system.dictionaries WHERE name = 'ioc_trie'") (expect 300001)"
REMOTE
fi

attack() {
    local label="$1" xml="$2" mode="$3"
    set_profile "$xml"
    echo "--- $label ($mode)"
    on_client <<REMOTE
$lib
if [[ "$mode" == fresh ]]; then one_round >/dev/null; else echo "reload: \$(ch "SYSTEM RELOAD DICTIONARY ostyr.ioc_trie" | head -c 300 | tr '\n' ' ')"; fi
echo "has: \$(ch "SELECT dictHas('ostyr.ioc_trie', tuple(toIPv4('10.0.0.5')))" | head -c 200 | tr '\n' ' ')"
echo "state: \$(ch "SELECT status, element_count, substring(last_exception, 1, 160) FROM system.dictionaries WHERE name = 'ioc_trie' FORMAT TSV" | tr '\n' ' ')"
REMOTE
}

if [[ "$phase" == all || "$phase" == attack ]]; then
    for mode in reload fresh; do
        attack limit '<limit>1000</limit>' "$mode"
        attack offset '<offset>299000</offset>' "$mode"
        attack additional_result_filter "<additional_result_filter>prefix = '10.0.0.1'</additional_result_filter>" "$mode"
        attack filter "<filter>prefix = '10.0.0.1'</filter>" "$mode"
        attack additional_table_filters "<additional_table_filters>{'ostyr.iocs_v2':'value = \\'10.0.0.1\\''}</additional_table_filters>" "$mode"
        attack group_by_overflow_mode_any '<max_rows_to_group_by>1000</max_rows_to_group_by><group_by_overflow_mode>any</group_by_overflow_mode>' "$mode"
        attack read_overflow_mode_break '<max_rows_to_read>1000</max_rows_to_read><read_overflow_mode>break</read_overflow_mode>' "$mode"
        attack max_rows_to_group_by '<max_rows_to_group_by>1000</max_rows_to_group_by>' "$mode"
        attack max_rows_to_read '<max_rows_to_read>1000</max_rows_to_read>' "$mode"
        attack max_result_rows '<max_result_rows>1000</max_result_rows>' "$mode"
        attack result_overflow_mode_break '<max_result_rows>1000</max_result_rows><result_overflow_mode>break</result_overflow_mode>' "$mode"
    done
    clear_profile
    on_client <<REMOTE
$lib
one_round >/dev/null
ch "SYSTEM RELOAD DICTIONARY ostyr.ioc_trie" >/dev/null
echo "after clearing the profile: element_count=\$(ch "SELECT element_count FROM system.dictionaries WHERE name = 'ioc_trie'") (expect 300001)"
REMOTE
fi

if [[ "$phase" == all || "$phase" == scan ]]; then
    clear_profile
    on_client <<REMOTE
$lib
echo "live rows: \$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE expires_at > now()")"
echo "=== one ostyr-intel round over the group cap"
one_round
echo "=== intel_read"
cd /tmp/dl
/tmp/intel_read feeds/feeds.yaml 2>&1 >/dev/null | head -c 600 || true
REMOTE
fi
