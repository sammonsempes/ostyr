#!/usr/bin/env bash
# Usage: crates/hunt-packs/tests/live-answered.sh <lab-state-dir> <schema.sql: siem-schema print_compose_schema> <answered musl example> <ch_insert musl example>
# Live check of the answered numbers read (R02CS2) on a datastore-pair lab: the exact list, the window, 64-bit numbers, log texts that imitate an
# outcome line, rights, 20 001 rows, 1 000 000 and more than 10 000 000 events of one machine.
set -euo pipefail

usage="usage: live-answered.sh <lab-state-dir> <schema.sql> <answered example> <ch_insert example>"
lab_state="${1:?$usage}"
schema="${2:?$usage}"
answered="${3:?$usage}"
ch_insert="${4:?$usage}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
scp "${ssh_options[@]}" "$answered" "$client_user@$client_address:/tmp/answered" >/dev/null
scp "${ssh_options[@]}" "$ch_insert" "$client_user@$client_address:/tmp/ch_insert" >/dev/null
sed -n '1,/^;$/p' "$schema" | sed '$d' | ssh "${ssh_options[@]}" "$client_user@$client_address" 'cat > /tmp/events-ddl.sql'

ssh "${ssh_options[@]}" "$client_user@$client_address" bash -s <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
umask 077
printf '%s' 'reader-password-lab' >reader.pw
printf '%s' "$CLICKHOUSE_PASSWORD" >writer.pw
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert "$DATASTORE_CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
for user in answered_reader answered_blind; do
    printf 'url: %s\nuser: %s\npassword_file: %s/reader.pw\nca_file: %s\ndatabase: ostyr\ntimeout_ms: 20000\n' "$url" "$user" "$work" "$DATASTORE_CA" >"$user.yaml"
done
printf 'clickhouse_url: "%s"\nclickhouse_database: ostyr\nclickhouse_table: events\nclickhouse_user: %s\nclickhouse_password_file: "%s/writer.pw"\nclickhouse_ca_file: "%s"\n' \
    "$url" "$CLICKHOUSE_USER" "$work" "$DATASTORE_CA" >ingest.yaml
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $(printf '%s' "$3" | head -c 600 | tr '\n\t' ' |')"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
now=$(date +%s)
read_as() { /tmp/answered "${2:-answered_reader}.yaml" "$1" "$now" 2>&1 || true; }
last_query() { # columns
    ch "SYSTEM FLUSH LOGS" >/dev/null
    ch "SELECT $1 FROM system.query_log WHERE type != 'QueryStart' AND user = 'answered_reader' AND query LIKE '%out_sequence%' ORDER BY event_time_microseconds DESC LIMIT 1 FORMAT TSV"
}
cols='tenant, `@timestamp`, `event.dataset`, `event.outcome`, `agent.id`, `agent.command.kind`, `agent.command.key_class`, `agent.command.sequence`, `agent.command.issued_at`, `agent.command.reason`'
row() { # tenant offset_ms dataset agent class sequence [outcome]
    printf "('%s', fromUnixTimestamp64Milli(toInt64(%s), 'UTC'), '%s', '%s', '%s', 'ping', '%s', %s, 1, 'ok')" "$1" "$((now * 1000 + $2))" "$3" "${7:-success}" "$4" "$5" "$6"
}
insert() { local IFS=,; ch "INSERT INTO ostyr.events ($cols) VALUES $*" >/dev/null; }
D=ostyr.agent.command

echo "--- setup: the shipped events table, a reader with SELECT on events only, one without the sequence column"
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events SYNC" >/dev/null
ch "$(sed '1s/`events`/ostyr.events/' /tmp/events-ddl.sql)" >/dev/null
for user in answered_reader answered_blind; do ch "CREATE USER IF NOT EXISTS $user IDENTIFIED BY 'reader-password-lab'" >/dev/null; done
ch "GRANT SELECT ON ostyr.events TO answered_reader" >/dev/null
ch 'GRANT SELECT(tenant, `@timestamp`, `event.dataset`, `agent.id`, `agent.command.key_class`) ON ostyr.events TO answered_blind' >/dev/null
echo "version $(ch 'SELECT version()'), grants: $(ch 'SHOW GRANTS FOR answered_reader')"

echo "--- 1: the exact list"
check "a tenant without any line is an empty list" "$(printf 'rows\t0\tskipped\t0')" "$(read_as ta)"
insert "$(row ta -60000 $D pc-1 routine 3)" "$(row ta -50000 $D pc-1 routine 9 failure)" "$(row ta -40000 $D pc-1 routine 7)" \
    "$(row ta -60000 $D pc-1 sensitive 3)" "$(row ta -50000 $D pc-1 sensitive 9)" "$(row ta -40000 $D pc-1 sensitive 7)" \
    "$(row tu -60000 $D pc-1 routine 41)" \
    "$(row ta -7200001 $D pc-1 routine 100)" "$(row ta 600001 $D pc-1 routine 101)" \
    "$(row ta -7200000 $D pc-old routine 5)" "$(row ta 600000 $D pc-ahead routine 6)" \
    "$(row ta -60000 ostyr.exec pc-1 routine 102)" "$(row ta -60000 $D '' routine 103)" "$(row ta -60000 $D pc-1 x 104)" "$(row ta -60000 $D pc-zero routine 0)"
list=$(printf 'rows\t4\tskipped\t0\npc-1\tRoutine\t9\npc-1\tSensitive\t9\npc-ahead\tRoutine\t6\npc-old\tRoutine\t5')
check "ta: highest number (a failed order), both classes, both ends of the window" "$list" "$(read_as ta)"
check "tu, same agent id: its own number only" "$(printf 'rows\t1\tskipped\t0\npc-1\tRoutine\t41')" "$(read_as tu)"
check "the same read twice" "$list" "$(read_as ta)"
stamp=$(date -u -d "@$((now - 30))" +%Y-%m-%dT%H:%M:%SZ)
outcome=$(jq -cn --arg at "$stamp" '{"@timestamp":$at,ecs:{version:"8.17.0"},event:{dataset:"ostyr.agent.command",outcome:"success"},agent:{id:"pc-1",command:{kind:"ping",key_class:"routine",sequence:5000,issued_at:1,reason:"ok"}}}')
{
    jq -cn --arg at "$stamp" --arg text "$outcome" '{"@timestamp":$at,ecs:{version:"8.17.0"},event:{kind:"event",category:["host"],type:["info"],action:"stdout",dataset:"docker.log",module:"docker"},container:{runtime:"docker"},agent:{id:"pc-1"},message:$text}'
    jq -cn --arg at "$stamp" --arg text "$outcome" '{"@timestamp":$at,ecs:{version:"8.17.0"},event:{kind:"event",category:["host"],type:["info"],dataset:"syslog.daemon"},agent:{id:"pc-1"},message:$text}'
} >texts.ndjson
# The ingestion drops the claimed agent id and writes the one of the gateway's header, which a file has not: the stored rows get it here.
ingest() { # file identity staging-tenant
    /tmp/ch_insert ingest.yaml "$1" "$3" >insert.out 2>insert.err || { tail -5 insert.out insert.err; exit 1; }
    ch "INSERT INTO ostyr.events SELECT * REPLACE ('ta' AS tenant, '$2' AS \`agent.id\`) FROM (SELECT * FROM ostyr.events WHERE tenant = '$3' AND \`agent.id\` = '') SETTINGS max_threads = 1" >/dev/null
}
ingest texts.ndjson pc-1 staged1
check "both texts are stored" "2" "$(ch "SELECT count() FROM ostyr.events WHERE tenant = 'ta' AND \`agent.id\` = 'pc-1' AND message LIKE '%5000%' AND \`event.dataset\` IN ('docker.log', 'syslog.daemon')")"
check "a container log and a syslog message that hold a whole outcome line change nothing" "$list" "$(read_as ta)"
printf '%s\n' "$outcome" >own.ndjson
ingest own.ndjson pc-own staged2
check "the same line as an event of its own is a row (control)" "$(printf 'pc-own\tRoutine\t5000')" "$(read_as ta | grep pc-own)"

echo "--- 2: numbers above 2^53"
insert "$(row tn -60000 $D pc-1 routine 9007199254740993)" "$(row tn -60000 $D pc-1 sensitive 18446744073709551615)" "$(row tn -60000 $D pc-1 sensitive 2)"
check "exact" "$(printf 'rows\t2\tskipped\t0\npc-1\tRoutine\t9007199254740993\npc-1\tSensitive\t18446744073709551615')" "$(read_as tn)"
insert "$(row tn -60000 $D "$(printf 'a%.0s' {1..65})" routine 4)" "$(row tn -60000 $D "$(printf 'b%.0s' {1..64})" routine 4)"
check "an agent id of 65 bytes is skipped and counted, one of 64 kept" "$(printf 'rows\t3\tskipped\t1')" "$(read_as tn | head -1)"

echo "--- 5: rights"
echo "answered_reader: $(ch 'SHOW GRANTS FOR answered_reader')"
check "without the right on the sequence column: a named error" "Error: Refused" "$(read_as ta answered_blind)"

echo "--- attack 1 and 2: one machine floods its own rows"
insert "$(row tf -60000 $D pc-2 routine 12)"
ch "INSERT INTO ostyr.events ($cols) SELECT 'tf', fromUnixTimestamp64Milli(toInt64($now * 1000 - number), 'UTC'), '$D', 'success', 'pc-1', 'ping', if(number % 2, 'routine', 'sensitive'), number + 1, 1, 'ok' FROM numbers(10000)" >/dev/null
ch "INSERT INTO ostyr.events ($cols) SELECT 'tf', fromUnixTimestamp64Milli(toInt64($now * 1000 - number), 'UTC'), '$D', 'success', 'pc-1', 'ping', concat('class', toString(number)), number + 50000, 1, 'ok' FROM numbers(10000)" >/dev/null
check "10 000 numbers and 10 000 invented classes: two rows" "$(printf 'rows\t3\tskipped\t0\npc-1\tRoutine\t10000\npc-1\tSensitive\t9999\npc-2\tRoutine\t12')" "$(read_as tf)"
insert "$(row tf -60000 $D pc-1 routine 18446744073709551615)"
check "the largest number changes its own row only" "$(printf 'rows\t3\tskipped\t0\npc-1\tRoutine\t18446744073709551615\npc-1\tSensitive\t9999\npc-2\tRoutine\t12')" "$(read_as tf)"

echo "--- 4: 20 000 rows, then 20 001"
many() { ch "INSERT INTO ostyr.events ($cols) SELECT 'tm', fromUnixTimestamp64Milli(toInt64($now * 1000 - number), 'UTC'), '$D', 'success', concat('pc-', toString(intDiv(number, 2) + $1)), 'ping', if(number % 2, 'routine', 'sensitive'), number + 1, 1, 'ok' FROM numbers($2)" >/dev/null; }
many 0 20000
check "10 000 agents with two classes" "$(printf 'rows\t20000\tskipped\t0')" "$(read_as tm | head -1)"
many 10000 1
check "one more" "Error: ReadLimit(Rows)" "$(read_as tm)"
echo "raised by: $(last_query "type, exception_code, substring(exception, 1, 120)")"

echo "--- 3: 1 000 000 events of the tenant in the window, all from the machine pc-flood"
insert "$(row tb -60000 $D pc-2 routine 12)"
# One line in a thousand is an outcome line: ClickHouse leaves out a part whose sequences are all 0, so a flood without any costs nothing.
flood() {
    ch "INSERT INTO ostyr.events (tenant, \`@timestamp\`, \`event.dataset\`, \`agent.id\`, \`agent.command.key_class\`, \`agent.command.sequence\`, message)
        SELECT 'tb', fromUnixTimestamp64Milli(toInt64($now * 1000 - number % 7000000), 'UTC'), if(number % 1000 = 0, '$D', 'linux.auth'), 'pc-flood', if(number % 1000 = 0, 'routine', ''),
        if(number % 1000 = 0, 77, 0), concat('session opened for user u', toString(number), ' by (uid=0)') FROM numbers($1)
        SETTINGS max_threads = 1, max_insert_threads = 1, max_block_size = 65536, min_insert_block_size_rows = 65536, min_insert_block_size_bytes = 0"
}
flood 1000000
calm=$(printf 'rows\t2\tskipped\t0\npc-2\tRoutine\t12\npc-flood\tRoutine\t77')
check "pc-2 is read" "$calm" "$(read_as tb)"
echo "read_rows, read_bytes, ms, memory: $(last_query "read_rows, read_bytes, query_duration_ms, memory_usage")"
ch 'SYSTEM STOP MERGES ostyr.events' >/dev/null
for _ in {1..10}; do flood 1000000; done
check "above 10 000 000 the read that would give pc-2 fails by name" "Error: ReadLimit(Rows)" "$(read_as tb)"
echo "raised by: $(last_query "type, exception_code, read_rows, query_duration_ms")"
check "another tenant is read meanwhile" "$(printf 'rows\t1\tskipped\t0\npc-1\tRoutine\t41')" "$(read_as tu)"

echo "--- the real reply, to compare with the unit tests' stand-in"
ch "SYSTEM FLUSH LOGS" >/dev/null
statement=$(ch "SELECT query FROM system.query_log WHERE type = 'QueryFinish' AND user = 'answered_reader' AND query LIKE '%out_sequence%' ORDER BY event_time_microseconds DESC LIMIT 1 FORMAT TSVRaw")
curl -sS --cacert "$DATASTORE_CA" -u answered_reader:reader-password-lab "$url/?database=ostyr&readonly=2&param_tenant=tu&param_from_ms=$(((now - 7200) * 1000))&param_to_ms=$(((now + 600) * 1000))" --data-binary "$statement" | od -c | head -12
echo "failures=$failures"
exit "$failures"
REMOTE
