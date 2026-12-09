#!/usr/bin/env bash
# Usage: crates/hunt-packs/tests/live-outcome.sh <lab-state-dir> <events-ddl.sql: the first statement creates `events`> <command_outcome musl example>
# Live check of the command outcome read (F083G2) on a datastore-pair lab: the siem-schema events table, two tenants with the same agent, sequence and
# issued_at, 1 000 000 rows of another tenant, EXPLAIN indexes and read_rows from system.query_log.
set -euo pipefail

lab_state="${1:?usage: live-outcome.sh <lab-state-dir> <events-ddl.sql> <command_outcome example>}"
ddl="${2:?events ddl}"
binary="${3:?command_outcome example}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
scp "${ssh_options[@]}" "$binary" "$client_user@$client_address:/tmp/command_outcome" >/dev/null
sed -n '1,/^;$/p' "$ddl" | sed '$d' | ssh "${ssh_options[@]}" "$client_user@$client_address" 'cat > /tmp/events-ddl.sql'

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
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert "$DATASTORE_CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
printf 'url: %s\nuser: outcome_reader\npassword_file: %s/reader.pw\nca_file: %s\ndatabase: ostyr\ntimeout_ms: 20000\n' "$url" "$work" "$DATASTORE_CA" >reader.yaml
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $(printf '%s' "$3" | tr '\n\t' ' |')"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
read_as() { /tmp/command_outcome reader.yaml "$@" 2>&1 || true; }

echo "--- setup: the siem-schema events table in database ostyr, one read-only user"
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events" >/dev/null
ch "$(sed '1s/`events`/ostyr.events/' /tmp/events-ddl.sql)" >/dev/null
ch "CREATE USER IF NOT EXISTS outcome_reader IDENTIFIED BY 'reader-password-lab'" >/dev/null
ch "GRANT SELECT ON ostyr.events TO outcome_reader" >/dev/null
now=$(date +%s)
issued=$((now - 120))
expires=$((now + 180))
cols='tenant, `@timestamp`, `event.dataset`, `event.outcome`, `agent.id`, `agent.command.kind`, `agent.command.sequence`, `agent.command.issued_at`, `agent.command.reason`'
row() { printf "('%s', now64(3) - toIntervalSecond(%s), '%s', '%s', '%s', '%s', %s, %s, '%s')" "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9"; }
ch "INSERT INTO ostyr.events ($cols) VALUES $(row ta 60 ostyr.agent.command success pc-1 ping 7 "$issued" ok), \
$(row tu 60 ostyr.agent.command failure pc-1 ping 7 "$issued" forged_for_other_tenant), \
$(row ta 60 ostyr.agent.command success pc-2 ping 7 "$issued" ok), \
$(row ta 60 ostyr.agent.command failure pc-1 ping 8 "$issued" other_sequence), \
$(row ta 60 ostyr.agent.command failure pc-1 collect_status 7 "$issued" other_kind), \
$(row ta 60 ostyr.exec failure pc-1 ping 7 "$issued" other_dataset), \
$(row ta 60 ostyr.agent.command failure pc-1 ping 7 $((issued + 1)) other_issued_at), \
$(row ta 60 ostyr.agent.command failure '' ping 9 "$issued" empty_agent), \
$(row ta 86400000 ostyr.agent.command failure pc-3 ping 7 "$issued" day_old_line)" >/dev/null
ch "INSERT INTO ostyr.events ($cols) VALUES ('ta', toDateTime64(0, 3, 'UTC'), 'ostyr.agent.command', 'success', 'pc-4', 'ping', 7, $issued, 'epoch_stamped')" >/dev/null

echo "--- tenant isolation: the same agent, sequence and issued_at for ta and tu"
check "ta reads its own row" "$(printf 'rows\t1\nsuccess\tok')" "$(read_as ta pc-1 ping 7 "$issued" "$expires")"
check "tu reads only its own row" "$(printf 'rows\t1\nfailure\tforged_for_other_tenant')" "$(read_as tu pc-1 ping 7 "$issued" "$expires")"
check "an unknown tenant reads nothing" "rows	0" "$(read_as tz pc-1 ping 7 "$issued" "$expires")"
echo "--- other keys never match"
check "another sequence" "$(printf 'rows\t1\nfailure\tother_sequence')" "$(read_as ta pc-1 ping 8 "$issued" "$expires")"
check "another agent" "$(printf 'rows\t1\nsuccess\tok')" "$(read_as ta pc-2 ping 7 "$issued" "$expires")"
check "another issued_at gives its row only" "$(printf 'rows\t1\nfailure\tother_issued_at')" "$(read_as ta pc-1 ping 7 $((issued + 1)) "$expires")"
check "a quote in the agent id is data" "rows	0" "$(read_as ta "pc-1' OR 1=1 --" ping 7 "$issued" "$expires")"
check "the empty agent id is refused before the query" "BadKey" "$(read_as ta '' ping 9 "$issued" "$expires" | tail -1 | sed 's/^Error: //; s/^"//; s/"$//')"
echo "--- the window"
check "a line stamped at the epoch is outside the window" "rows	0" "$(read_as ta pc-4 ping 7 "$issued" "$expires")"
check "a line a day old is outside the window" "rows	0" "$(read_as ta pc-3 ping 7 "$issued" "$expires")"
check "a line after the window end is outside" "rows	0" "$(read_as ta pc-1 ping 7 "$issued" $((issued - 5000)))"
echo "--- two distinct answers for one key are both returned (F083G3 reads them as a conflict)"
ch "INSERT INTO ostyr.events ($cols) VALUES $(row ta 50 ostyr.agent.command failure pc-5 ping 7 "$issued" first), $(row ta 40 ostyr.agent.command success pc-5 ping 7 "$issued" ok), $(row ta 30 ostyr.agent.command success pc-5 ping 7 "$issued" ok), $(row ta 20 ostyr.agent.command failure pc-5 ping 7 "$issued" third)" >/dev/null
check "three distinct pairs are cut at two" "$(printf 'rows\t2\nfailure\tfirst\nfailure\tthird')" "$(read_as ta pc-5 ping 7 "$issued" "$expires")"
ch "INSERT INTO ostyr.events ($cols) VALUES $(row ta 30 ostyr.agent.command success pc-6 ping 7 "$issued" ok), $(row ta 20 ostyr.agent.command success pc-6 ping 7 "$issued" ok)" >/dev/null
check "a replay (identical rows) is one pair" "$(printf 'rows\t1\nsuccess\tok')" "$(read_as ta pc-6 ping 7 "$issued" "$expires")"

echo "--- 1 000 000 rows of tenant tu over 30 days, the same agent id"
ch "INSERT INTO ostyr.events ($cols) SELECT 'tu', now64(3) - toIntervalSecond((number % 30) * 86400 + number % 3600), 'ostyr.agent.command', 'success', 'pc-1', 'ping', number, $issued, 'ok' FROM numbers(1000000)" >/dev/null
ch "OPTIMIZE TABLE ostyr.events FINAL" >/dev/null
lo=$(( (issued - 600) * 1000 ))
hi=$(( (expires + 900) * 1000 ))
where="tenant = 'ta' AND \`agent.id\` = 'pc-1' AND \`event.dataset\` = 'ostyr.agent.command' AND \`agent.command.kind\` = 'ping' AND \`agent.command.sequence\` = 7 AND \`agent.command.issued_at\` = $issued AND \`@timestamp\` >= fromUnixTimestamp64Milli($lo, 'UTC') AND \`@timestamp\` <= fromUnixTimestamp64Milli($hi, 'UTC')"
echo "--- EXPLAIN indexes = 1 of the statement (literals in place of the parameters)"
ch "EXPLAIN indexes = 1 SELECT DISTINCT \`event.outcome\`, \`agent.command.reason\` FROM ostyr.events WHERE $where LIMIT 2"
echo "--- the real read with 1M foreign rows present"
check "ta still reads its own row" "$(printf 'rows\t1\nsuccess\tok')" "$(read_as ta pc-1 ping 7 "$issued" "$expires")"
ch "SYSTEM FLUSH LOGS" >/dev/null
echo "--- system.query_log: rows read by the example's statement (the last two finished reads)"
ch "SELECT read_rows, read_bytes, result_rows, (SELECT count() FROM ostyr.events) AS table_rows FROM system.query_log WHERE type = 'QueryFinish' AND user = 'outcome_reader' AND query LIKE '%out_outcome%' ORDER BY event_time DESC LIMIT 2 FORMAT TSV"
echo "failures=$failures"
exit "$failures"
REMOTE
