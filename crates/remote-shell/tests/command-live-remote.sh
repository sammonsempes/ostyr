#!/usr/bin/env bash
# Runs on the client VM of a datastore-pair lab, driven by command-live.sh: state in $WORK, scratch database $DATABASE.
set -euo pipefail

set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
psql_args=(-X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE")
sql() { psql "${psql_args[@]}" -c "$1"; }
command_request() { "$WORK/rshell_command" "$WORK/pg.yaml" "$@"; }
shell_request() { "$WORK/rshell_request" "$WORK/pg.yaml" "$@"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

printf '%s' "$POSTGRES_PASSWORD" >"$WORK/password"
chmod 600 "$WORK/password"
cat >"$WORK/pg.yaml" <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $WORK/password
ca_file: /etc/ostyr-lab/ca.pem
YAML
now="$(date +%s)"
digest="$(printf 'a%.0s' $(seq 64))"
other_digest="$(printf 'b%.0s' $(seq 64))"
summary="update version=2.4.1 sha256=aaaaaaaaaaaa size=1048576"
refused="the request is not available"

echo "== happy path"
out="$(command_request a create alice agent-1 CHG-1 update "$digest" "$summary" "$now")"
id="$(awk '{print $2}' <<<"$out")"
check "created row" "$id|command|alice|agent-1|CHG-1|$now|pending|update|$digest|$summary" "$(sql "SELECT request_id || '|' || kind || '|' || requester || '|' || asset || '|' || ticket || '|' || created_at || '|' || state || '|' || command_action || '|' || command_digest || '|' || command_summary FROM remote_shell_requests WHERE tenant = 'a'")"
check "read back" "1" "$(command_request a read "$id" | grep -c 'Pending')"
check "another tenant reads nothing" "None" "$(command_request b read "$id")"
check "consume" "consumed $id action=update digest=$digest" "$(command_request a consume "$id" alice agent-1 update "$digest" "$now")"
check "state is used" "used" "$(sql "SELECT state FROM remote_shell_requests WHERE request_id = '$id'")"
check "second consume" "$refused" "$(command_request a consume "$id" alice agent-1 update "$digest" "$now" 2>&1 || true)"

echo "== attack: a digest, action, agent, requester, tenant, time or kind mismatch is refused, the row stays pending"
out="$(command_request a create alice agent-1 CHG-2 update "$digest" "$summary" "$now")"
id2="$(awk '{print $2}' <<<"$out")"
check "another digest (another version or sha256)" "$refused" "$(command_request a consume "$id2" alice agent-1 update "$other_digest" "$now" 2>&1 || true)"
check "another action" "$refused" "$(command_request a consume "$id2" alice agent-1 change_policy "$digest" "$now" 2>&1 || true)"
check "another agent" "$refused" "$(command_request a consume "$id2" alice agent-2 update "$digest" "$now" 2>&1 || true)"
check "another requester (party B issuing A's request)" "$refused" "$(command_request a consume "$id2" mallory agent-1 update "$digest" "$now" 2>&1 || true)"
check "another tenant" "$refused" "$(command_request b consume "$id2" alice agent-1 update "$digest" "$now" 2>&1 || true)"
check "unknown id" "$refused" "$(command_request a consume 00000000000000000000000000000000 alice agent-1 update "$digest" "$now" 2>&1 || true)"
check "expired" "$refused" "$(command_request a consume "$id2" alice agent-1 update "$digest" "$((now + 900))" 2>&1 || true)"
check "from the future" "$refused" "$(command_request a consume "$id2" alice agent-1 update "$digest" "$((now - 6))" 2>&1 || true)"
check "consumed as a shell request" "$refused" "$(shell_request a consume "$id2" alice shell "$now" 2>&1 || true)"
check "consumed as a desktop request" "$refused" "$(shell_request a consume "$id2" alice desktop "$now" 2>&1 || true)"
check "still pending" "pending" "$(sql "SELECT state FROM remote_shell_requests WHERE request_id = '$id2'")"

echo "== attack: 20 concurrent consumes of one request, exactly one winner"
out="$(command_request a create bob agent-1 CHG-3 change_policy "$digest" "change_policy name=base version=3 digest12=aaaaaaaaaaaa" "$now")"
id3="$(awk '{print $2}' <<<"$out")"
for i in $(seq 20); do
    command_request a consume "$id3" bob agent-1 change_policy "$digest" "$now" >"$WORK/consume-$i.out" 2>&1 &
done
wait
check "exactly one winner" "1" "$(cat "$WORK"/consume-*.out | grep -c '^consumed')"
check "nineteen refused" "19" "$(cat "$WORK"/consume-*.out | grep -c "^$refused")"

echo "== attack: hostile fields are refused before the store"
check "digest in capitals" "field \`digest\` is outside its grammar" "$(command_request a create alice agent-1 CHG-1 update "${digest^^}" "$summary" "$now" 2>&1 || true)"
check "digest of 63" "field \`digest\` is outside its grammar" "$(command_request a create alice agent-1 CHG-1 update "${digest:1}" "$summary" "$now" 2>&1 || true)"
check "action with a dash" "field \`action\` is outside its grammar" "$(command_request a create alice agent-1 CHG-1 up-date "$digest" "$summary" "$now" 2>&1 || true)"
check "summary with a newline" "field \`summary\` is outside its grammar" "$(command_request a create alice agent-1 CHG-1 update "$digest" $'a\nb' "$now" 2>&1 || true)"
check "summary of 10000 bytes" "field \`summary\` is outside its grammar" "$(command_request a create alice agent-1 CHG-1 update "$digest" "$(head -c 10000 /dev/zero | tr '\0' a)" "$now" 2>&1 || true)"
check "agent with a leading dash" "field \`asset\` is outside its grammar" "$(command_request a create alice -x CHG-1 update "$digest" "$summary" "$now" 2>&1 || true)"
check "no row for them" "0" "$(sql "SELECT count(*) FROM remote_shell_requests WHERE command_action = 'up-date' OR asset = '-x'")"

echo "== attack: the CHECK refuses a shell row with a binding, a command row without or with a bad one, and the old function a command"
check "command row without a binding" "1" "$(sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at) VALUES ('a', '$(printf 'c%.0s' $(seq 32))', 'command', 'u', 'h', 't', 1)" 2>&1 | grep -c 'violates check')"
check "command row with a short digest" "1" "$(sql "INSERT INTO remote_shell_requests VALUES ('a', '$(printf 'd%.0s' $(seq 32))', 'command', 'u', 'h', 't', 1, 'pending', 'update', 'abc', 's')" 2>&1 | grep -c 'violates check')"
check "command row with a newline summary" "1" "$(sql "INSERT INTO remote_shell_requests VALUES ('a', '$(printf 'd%.0s' $(seq 32))', 'command', 'u', 'h', 't', 1, 'pending', 'update', '$digest', E'a\\nb')" 2>&1 | grep -c 'violates check')"
check "shell row with a binding" "1" "$(sql "INSERT INTO remote_shell_requests VALUES ('a', '$(printf 'e%.0s' $(seq 32))', 'shell', 'u', 'h', 't', 1, 'pending', 'update', '$digest', 's')" 2>&1 | grep -c 'violates check')"
check "old function cannot make a command" "1" "$(sql "SELECT out_status FROM remote_shell_request_create('a', '$(printf 'f%.0s' $(seq 32))', 'command', 'u', 'h', 't', $now, 900, 100, 100, 100, 86400)" 2>&1 | grep -c 'violates check')"
check "no row from those" "0" "$(sql "SELECT count(*) FROM remote_shell_requests WHERE request_id ~ '^[cdef]{32}$'")"

echo "== attack: the new columns are write-once (trigger)"
for column in "command_action = 'change_policy'" "command_digest = '$other_digest'" "command_summary = 'x'" "asset = 'agent-2'" "kind = 'shell'"; do
    check "update of $column refused" "1" "$(sql "UPDATE remote_shell_requests SET $column WHERE request_id = '$id2'" 2>&1 | grep -c 'written once\|violates check')"
done
check "state back to pending refused" "1" "$(sql "UPDATE remote_shell_requests SET state = 'pending' WHERE request_id = '$id'" 2>&1 | grep -c 'written once')"
check "binding unchanged" "update|$digest|$summary" "$(sql "SELECT command_action || '|' || command_digest || '|' || command_summary FROM remote_shell_requests WHERE request_id = '$id2'")"
check "delete refused" "1" "$(sql "DELETE FROM remote_shell_requests" 2>&1 | grep -c 'never deleted')"

echo "== attack: the requester cap through the command function, 20 concurrent creates"
for i in $(seq 20); do command_request d create dave agent-1 CHG-1 update "$digest" "$summary" "$now" >"$WORK/cap-$i.out" 2>&1 & done
wait
check "eight pass" "8" "$(cat "$WORK"/cap-*.out | grep -c '^created')"
check "twelve refused by name" "12" "$(cat "$WORK"/cap-*.out | grep -c '^the requester holds too many pending requests')"
for i in $(seq 20); do
    sql "SELECT out_status FROM remote_shell_command_request_create('e', md5('t$i'), 'user$i', 'agent-1', 'CHG-1', 'update', '$digest', 's', $now, 900, 100, 3, 100, 86400)" >"$WORK/tenant-$i.out" 2>&1 &
done
wait
check "tenant cap 3: three created" "3" "$(cat "$WORK"/tenant-*.out | grep -c '^created')"
check "tenant cap 3: seventeen refused" "17" "$(cat "$WORK"/tenant-*.out | grep -c '^tenant_full')"
for i in $(seq 20); do
    sql "SELECT out_status FROM remote_shell_command_request_create('f', md5('t$i'), 'user$i', 'agent-1', 'CHG-1', 'update', '$digest', 's', $now, 900, 100, 100, 4, 86400)" >"$WORK/day-$i.out" 2>&1 &
done
wait
check "day cap 4: four created" "4" "$(cat "$WORK"/day-*.out | grep -c '^created')"
check "day cap 4: sixteen refused" "16" "$(cat "$WORK"/day-*.out | grep -c '^day_full')"

echo "== plans under stale statistics: 20000 rows of other tenants, 10 command rows of tenant p, no ANALYZE"
sql "ALTER TABLE remote_shell_requests SET (autovacuum_enabled = false)"
sql "INSERT INTO remote_shell_requests SELECT 'noise' || (g % 40), md5(g::text), 'command', 'user' || (g % 500), 'agent-1', 'CHG-1', $now - (g % 80000), 'used', 'update', '$digest', 's' FROM generate_series(1, 20000) g"
sql "INSERT INTO remote_shell_requests SELECT 'p', md5('p' || g), 'command', 'pat', 'agent-1', 'CHG-1', $now - g, 'used', 'update', '$digest', 's' FROM generate_series(1, 10) g"
check "no statistics yet" "0" "$(sql "SELECT count(*) FROM pg_stat_user_tables WHERE relname = 'remote_shell_requests' AND last_analyze IS NOT NULL")"
plans="$(psql "${psql_args[@]}" <<SQL
SET plan_cache_mode = force_generic_plan;
PREPARE consume (text, text, text, text, text, text, bigint, bigint, bigint) AS UPDATE remote_shell_requests SET state = 'used' WHERE tenant = \$1 AND request_id = \$2 AND state = 'pending' AND requester = \$3 AND kind = 'command' AND asset = \$4 AND command_action = \$5 AND command_digest = \$6 AND created_at > \$7::bigint - \$8::bigint AND created_at <= \$7::bigint + \$9::bigint RETURNING request_id;
PREPARE read_one (text, text) AS SELECT request_id FROM remote_shell_requests WHERE tenant = \$1 AND request_id = \$2 AND kind = 'command';
BEGIN;
\echo -- consume
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE consume('p', '$(printf 'e%.0s' $(seq 32))', 'pat', 'agent-1', 'update', '$digest', $now, 900, 5);
\echo -- read
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE read_one('p', '$(printf 'e%.0s' $(seq 32))');
ROLLBACK;
SQL
)"
echo "$plans"
check "no sequential scan in any plan" "0" "$(grep -c 'Seq Scan' <<<"$plans" || true)"
check "read rides the primary key" "1" "$(grep -c 'Index Scan using remote_shell_requests_pkey' <<<"$plans" || true)"
check "consume rides the pending index, bounded by the requester" "1" "$(grep -c 'Index Scan using remote_shell_requests_pending' <<<"$plans" || true)"

echo "failures: $failures"
exit "$failures"
