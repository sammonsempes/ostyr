#!/usr/bin/env bash
# Runs on the client VM of a datastore-pair lab, driven by register-live.sh: state in $WORK, scratch database $DATABASE, optional $MIGRATION_FILE (a mutant).
set -uo pipefail

set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
psql_db() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" "$@"; }
sql() { psql_db -c "$1"; }
reg() { "$WORK/rdesk_register" "$WORK/pg.yaml" "$@"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
refuses() {
    local label="$1" expected="$2"
    shift 2
    local output
    output="$("$@" 2>&1)" && { echo "FAIL $label: succeeded: $output"; failures=$((failures + 1)); return; }
    if grep -q -- "$expected" <<<"$output"; then echo "PASS $label: $expected"; else echo "FAIL $label: expected [$expected] got [$output]"; failures=$((failures + 1)); fi
}
count_of() { grep -c "^result $1\$" <<<"$2" || true; }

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

if [[ -n "${MIGRATION_FILE:-}" ]]; then
    psql_db -f "$MIGRATION_FILE" >/dev/null || { echo "FAIL mutant migration does not load"; exit 1; }
else
    reg setup migrate >/dev/null
fi
now="$(date +%s)"
window=185
skew=5
session() { printf '%032x' "$1"; }

echo "== 8 parallel opens of one account: exactly 2 succeed"
out="$(reg t-account parallel 8 same "$now")"
check "opened" 2 "$(count_of Opened "$out")"
check "account cap" 6 "$(count_of AccountCap "$out")"
check "rows" 2 "$(sql "SELECT count(*) FROM remote_desktop_sessions WHERE tenant = 't-account'")"

echo "== 20 parallel opens of one tenant (distinct accounts and devices): exactly 16 succeed"
out="$(reg t-tenant parallel 20 distinct "$now")"
check "opened" 16 "$(count_of Opened "$out")"
check "tenant cap" 4 "$(count_of TenantCap "$out")"
check "rows" 16 "$(sql "SELECT count(*) FROM remote_desktop_sessions WHERE tenant = 't-tenant'")"

echo "== the per-tenant lock is a 64-bit key: t177 and t134473 share a 32-bit hash"
check "the two tenants collide on hashtext" "t" "$(sql "SELECT hashtext('remote_desktop_open/t177') = hashtext('remote_desktop_open/t134473')")"
psql_db -c "BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('remote_desktop_open/t177', 0::bigint)); SELECT pg_sleep(60); COMMIT" >/dev/null 2>&1 &
holder=$!
for _ in $(seq 1 60); do
    [[ "$(sql "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted")" -ge 1 ]] && break
    sleep 0.5
done
reg t177 open 1 alice agent1 required "$now" >"$WORK/blocked.out" 2>&1 &
blocked=$!
for _ in $(seq 1 60); do
    [[ "$(sql "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND wait_event = 'advisory'")" -ge 1 ]] && break
    sleep 0.5
done
check "t177 waits on its own lock" 1 "$(sql "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND wait_event = 'advisory'")"
check "t134473 is not held by the t177 lock" "opened 1" "$(timeout 30 "$WORK/rdesk_register" "$WORK/pg.yaml" t134473 open 1 alice agent1 required "$now" 2>&1)"
sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(60)%' AND pid <> pg_backend_pid()" >/dev/null
wait "$holder" 2>/dev/null
wait "$blocked" 2>/dev/null
check "t177 opened once released" "opened 1" "$(cat "$WORK/blocked.out")"

echo "== states, edges and the consent rule"
tenant=t-edges
reg $tenant open 1 alice agent1 required "$now" >/dev/null
refuses "consent refused on a required rule" "not in the state" reg $tenant issue 1 refused "$now"
refuses "consent missing on a required rule" "not in the state" reg $tenant issue 1 missing "$now"
refuses "requested row cannot be closed" "not in the state" reg $tenant close 1 "$now"
check "issue accepted" "issued 1" "$(reg $tenant issue 1 accepted "$((now + 1))")"
check "issued window" "$((now + 1 + 3600 + skew))" "$(sql "SELECT live_until FROM remote_desktop_sessions WHERE tenant = '$tenant' AND session_id = '$(session 1)'")"
refuses "issued twice" "not in the state" reg $tenant issue 1 accepted "$now"
refuses "refuse after issue" "not in the state" reg $tenant refuse 1 rejected
check "close" "closed 1" "$(reg $tenant close 1 "$((now + 2))")"
refuses "reissue after close" "not in the state" reg $tenant issue 1 accepted "$now"
refuses "close twice" "not in the state" reg $tenant close 1 "$now"
reg $tenant open 2 alice agent2 not_required "$now" >/dev/null
check "not_required with a refused word issues" "issued 2" "$(reg $tenant issue 2 refused "$now")"
reg $tenant open 3 alice agent3 required "$now" >/dev/null
refuses "issue at the claim deadline" "not in the state" reg $tenant issue 3 accepted "$((now + window))"
check "issue just before the deadline" "issued 3" "$(reg $tenant issue 3 accepted "$((now + window - 1))")"
reg $tenant open 4 bob agent4 required "$now" >/dev/null
check "refuse" "refused 4" "$(reg $tenant refuse 4 consent_refused)"
refuses "issue a refused row" "not in the state" reg $tenant issue 4 accepted "$now"
refuses "another tenant reads the id" "no such session" reg t-other get 1
refuses "another tenant issues the id" "no such session" reg t-other issue 1 accepted "$now"
refuses "an unknown id" "no such session" reg $tenant issue 99 accepted "$now"
refuses "a malformed id never reaches the store" "digit" reg $tenant get "zz"

reg $tenant open 5 carol agent5 required "$now" >/dev/null
echo "== the table refuses what the functions never do"
refuses "requested to closed in SQL" "state edge" psql_db -c "UPDATE remote_desktop_sessions SET state = 'closed', closed_at = 1, issued_at = 1, consent = 'accepted' WHERE tenant = 't-edges' AND session_id = '$(session 5)'"
refuses "closed back to issued in SQL" "state edge" psql_db -c "UPDATE remote_desktop_sessions SET state = 'issued', closed_at = NULL WHERE tenant = 't-edges' AND session_id = '$(session 1)'"
refuses "the agent never changes" "never change" psql_db -c "UPDATE remote_desktop_sessions SET agent_id = 'other' WHERE tenant = 't-edges' AND session_id = '$(session 3)'"
refuses "the consent rule never changes" "never change" psql_db -c "UPDATE remote_desktop_sessions SET consent_rule = 'not_required' WHERE tenant = 't-edges' AND session_id = '$(session 3)'"
ride="state = 'issued', issued_at = 2, consent = 'accepted', live_until = 100"
for change in "tenant = 't-edges2'" "session_id = '$(session 98)'" "requester = 'mallory'" "asset = 'other-host'" "opened_at = 2" "max_seconds = 61"; do
    column="${change%% =*}"
    refuses "$column never changes" "never change" psql_db -c "UPDATE remote_desktop_sessions SET $change WHERE tenant = 't-edges' AND session_id = '$(session 5)'"
    refuses "$column never changes on a legal requested to issued edge" "never change" \
        psql_db -c "UPDATE remote_desktop_sessions SET $ride, $change WHERE tenant = 't-edges' AND session_id = '$(session 5)'"
done
refuses "close before the issue time" "closed_order" psql_db -c "UPDATE remote_desktop_sessions SET state = 'closed', closed_at = 1 WHERE tenant = 't-edges' AND session_id = '$(session 3)'"
refuses "mark_closed before the issue time" "integrity constraint" reg t-edges close 3 "$((now - 1))"
refuses "delete" "never deleted" psql_db -c "DELETE FROM remote_desktop_sessions WHERE tenant = 't-edges'"
refuses "truncate" "never deleted" psql_db -c "TRUNCATE remote_desktop_sessions"
refuses "a row without its consent rule" "null value" psql_db -c "INSERT INTO remote_desktop_sessions (tenant, session_id, requester, asset, agent_id, state, max_seconds, opened_at, live_until) VALUES ('t-x', '$(session 7)', 'a', 'h', 'ag', 'requested', 60, 1, 100)"
refuses "a requested row with a long window" "window" psql_db -c "INSERT INTO remote_desktop_sessions (tenant, session_id, requester, asset, agent_id, state, consent_rule, max_seconds, opened_at, live_until) VALUES ('t-x', '$(session 7)', 'a', 'h', 'ag', 'requested', 'required', 60, 1, 1000)"
refuses "an agent id with a dot" "agent_grammar" psql_db -c "INSERT INTO remote_desktop_sessions (tenant, session_id, requester, asset, agent_id, state, consent_rule, max_seconds, opened_at, live_until) VALUES ('t-x', '$(session 7)', 'a', 'h', 'a.b', 'requested', 'required', 60, 1, 100)"

insert_row() { psql_db -c "INSERT INTO remote_desktop_sessions (tenant, session_id, requester, asset, agent_id, state, consent_rule, max_seconds, opened_at, live_until) VALUES ('$1', '$(session 8)', '$2', 'h', 'ag', 'requested', 'required', 60, 1, 100)"; }
refuses "a requester with a leading dash" "requester_grammar" insert_row t-x '-x'
refuses "a non-ASCII requester with a leading dash" "requester_grammar" insert_row t-x '-té x'
refuses "a tenant with a leading dash" "tenant_grammar" insert_row '-t' a
refuses "a non-ASCII tenant" "tenant_grammar" insert_row 'té' a
refuses "an empty tenant" "tenant_grammar" insert_row '' a
refuses "a 65 byte tenant" "tenant_grammar" insert_row "a$(printf 'b%.0s' $(seq 1 64))" a

echo "== a slot frees only after the deadline and the skew"
tenant=t-expiry
reg $tenant open 1 alice agent1 required "$now" >/dev/null
refuses "device busy one second before the slot ends" "already holds a live desktop" reg $tenant open 2 bob agent1 required "$((now + window + skew - 1))"
check "device free at the slot end" "opened 2" "$(reg $tenant open 2 bob agent1 required "$((now + window + skew))")"
reg $tenant issue 2 accepted "$((now + window + skew))" >/dev/null
reg $tenant close 2 "$((now + window + skew + 1))" >/dev/null
check "a closed row never counts" "opened 3" "$(reg $tenant open 3 bob agent2 required "$((now + window + skew + 1))")"

echo "== the device cap and a repeated id"
tenant=t-device
reg $tenant open 1 alice agent1 required "$now" >/dev/null
refuses "second desktop on one device" "already holds a live desktop" reg $tenant open 2 bob agent1 required "$now"
refuses "repeated session id" "already registered" reg $tenant open 1 bob agent9 required "$now"

echo "== pages and cursors"
out="$(reg t-tenant page 5)"
check "first page" "rows=5" "$(grep -o 'rows=[0-9]*' <<<"$out")"
cursor="$(sed -n 's/.*next=Some("\([^"]*\)").*/\1/p' <<<"$out")"
check "cursor is shell-inert" "" "$(tr -d 'A-Za-z0-9._~%-' <<<"$cursor")"
check "second page" "rows=5" "$(reg t-tenant page 5 "$cursor" | grep -o 'rows=[0-9]*')"
refuses "a shell-active cursor" "cursor is malformed" reg t-tenant page 5 '1;id.x'
check "another tenant sees none of it" "rows=0" "$(reg t-other page 5 | grep -o 'rows=[0-9]*')"

echo "== plans on a fresh tenant before any ANALYZE"
sql "INSERT INTO remote_desktop_sessions (tenant, session_id, requester, asset, agent_id, state, consent_rule, max_seconds, opened_at, live_until) SELECT 'bulk', md5(g::text), 'u' || g, 'h', 'a' || g, 'requested', 'required', 60, 1, 100 FROM generate_series(1, 30000) g" >/dev/null
echo "analyze state: $(sql "SELECT coalesce(last_analyze::text, 'never') || '/' || coalesce(last_autoanalyze::text, 'never') FROM pg_stat_user_tables WHERE relname = 'remote_desktop_sessions'")"
plans="$(psql_db <<SQL
SET plan_cache_mode = force_generic_plan;
PREPARE live_count(text, bigint) AS SELECT count(*), count(*) FILTER (WHERE requester = 'x'), count(*) FILTER (WHERE agent_id = 'y') FROM remote_desktop_sessions WHERE tenant = \$1 AND state IN ('requested', 'issued') AND live_until > \$2;
EXPLAIN ANALYZE EXECUTE live_count('t-fresh', 1);
PREPARE by_id(text, text) AS SELECT * FROM remote_desktop_sessions WHERE tenant = \$1 AND session_id = \$2;
EXPLAIN ANALYZE EXECUTE by_id('t-fresh', '$(session 1)');
PREPARE page(text, bigint) AS SELECT session_id FROM remote_desktop_sessions WHERE tenant = \$1 AND (opened_at, session_id) < (\$2, 'ff') ORDER BY opened_at DESC, session_id DESC LIMIT 6;
EXPLAIN ANALYZE EXECUTE page('t-fresh', 99);
SQL
)"
echo "$plans"
check "no sequential scan in any plan" 0 "$(grep -c 'Seq Scan' <<<"$plans")"
check "the count uses the partial index" 1 "$(grep -c 'remote_desktop_sessions_live' <<<"$plans")"

echo "failures=$failures"
[[ "$failures" -eq 0 ]] || exit 1
