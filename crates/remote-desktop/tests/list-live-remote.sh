#!/usr/bin/env bash
# Runs on the client VM, driven by list-live.sh: state in $WORK, scratch database $DATABASE.
set -uo pipefail

set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
psql_db() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" "$@"; }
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
chmod +x "$WORK/rd_list"
mkdir -m 700 "$WORK/out"
report="$("$WORK/rd_list" "$WORK/pg.yaml" "$WORK/out" 2>&1)"
echo "$report"
check "both migrations apply" "1" "$(grep -c '^migrations applied=2$' <<<"$report")"
check "alice sees exactly her own 3 rows" "1" "$(grep -c '^list user=alice status=200 rows=3 own=true$' <<<"$report")"
check "bob sees exactly his own 3 rows" "1" "$(grep -c '^list user=bob status=200 rows=3 own=true$' <<<"$report")"
check "a forged requester is a 400 for both" "2" "$(grep -c '^forged user=[a-z]* status=400 body={"error":{"code":"bad_request"' <<<"$report")"
check "three pages of one row walk three distinct rows" "1" "$(grep -c '^paged_rows=3 distinct=3$' <<<"$report")"
check "the last page has no cursor" "1" "$(grep -c '^page=2 status=200 cursor=$' <<<"$report")"
check "every cursor is digits, a dot and hex" "0" "$(grep '^page=[01] ' <<<"$report" | grep -vc '^page=[01] status=200 cursor=[0-9]\+\.[0-9a-f]\{32\}$')"
check "a foreign session id as cursor keeps the caller's rows" "1" "$(grep -c "^foreign_cursor status=200 requesters=\[\"alice\", \"alice\", \"alice\"\]$" <<<"$report")"
check "no permission is a 403" "1" "$(grep -c '^no_permission status=403$' <<<"$report")"
check "the other tenant's rows never appear" "0" "$(cat "$WORK"/out/alice.json "$WORK"/out/bob.json | grep -c 'labother')"
check "no agent, consent or secret field is served" "0" "$(cat "$WORK"/out/alice.json "$WORK"/out/bob.json | grep -ci 'agent\|consent\|refusal\|password\|token\|peer\|key_id')"
check "alice's rows hold no bob row" "0" "$(grep -c '"requester":"bob"' "$WORK/out/alice.json")"

psql_db -c "INSERT INTO remote_desktop_sessions (tenant, session_id, requester, asset, agent_id, state, consent_rule, refusal_reason, max_seconds, opened_at, live_until)
    SELECT 'plantenant', lpad(to_hex(g), 32, '0'), CASE WHEN g <= 3 THEN 'caller' ELSE 'other' END, 'host-1', 'agent-1', 'refused', 'required', 'rejected', 3600, 1800000000 + g, 1800000000 + g + 100
    FROM generate_series(1, 10003) AS g"
analyzed="$(psql_db -c "SELECT count(*) FROM pg_stat_user_tables WHERE relname = 'remote_desktop_sessions' AND (last_analyze IS NOT NULL OR last_autoanalyze IS NOT NULL)")"
check "no ANALYZE ran on the table" "0" "$analyzed"
own_sql="SELECT session_id, requester, asset, agent_id, state, consent_rule, consent, refusal_reason, max_seconds, opened_at, live_until, issued_at, closed_at FROM remote_desktop_sessions WHERE tenant = \$1 AND requester = \$3 AND (\$2 = '' OR asset = \$2) ORDER BY opened_at DESC, session_id DESC LIMIT \$4"
after_sql="SELECT session_id FROM remote_desktop_sessions WHERE tenant = \$1 AND requester = \$3 AND (\$2 = '' OR asset = \$2) AND (opened_at, session_id) < (\$5, \$6) ORDER BY opened_at DESC, session_id DESC LIMIT \$4"
plan_of() {
    local mode="$1" statement="$2" call="$3"
    psql_db <<SQL
SET plan_cache_mode = $mode;
PREPARE own(text, text, text, bigint) AS $own_sql;
PREPARE own_after(text, text, text, bigint, bigint, text) AS $after_sql;
EXPLAIN (ANALYZE, BUFFERS) EXECUTE $statement($call);
SQL
}
for mode in auto force_generic_plan; do
    for pair in "own|'plantenant','','caller',51" "own_after|'plantenant','','caller',51,1800000010,'00000000000000000000000000000002'"; do
        statement="${pair%%|*}"
        plan="$(plan_of "$mode" "$statement" "${pair#*|}")"
        echo "--- plan $statement $mode (index present) ---"
        echo "$plan"
        check "plan $statement $mode uses the (tenant, requester) index condition" "1" "$(grep -c 'Index Cond: .*tenant.*requester\|Index Cond: .*requester.*tenant' <<<"$plan" | sed 's/^[2-9]/1/')"
        check "plan $statement $mode names the new index" "1" "$(grep -c 'remote_desktop_sessions_requester_list' <<<"$plan" | sed 's/^[2-9]/1/')"
        rows_removed="$(grep -o 'Rows Removed by Filter: [0-9]*' <<<"$plan" | awk '{sum += $NF} END {print sum + 0}')"
        check "plan $statement $mode filters no other requester's row" "0" "$rows_removed"
    done
done
psql_db -c "DROP INDEX remote_desktop_sessions_requester_list"
mutant_plan="$(plan_of auto own "'plantenant','','caller',51")"
echo "--- plan without the index (mutant) ---"
echo "$mutant_plan"
check "without the index the plan filters other rows (the proof can fail)" "1" "$(grep -o 'Rows Removed by Filter: [0-9]*' <<<"$mutant_plan" | awk '$NF >= 1000 {n = 1} END {print n + 0}')"
exit "$failures"
