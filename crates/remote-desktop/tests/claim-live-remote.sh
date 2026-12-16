#!/usr/bin/env bash
# Runs on the client VM of a datastore-pair lab, driven by claim-live.sh: state in $WORK, scratch database $DATABASE.
set -uo pipefail

set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
psql_db() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" "$@"; }
sql() { psql_db -c "$1"; }
reg() { "$WORK/rdesk_register" "$WORK/pg.yaml" "$@"; }
clm() { "$WORK/rdesk_claim" "$WORK/pg.yaml" "$@"; }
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
reg setup migrate >/dev/null
now="$(date +%s)"
state_of() { sql "SELECT state FROM remote_desktop_sessions WHERE tenant = '$1' AND session_id = '$(printf '%032x' "$2")'"; }

echo "== 8 parallel claims of one row: exactly one issued, one issued row"
reg t-one open 1 alice pc-1 required "$now" >/dev/null
out="$(clm t-one parallel 1 8 pc-1 "$now")"
check "issued replies" 1 "$(grep -c '^result issued host-1$' <<<"$out" || true)"
check "empty replies" 7 "$(grep -c '^result none$' <<<"$out" || true)"
check "row state" issued "$(state_of t-one 1)"
check "consent word" accepted "$(sql "SELECT consent FROM remote_desktop_sessions WHERE tenant = 't-one'")"

echo "== a restart between commit and reply: the row stays issued and a new process gets nothing"
reg t-two open 2 bob pc-2 required "$now" >/dev/null
check "first process commits" "issued host-1" "$(clm t-two claim 2 pc-2 accepted "$now")"
check "second process gets nothing" none "$(clm t-two claim 2 pc-2 accepted "$now")"
check "row stays issued" issued "$(state_of t-two 2)"

echo "== another agent, another tenant, a missing consent against a required row"
reg t-three open 3 carol pc-3 required "$now" >/dev/null
check "another agent" none "$(clm t-three claim 3 pc-other accepted "$now")"
check "another tenant" none "$(clm t-other claim 3 pc-3 accepted "$now")"
check "row still requested" requested "$(state_of t-three 3)"
check "missing consent refuses" refused "$(clm t-three claim 3 pc-3 missing "$now")"
check "row refused" refused "$(state_of t-three 3)"
reg t-four open 4 dave pc-4 not_required "$now" >/dev/null
check "not_required accepts missing" "issued host-1" "$(clm t-four claim 4 pc-4 missing "$now")"
reg t-five open 5 fay pc-5 required "$now" >/dev/null
check "past the claim window" none "$(clm t-five claim 5 pc-5 accepted "$((now + 1000))")"

echo "== RD6H-A: the RETURNING live_until is issued_at + max_seconds + 5 and is the stored one"
reg t-seven open 7 gil pc-7 required "$now" >/dev/null
check "returning live_until" "live_until $((now + 3600 + 5))" "$(clm t-seven ends 7 pc-7 accepted "$now")"
check "stored live_until" "$((now + 3600 + 5))" "$(sql "SELECT live_until FROM remote_desktop_sessions WHERE tenant = 't-seven' AND session_id = '$(printf '%032x' 7)'")"
check "stored issued_at" "$now" "$(sql "SELECT issued_at FROM remote_desktop_sessions WHERE tenant = 't-seven' AND session_id = '$(printf '%032x' 7)'")"

echo "== the plan before any ANALYZE: 30000 rows of another tenant"
sql "INSERT INTO remote_desktop_sessions (tenant, session_id, requester, asset, agent_id, state, consent_rule, consent, max_seconds, opened_at, live_until, issued_at, closed_at) SELECT 't-bulk', lpad(to_hex(g), 32, '0'), 'u' || g, 'a', 'agent' || g, 'closed', 'not_required', 'missing', 60, 1, 2, 1, 2 FROM generate_series(1, 30000) g"
reg t-six open 6 erin pc-6 required "$now" >/dev/null
plans="$(psql_db <<SQL
BEGIN;
SET plan_cache_mode = force_generic_plan;
PREPARE claim(text, text, text, bigint, bigint, text) AS $(clm t-six sql);
EXPLAIN ANALYZE EXECUTE claim('t-six', '$(printf '%032x' 6)', 'accepted', $now, 5, 'pc-6');
ROLLBACK;
SQL
)"
echo "$plans"
check "the claim is one index scan on the tenant key or the live index" 1 "$(grep -c 'Index Scan using remote_desktop_sessions_\(pkey\|live\)' <<<"$plans")"
check "no sequential scan" 0 "$(grep -c 'Seq Scan' <<<"$plans")"

echo "failures=$failures"
[[ "$failures" -eq 0 ]] || exit 1
