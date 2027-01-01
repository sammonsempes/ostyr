#!/usr/bin/env bash
# Usage: crates/alerts/tests/playbook-queue-live.sh <lab-state-dir> [<migrations-dir>]
# Live check of the playbooks queue on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the migrations of this crate, its insert, feed and
# acknowledge statements, in a scratch database of the datastore VM. A second argument names another migrations directory (a mutant of 012).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lab_state="${1:?usage: playbook-queue-live.sh <lab-state-dir> [<migrations-dir>]}"
migrations="${2:-$here/migrations}"
read -r _ user address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$address" ]] || { echo "a datastore VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
stage="$(mktemp -d -p "$here/../../target")"
trap 'rm -rf "$stage"' EXIT
{ cat "$migrations"/0*.sql; } >"$stage/schema.sql"
{
    printf 'PREPARE put AS\n'
    cat "$migrations/insert.sql"
    printf ';\n'
    python3 -I - "$here/src/store.rs" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
for name, const in (("feed", "PLAYBOOK_FEED_SQL"), ("ack", "PLAYBOOK_ACK_SQL")):
    body = re.search(r'pub const %s: &str = "(.*?)";' % const, text, re.S).group(1)
    print("PREPARE %s AS %s;" % (name, re.sub(r"\\\n\s*", "", body)))
PY
} >"$stage/prepare.sql"
remote_dir="$(ssh -n "${ssh_options[@]}" "$user@$address" 'mktemp -d')"
scp "${ssh_options[@]}" "$stage/schema.sql" "$stage/prepare.sql" "$user@$address:$remote_dir/" >/dev/null

timeout 900 ssh "${ssh_options[@]}" "$user@$address" "cd '$remote_dir' && chmod 755 . && bash -s" <<'REMOTE'
set -euo pipefail
base="queue_$$"
work="$PWD"
as_admin() { sudo -u postgres psql -X -q -At -v ON_ERROR_STOP=1 "$@"; }
as_admin -c "CREATE DATABASE $base"
trap 'as_admin -c "DROP DATABASE IF EXISTS $base WITH (FORCE)"; rm -rf "$work"' EXIT
sql() { as_admin -d "$base" "$@"; }
sql -1 -f schema.sql
sql >/dev/null <<'SQL'
ALTER TABLE playbook_outbox SET (autovacuum_enabled = off);
CREATE SEQUENCE made;
CREATE FUNCTION old_lines(t text, n int, age interval) RETURNS void LANGUAGE sql AS
    $$ INSERT INTO playbook_outbox (tenant, id, queued_at) SELECT t, 'old-' || lpad((n - i)::text, 7, '0'), now() - age FROM generate_series(1, n) i $$;
CREATE FUNCTION batch(n int) RETURNS text LANGUAGE sql AS
    $$ WITH one AS (SELECT nextval('made') AS k)
       SELECT jsonb_agg(jsonb_build_object('id', encode(sha256((k || '/' || i)::bytea), 'hex'), 'rule_id', 'r' || k, 'rule_title', 't', 'severity', 'low',
           'event_time', 'e', 'created', i, 'event_ids', '["e"]'::jsonb, 'summary', '{}', 'summary_truncated', false, 'summary_original_bytes', 2))::text
       FROM one, generate_series(1, n) i $$;
SQL
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
session() { { echo "SET statement_timeout = '20s';"; cat prepare.sql; cat; } | timeout 60 sudo -u postgres psql -X -q -At -v ON_ERROR_STOP=1 -d "$base" 2>&1; }
put() { session <<<"$(printf "SELECT batch(%s) AS doc \\\\gset\nEXECUTE put('%s', :'doc');\n" "$2" "$1")"; }
old() { sql -c "SELECT count(*) FROM playbook_outbox WHERE tenant = '$1' AND id LIKE 'old-%'"; }
stored() { sql -c "SELECT (SELECT count(*) FROM alerts WHERE tenant = '$1'), (SELECT count(*) FROM playbook_outbox WHERE tenant = '$1' AND id NOT LIKE 'old-%')"; }
aged() {
    session <<<"$(printf "SET timezone = '%s';\nSELECT batch(1) AS doc \\\\gset\nBEGIN;\nSELECT old_lines('%s', 1, '%s');\nEXECUTE put('%s', :'doc');\nCOMMIT;\n" "${3:-UTC}" "$1" "$2" "$1")" >/dev/null
    old "$1"
}

echo "--- the age"
check "6 days 23 hours stays" 1 "$(aged a1 '604800 seconds -1 hour')"
check "7 days stays" 1 "$(aged a2 '604800 seconds')"
check "7 days and 0.4 second stays, the service still reads it as 7 days" 1 "$(aged a3 '604800.4 seconds')"
check "7 days and one second leaves" 0 "$(aged a4 '604801 seconds')"
shifted="S0D,J$(date -u -d '3 days ago' +%-j),J$(date -u -d '60 days' +%-j)"
check "6 days 23 hours 30 stays when the clock of the session jumped an hour this week ($shifted)" 1 "$(aged a5 '603000 seconds' "$shifted")"

echo "--- the count, the order, the tenant"
sql -c "SELECT old_lines('b1', 10, '8 days')" >/dev/null
for _ in 1 2 3 4 5; do put b1 1 >/dev/null; done
check "10 old lines and 5 inserts" "0 5|5" "$(old b1) $(stored b1)"
sql -c "INSERT INTO playbook_outbox (tenant, id, seq, queued_at) OVERRIDING SYSTEM VALUE SELECT 'b2', 'old-' || i, -i, now() - interval '8 days' FROM generate_series(1, 5) i" >/dev/null
sql -c "SELECT old_lines('b3', 5, '8 days')" >/dev/null
left="SELECT string_agg(seq::text, ',' ORDER BY seq) FROM playbook_outbox WHERE tenant = 'b2' AND seq < 0"
check "the smallest seq leaves first, whatever the index" "1 -3,-2,-1" \
    "$(session <<<"$(printf "SELECT batch(1) AS doc \\gset\nBEGIN;\nDROP INDEX playbook_outbox_by_seq;\nEXECUTE put('b2', :'doc');\n%s;\nROLLBACK;\n" "$left")" | paste -sd' ')"
check "the insert answers one new alert" 1 "$(put b2 1)"
check "5 old lines and 1 insert, the smallest seq left first" "-3,-2,-1" "$(sql -c "$left")"
check "the lines of another tenant stay" 5 "$(old b3)"

echo "--- a line held by another transaction"
sql -c "SELECT old_lines('c1', 5, '8 days')" >/dev/null
coproc HOLD { timeout 120 sudo -u postgres psql -X -q -At -d "$base" 2>&1; }
hold_pid=$HOLD_PID
hold_said() { read -r -t 30 -u "${HOLD[0]}" answer || answer="no answer"; }
printf "BEGIN;\nSELECT count(*) FROM (SELECT 1 FROM playbook_outbox WHERE tenant = 'c1' ORDER BY seq LIMIT 2 FOR UPDATE) h;\n" >&"${HOLD[1]}"
hold_said
check "two lines are held" 2 "$answer"
check "the insert ends while they are held" 1 "$(put c1 1)"
check "the held lines stay, the two next ones left" "old-0000000,old-0000003,old-0000004" "$(sql -c "SELECT string_agg(id, ',' ORDER BY id) FROM playbook_outbox WHERE tenant = 'c1' AND id LIKE 'old-%'")"
printf "ROLLBACK;\nBEGIN;\nDELETE FROM playbook_outbox WHERE tenant = 'c1';\nSELECT 'deleted';\n" >&"${HOLD[1]}"
hold_said
check "every line is being deleted by another transaction" deleted "$answer"
check "the insert ends" 1 "$(put c1 1)"
printf 'COMMIT;\n\\q\n' >&"${HOLD[1]}"
wait "$hold_pid" || true
check "both alerts are stored, the last one is queued" "0 2|1" "$(old c1) $(stored c1)"

echo "--- the playbooks read and acknowledge"
put d1 30 >/dev/null
round() {
    session <<<"$(printf "CREATE TEMP TABLE page (id, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, seq, age, tid) AS EXECUTE feed('%s', '500');\nSELECT count(*), count(*) FILTER (WHERE c1 LIKE 'r%%' AND age = '0') FROM page;\n%s\nSELECT jsonb_agg(id)::text AS ids, jsonb_agg(tid)::text AS tids FROM page \\\\gset\nEXECUTE ack('%s', :'ids', :'tids');\n" "$1" "${2:-}" "$1")" | paste -sd' '
}
check "30 read with their alert, 30 acknowledged" "30|30 30" "$(round d1)"
check "nothing is left" "30|0" "$(stored d1)"
sql -c "SELECT old_lines('d2', 3, '8 days')" >/dev/null
check "two lines leave between the read and the acknowledgement: one row, no error" "3|0 1" \
    "$(round d2 "INSERT INTO alerts SELECT 'd2', repeat('a', 64), 'r', 't', 'low', 'e', 1, NULL, NULL, '[]', '{}', false, 2;")"

echo "--- dates no clock gives, a clock set back"
sql -c "SELECT old_lines('e1', 1, '-2 days'); SELECT old_lines('e2', 1, '8 days')" >/dev/null
sql -c "INSERT INTO playbook_outbox (tenant, id, queued_at) VALUES ('e3', 'old-a', 'infinity'), ('e4', 'old-a', '-infinity')"
check "a line of the day after tomorrow stays, the alert is stored" "1 1 1|1" "$(put e1 1) $(old e1) $(stored e1)"
check "infinity stays, the alert is stored" "1 1 1|1" "$(put e3 1) $(old e3) $(stored e3)"
check "minus infinity leaves, the alert is stored" "1 0 1|1" "$(put e4 1) $(old e4) $(stored e4)"

echo "--- search_path and rights"
check "a temporary table of the same name is never touched" "1 1" "$(session <<<"$(printf "CREATE TEMP TABLE playbook_outbox (LIKE public.playbook_outbox INCLUDING ALL);\nINSERT INTO pg_temp.playbook_outbox (tenant, id, queued_at) OVERRIDING USER VALUE VALUES ('e2', 'old-t', now() - interval '9 days');\nSELECT batch(1) AS doc \\\\gset\nEXECUTE put('e2', :'doc');\nSELECT count(*) FROM pg_temp.playbook_outbox;\n")" | paste -sd' ')"
check "and the line of the real one left" 0 "$(old e2)"
sql -c "CREATE ROLE ${base}_few; GRANT INSERT ON alerts, alert_outbox, playbook_outbox TO ${base}_few; GRANT SELECT ON alerts TO ${base}_few; GRANT ALL ON alert_rule_budget TO ${base}_few"
few() { session <<<"$(printf "SELECT batch(1) AS doc \\\\gset\nSET ROLE %s;\nEXECUTE put('f1', :'doc');\n" "${base}_few")" || true; }
check "a role that may only insert is refused" 1 "$(few | grep -c 'permission denied for table playbook_outbox')"
sql -c "GRANT SELECT, UPDATE, DELETE ON playbook_outbox TO ${base}_few"
check "with SELECT, UPDATE and DELETE it inserts" 1 "$(few)"
sql -c "DROP OWNED BY ${base}_few; DROP ROLE ${base}_few"

echo "--- the rows read by one insert, statistics of an empty table, never analysed since"
plan() {
    session <<<"$(printf "%s\nSELECT batch(1) AS doc \\\\gset\nLOAD 'auto_explain';\nSET auto_explain.log_min_duration = 0;\nSET auto_explain.log_analyze = on;\nSET auto_explain.log_buffers = on;\nSET auto_explain.log_nested_statements = on;\nSET client_min_messages = log;\nEXECUTE put('%s', :'doc');\n" "${2:-}" "$1")" | sed -n '/WITH head AS/,/LOG: /p' | sed '$d'
}
most_rows() { grep -oE 'actual time=[^ ]+ rows=[0-9]+|Rows Removed by [A-Za-z ]+: [0-9]+' <<<"$1" | grep -oE '[0-9]+$' | sort -n | tail -1; }
sql -c "TRUNCATE playbook_outbox" -c "ANALYZE playbook_outbox" -c "SELECT old_lines('g1', 100000, '1 day')" >/dev/null
young="$(plan g1)"
echo "$young"
check "100 000 young lines: the most rows a step of the plan reads" 2 "$(most_rows "$young")"
check "no young line left" 100000 "$(old g1)"
sql -c "SELECT old_lines('g2', 100000, '8 days')" >/dev/null
backlog="$(plan g2)"
echo "$backlog"
check "100 000 old lines: the most rows a step of the plan reads" 2 "$(most_rows "$backlog")"
sql -c "ANALYZE playbook_outbox"
check "the same with fresh statistics" 2 "$(most_rows "$(plan g1)")"

sql -c "TRUNCATE playbook_outbox" -c "ANALYZE playbook_outbox"
early="$(for _ in 1 2 3 4 5 6; do printf "SELECT batch(1) AS doc \\\\gset\nEXECUTE put('g3', :'doc');\n"; done)"
grown="$(plan g3 "$early
SELECT old_lines('g3', 100000, '1 day');")"
check "the plan a session made on an empty queue, 100 000 lines later" 2 "$(most_rows "$grown")"
sql -c "SELECT old_lines('g1', 100000, '1 day'); SELECT old_lines('g2', 99998, '8 days')" >/dev/null

echo "--- a flood"
flood() { local before; before="$(date +%s%N)"; put "$1" 500; echo "    $1: 500 alerts in $((($(date +%s%N) - before) / 1000000)) ms" >&2; }
check "500 alerts on a queue of young lines" 500 "$(flood g1)"
check "500 alerts on 99 998 old lines" 500 "$(flood g2)"
check "1 000 old lines less, 501 alerts stored, the 500 of the flood queued" "98998 501|500" "$(old g2) $(stored g2)"
echo "failures: $failures"
[[ $failures == 0 ]]
REMOTE
