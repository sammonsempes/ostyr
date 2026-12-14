#!/usr/bin/env bash
# Runs on the client VM of a datastore-pair lab, driven by approval-live.sh: state in $WORK, scratch database $DATABASE.
set -euo pipefail

set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
psql_base=(psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE")
sql() { "${psql_base[@]}" -c "$1"; }
request() { "$WORK/rshell_request" "$WORK/pg.yaml" "$@"; }
approval() { "$WORK/rshell_approval" "$WORK/pg.yaml" "$@"; }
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
new_request() { request "$1" create "$2" "$3" host-7 INC-1 "$now" | awk '{print $2}'; }

echo "== happy path"
id="$(new_request a alice shell)"
check "approved" "approved $id by bob at $now" "$(approval a record "$id" shell bob "$now")"
check "stored row copies the request time" "$id|bob|$now|$now" "$(sql "SELECT request_id || '|' || approver || '|' || approved_at || '|' || request_created_at FROM remote_shell_approvals WHERE tenant = 'a'")"
check "evidence lists the approver" "approvals=1 approvers=bob roles=1" "$(approval a evidence "$id" shell "$now")"

echo "== attack: self approval, a duplicate, another tenant, another kind, unknown id, expiry, a used request, the future"
check "the requester approving" "the requester cannot approve their own request" "$(approval a record "$id" shell alice "$now" 2>&1 || true)"
check "the same approver again" "this approver already approved the request" "$(approval a record "$id" shell bob "$now" 2>&1 || true)"
check "another tenant" "the request is not available" "$(approval b record "$id" shell carol "$now" 2>&1 || true)"
check "another kind" "the request is not available" "$(approval a record "$id" desktop carol "$now" 2>&1 || true)"
check "unknown id" "the request is not available" "$(approval a record 00000000000000000000000000000000 shell carol "$now" 2>&1 || true)"
check "expired" "the request is not available" "$(approval a record "$id" shell carol "$((now + 900))" 2>&1 || true)"
check "from the future" "the request is not available" "$(approval a record "$id" shell carol "$((now - 6))" 2>&1 || true)"
check "lookalike approver" "field \`approver\` is outside its grammar" "$(approval a record "$id" shell $'bob\xe3\x85\xa4' "$now" 2>&1 || true)"
check "dash approver" "field \`approver\` is outside its grammar" "$(approval a record "$id" shell -bob "$now" 2>&1 || true)"
check "evidence of another tenant is empty" "approvals=0 approvers= roles=0" "$(approval b evidence "$id" shell "$now")"
check "evidence under another kind is refused" "the approvals belong to a request of another kind" "$(approval a evidence "$id" desktop "$now" 2>&1 || true)"
request a consume "$id" alice shell "$now" >/dev/null
check "a used request" "the request is not available" "$(approval a record "$id" shell carol "$now" 2>&1 || true)"
check "evidence still reads after the use" "approvals=1 approvers=bob roles=1" "$(approval a evidence "$id" shell "$now")"
check "one row only" "1" "$(sql "SELECT count(*) FROM remote_shell_approvals")"

echo "== attack: 20 concurrent approvals by one approver"
id2="$(new_request c alice shell)"
for i in $(seq 20); do
    approval c record "$id2" shell dave "$now" >"$WORK/same-$i.out" 2>&1 &
done
wait
check "one winner" "1" "$(cat "$WORK"/same-*.out | grep -c '^approved')"
check "nineteen duplicates" "19" "$(cat "$WORK"/same-*.out | grep -c '^this approver already approved the request')"
check "one row" "1" "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE tenant = 'c'")"

echo "== attack: 30 concurrent approvals by 30 approvers, the cap is 16"
id3="$(new_request d alice shell)"
for i in $(seq 30); do
    approval d record "$id3" shell "approver-$i" "$now" >"$WORK/cap-$i.out" 2>&1 &
done
wait
check "sixteen approved" "16" "$(cat "$WORK"/cap-*.out | grep -c '^approved')"
check "fourteen refused by name" "14" "$(cat "$WORK"/cap-*.out | grep -c '^the request holds too many approvals')"
check "sixteen rows" "16" "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE tenant = 'd'")"
check "evidence reads sixteen" "approvals=16" "$(approval d evidence "$id3" shell "$now" | cut -d' ' -f1)"
check "the same approver at the cap is a duplicate" "this approver already approved the request" "$(approval d record "$id3" shell approver-1 "$now" 2>&1 || true)"
sql "INSERT INTO remote_shell_approvals VALUES ('d', '$id3', 'approver-17', $now, $now)" >/dev/null
check "17 stored rows are refused by evidence" "the request holds too many approvals" "$(approval d evidence "$id3" shell "$now" 2>&1 || true)"

echo "== attack: the table is write-once, rows leave only through the purge"
check "update refused" "1" "$(sql "UPDATE remote_shell_approvals SET approver = 'x'" 2>&1 | grep -c 'written once')"
check "approved_at rewrite refused" "1" "$(sql "UPDATE remote_shell_approvals SET approved_at = 1" 2>&1 | grep -c 'written once')"
check "truncate refused" "1" "$(sql "TRUNCATE remote_shell_approvals" 2>&1 | grep -c 'written once')"
check "an approval of no request is refused by the foreign key" "1" "$(sql "INSERT INTO remote_shell_approvals VALUES ('d', '$(printf 'e%.0s' $(seq 32))', 'x', 1, 1)" 2>&1 | grep -c 'foreign key')"
check "bad approver refused by the check" "1" "$(sql "INSERT INTO remote_shell_approvals VALUES ('d', '$id3', '-x', 1, 1)" 2>&1 | grep -c 'violates check')"
check "requests are still never deleted" "1" "$(sql "DELETE FROM remote_shell_requests" 2>&1 | grep -c 'never deleted')"

echo "== the purge: batch of 500, one tenant, old rows only"
sql "INSERT INTO remote_shell_requests SELECT 'p', md5('old' || g), 'shell', 'pat', 'host-7', 'INC-1', $now - 5000, 'used' FROM generate_series(1, 600) g"
sql "INSERT INTO remote_shell_approvals SELECT 'p', md5('old' || g), 'ap', $now - 4000, $now - 5000 FROM generate_series(1, 600) g"
sql "INSERT INTO remote_shell_requests SELECT 'q', md5('old' || g), 'shell', 'pat', 'host-7', 'INC-1', $now - 5000, 'used' FROM generate_series(1, 3) g"
sql "INSERT INTO remote_shell_approvals SELECT 'q', md5('old' || g), 'ap', $now - 4000, $now - 5000 FROM generate_series(1, 3) g"
sql "INSERT INTO remote_shell_requests VALUES ('p', md5('edge'), 'shell', 'pat', 'host-7', 'INC-1', $((now - 1025)), 'used'), ('p', md5('young'), 'shell', 'pat', 'host-7', 'INC-1', $((now - 1024)), 'used')"
sql "INSERT INTO remote_shell_approvals VALUES ('p', md5('edge'), 'ap', $now, $((now - 1025))), ('p', md5('young'), 'ap', $now, $((now - 1024)))"
check "first batch is 500" "purged 500" "$(approval p purge "$now")"
check "second batch takes the 100 left and the edge row is kept" "purged 100" "$(approval p purge "$now")"
check "third batch is empty" "purged 0" "$(approval p purge "$now")"
check "the edge and the young rows stay" "2" "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE tenant = 'p'")"
check "the other tenant is untouched" "3" "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE tenant = 'q'")"
check "no request row was deleted" "602" "$(sql "SELECT count(*) FROM remote_shell_requests WHERE tenant = 'p'")"

echo "== plans under stale statistics: 40000 approvals of other tenants, 5 of tenant z, no ANALYZE"
sql "ALTER TABLE remote_shell_approvals SET (autovacuum_enabled = false)"
sql "ALTER TABLE remote_shell_requests SET (autovacuum_enabled = false)"
sql "INSERT INTO remote_shell_requests SELECT 'noise' || (g % 40), md5('n' || g), 'shell', 'user', 'host-7', 'INC-1', $now - (g % 80000), 'used' FROM generate_series(1, 40000) g"
sql "INSERT INTO remote_shell_approvals SELECT 'noise' || (g % 40), md5('n' || g), 'ap' || (g % 7), $now - 10, $now - (g % 80000) FROM generate_series(1, 40000) g"
sql "INSERT INTO remote_shell_requests SELECT 'z', md5('z' || g), 'shell', 'pat', 'host-7', 'INC-1', $now - 20, 'pending' FROM generate_series(1, 5) g"
sql "INSERT INTO remote_shell_approvals SELECT 'z', md5('z1'), 'ap' || g, $now, $now - 20 FROM generate_series(1, 3) g" || true
check "no statistics yet" "0" "$(sql "SELECT count(*) FROM pg_stat_user_tables WHERE relname IN ('remote_shell_approvals', 'remote_shell_requests') AND last_analyze IS NOT NULL")"
sql "INSERT INTO remote_shell_requests SELECT 'big', md5('b' || g), 'shell', 'user' || (g % 50), 'host-7', 'INC-1', $now - 20 - (g % 500), 'pending' FROM generate_series(1, 300000) g"
zid="$(sql "SELECT md5('z1')")"
bigid="$(sql "SELECT md5('b7')")"
plans="$("${psql_base[@]}" <<SQL
SET plan_cache_mode = force_generic_plan;
PREPARE state_read (text, text, text) AS SELECT r.kind, r.state, r.requester, r.created_at, (SELECT count(*) FROM remote_shell_approvals a WHERE a.tenant = \$1 AND a.request_id = \$2), (SELECT count(*) FROM remote_shell_approvals a WHERE a.tenant = \$1 AND a.request_id = \$2 AND a.approver = \$3) FROM remote_shell_requests r WHERE r.tenant = \$1 AND r.request_id = \$2;
PREPARE list_read (text, text, bigint) AS SELECT a.approver, a.approved_at, r.kind FROM remote_shell_approvals a JOIN remote_shell_requests r ON r.tenant = a.tenant AND r.request_id = a.request_id WHERE a.tenant = \$1 AND a.request_id = \$2 ORDER BY a.approved_at, a.approver LIMIT \$3;
PREPARE purge_one (text, bigint, bigint) AS WITH gone AS (DELETE FROM remote_shell_approvals WHERE tenant = \$1 AND (tenant, request_id, approver) IN (SELECT tenant, request_id, approver FROM remote_shell_approvals WHERE tenant = \$1 AND request_created_at < \$2 ORDER BY request_created_at LIMIT \$3) RETURNING 1) SELECT count(*) FROM gone;
PREPARE record_one (text, text, text, text, bigint, bigint, bigint, bigint) AS SELECT out_request FROM remote_shell_approval_record(\$1, \$2, \$3, \$4, \$5, \$6, \$7, \$8);
BEGIN;
\echo -- state
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE state_read('z', '$zid', 'ap1');
\echo -- list
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE list_read('z', '$zid', 17);
\echo -- purge
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE purge_one('z', $now - 1025, 500);
\echo -- record count and insert
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) SELECT count(*) FROM remote_shell_approvals a WHERE a.tenant = 'z' AND a.request_id = '$zid';
\echo -- record before: the old insert-select shape, generic then custom
PREPARE old_insert (text, text, text, bigint) AS INSERT INTO remote_shell_approvals (tenant, request_id, approver, approved_at, request_created_at) SELECT r.tenant, r.request_id, \$3, \$4, r.created_at FROM remote_shell_requests r WHERE r.tenant = \$1 AND r.request_id = \$2 AND r.state = 'pending' AND r.kind = 'shell' AND r.created_at > \$4 - 900 AND r.created_at <= \$4 + 5 AND r.requester <> \$3 ON CONFLICT (tenant, request_id, approver) DO NOTHING;
SET plan_cache_mode = force_generic_plan;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE old_insert('big', '$bigid', 'zz', $now);
SET plan_cache_mode = force_custom_plan;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE old_insert('big', '$bigid', 'zz', $now);
\echo -- record after: the request read by its whole primary key, generic then custom
PREPARE new_read (text, text) AS SELECT r.created_at, r.state, r.kind, r.requester FROM remote_shell_requests r WHERE r.tenant = \$1 AND r.request_id = \$2;
SET plan_cache_mode = force_generic_plan;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE new_read('big', '$bigid');
SET plan_cache_mode = force_custom_plan;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE new_read('big', '$bigid');
ROLLBACK;
SQL
)"
echo "$plans"
check "no sequential scan in any plan" "0" "$(grep -c 'Seq Scan' <<<"$plans" || true)"
check "the new request read uses the primary key only" "0" "$(sed -n '/-- record after/,$p' <<<"$plans" | grep -c 'remote_shell_requests_pending\|remote_shell_requests_recent\|Seq Scan' || true)"
check "the reads use the primary keys" "1" "$( (grep -c 'remote_shell_approvals_pkey' <<<"$plans" | awk '$1 >= 3 {print 1}') || true)"
check "the purge uses the creation index" "1" "$(grep -c 'remote_shell_approvals_created' <<<"$plans" | awk '$1 >= 1 {print 1}')"

echo "failures: $failures"
exit "$failures"
