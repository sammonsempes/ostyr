#!/usr/bin/env bash
# Runs on the client VM of a datastore-pair lab, driven by request-live.sh: state in $WORK, scratch database $DATABASE.
set -euo pipefail

set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" -c "$1"; }
request() { "$WORK/rshell_request" "$WORK/pg.yaml" "$@"; }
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

echo "== happy path"
out="$(request a create alice shell host-7 INC-1 "$now")"
id="$(awk '{print $2}' <<<"$out")"
check "created row" "$id|shell|alice|host-7|INC-1|$now|pending" "$(sql "SELECT request_id || '|' || kind || '|' || requester || '|' || asset || '|' || ticket || '|' || created_at || '|' || state FROM remote_shell_requests WHERE tenant = 'a'")"
check "consume" "consumed $id asset=host-7 ticket=INC-1" "$(request a consume "$id" alice shell "$now")"
check "state is used" "used" "$(sql "SELECT state FROM remote_shell_requests WHERE request_id = '$id'")"
check "second consume" "the request is not available" "$(request a consume "$id" alice shell "$now" 2>&1 || true)"

echo "== attack: another requester, another kind, another tenant, expiry, future"
out="$(request a create alice shell host-8 INC-2 "$now")"
id2="$(awk '{print $2}' <<<"$out")"
check "another requester" "the request is not available" "$(request a consume "$id2" mallory shell "$now" 2>&1 || true)"
check "another kind" "the request is not available" "$(request a consume "$id2" alice desktop "$now" 2>&1 || true)"
check "another tenant" "the request is not available" "$(request b consume "$id2" alice shell "$now" 2>&1 || true)"
check "unknown id" "the request is not available" "$(request a consume 00000000000000000000000000000000 alice shell "$now" 2>&1 || true)"
check "expired" "the request is not available" "$(request a consume "$id2" alice shell "$((now + 900))" 2>&1 || true)"
check "from the future" "the request is not available" "$(request a consume "$id2" alice shell "$((now - 6))" 2>&1 || true)"
check "still pending" "pending" "$(sql "SELECT state FROM remote_shell_requests WHERE request_id = '$id2'")"
check "read from another tenant is None" "None" "$(request b read "$id2")"
check "the row of this tenant reads" "1" "$(request a read "$id2" | grep -c Pending)"

echo "== attack: 50 concurrent consumes of one request"
out="$(request a create bob shell agent-1 INC-3 "$now")"
id3="$(awk '{print $2}' <<<"$out")"
for i in $(seq 50); do
    request a consume "$id3" bob shell "$now" >"$WORK/consume-$i.out" 2>&1 &
done
wait
check "exactly one winner" "1" "$(cat "$WORK"/consume-*.out | grep -c '^consumed')"
check "forty-nine refused" "49" "$(cat "$WORK"/consume-*.out | grep -c '^the request is not available')"

echo "== attack: hostile fields"
check "asset with a leading dash" "field \`asset\` is outside its grammar" "$(request a create alice shell -x INC-1 "$now" 2>&1 || true)"
check "ticket with a newline" "field \`ticket\` is outside its grammar" "$(request a create alice shell host-7 $'a\nb' "$now" 2>&1 || true)"
check "requester with a leading dash" "field \`requester\` is outside its grammar" "$(request a create -alice shell host-7 INC-1 "$now" 2>&1 || true)"
check "ticket of 10000 bytes" "field \`ticket\` is outside its grammar" "$(request a create alice shell host-7 "$(head -c 10000 /dev/zero | tr '\0' a)" "$now" 2>&1 || true)"
check "no row for them" "0" "$(sql "SELECT count(*) FROM remote_shell_requests WHERE asset = '-x' OR ticket LIKE 'a%b'")"

echo "== attack: the requester cap, nine creates in a row, then eight at a time"
for i in $(seq 8); do request c create carol shell host-7 INC-1 "$now" >/dev/null; done
check "the ninth is refused" "the requester holds too many pending requests" "$(request c create carol shell host-7 INC-1 "$now" 2>&1 || true)"
check "eight rows" "8" "$(sql "SELECT count(*) FROM remote_shell_requests WHERE tenant = 'c'")"
for i in $(seq 20); do request d create dave shell host-7 INC-1 "$now" >"$WORK/cap-$i.out" 2>&1 & done
wait
check "twenty concurrent creates, eight pass" "8" "$(cat "$WORK"/cap-*.out | grep -c '^created')"
check "twelve are refused by name" "12" "$(cat "$WORK"/cap-*.out | grep -c '^the requester holds too many pending requests')"
check "eight rows for dave" "8" "$(sql "SELECT count(*) FROM remote_shell_requests WHERE tenant = 'd'")"
check "an expired row frees the places" "created" "$(request c create carol shell host-7 INC-1 "$((now + 900))" | cut -d' ' -f1)"

echo "== attack: the tenant and day caps, through the function with small caps, 20 concurrent sessions"
for i in $(seq 20); do
    sql "SELECT out_status FROM remote_shell_request_create('e', md5('t$i'), 'shell', 'user$i', 'host-7', 'INC-1', $now, 900, 100, 3, 100, 86400)" >"$WORK/tenant-$i.out" 2>&1 &
done
wait
check "tenant cap 3: three created" "3" "$(cat "$WORK"/tenant-*.out | grep -c '^created')"
check "tenant cap 3: seventeen refused" "17" "$(cat "$WORK"/tenant-*.out | grep -c '^tenant_full')"
check "tenant cap 3: three rows" "3" "$(sql "SELECT count(*) FROM remote_shell_requests WHERE tenant = 'e'")"
for i in $(seq 20); do
    sql "SELECT out_status FROM remote_shell_request_create('f', md5('t$i'), 'shell', 'user$i', 'host-7', 'INC-1', $now, 900, 100, 100, 4, 86400)" >"$WORK/day-$i.out" 2>&1 &
done
wait
check "day cap 4: four created" "4" "$(cat "$WORK"/day-*.out | grep -c '^created')"
check "day cap 4: sixteen refused" "16" "$(cat "$WORK"/day-*.out | grep -c '^day_full')"
check "a duplicate id is named" "duplicate" "$(sql "SELECT out_status FROM remote_shell_request_create('g', '$(printf 'a%.0s' $(seq 32))', 'shell', 'u', 'h', 't', $now, 900, 100, 100, 100, 86400)" >/dev/null; sql "SELECT out_status FROM remote_shell_request_create('g', '$(printf 'a%.0s' $(seq 32))', 'shell', 'u', 'h', 't', $now, 900, 100, 100, 100, 86400)")"

echo "== attack: the table is write-once"
check "asset rewrite refused" "1" "$(sql "UPDATE remote_shell_requests SET asset = 'x' WHERE request_id = '$id2'" 2>&1 | grep -c 'written once')"
check "state back to pending refused" "1" "$(sql "UPDATE remote_shell_requests SET state = 'pending' WHERE request_id = '$id'" 2>&1 | grep -c 'written once')"
check "tenant move refused" "1" "$(sql "UPDATE remote_shell_requests SET tenant = 'z' WHERE request_id = '$id2'" 2>&1 | grep -c 'written once')"
check "delete refused" "1" "$(sql "DELETE FROM remote_shell_requests" 2>&1 | grep -c 'never deleted')"
check "truncate refused" "1" "$(sql "TRUNCATE remote_shell_requests" 2>&1 | grep -c 'never deleted\|referenced in a foreign key')"
check "bad id refused by the check" "1" "$(sql "INSERT INTO remote_shell_requests VALUES ('a', 'ABC', 'shell', 'u', 'h', 't', 1, 'pending')" 2>&1 | grep -c 'violates check')"
check "bad kind refused by the check" "1" "$(sql "INSERT INTO remote_shell_requests VALUES ('a', '$(printf 'b%.0s' $(seq 32))', 'root', 'u', 'h', 't', 1, 'pending')" 2>&1 | grep -c 'violates check')"
check "dash requester refused by the check" "1" "$(sql "INSERT INTO remote_shell_requests VALUES ('a', '$(printf 'c%.0s' $(seq 32))', 'shell', '-u', 'h', 't', 1, 'pending')" 2>&1 | grep -c 'violates check')"

echo "== plans under stale statistics: 20000 rows of other tenants, 10 of tenant p, no ANALYZE"
sql "ALTER TABLE remote_shell_requests SET (autovacuum_enabled = false)"
sql "INSERT INTO remote_shell_requests SELECT 'noise' || (g % 40), md5(g::text), 'shell', 'user' || (g % 500), 'host-7', 'INC-1', $now - (g % 80000), 'used' FROM generate_series(1, 20000) g"
sql "INSERT INTO remote_shell_requests SELECT 'p', md5('p' || g), 'shell', 'pat', 'host-7', 'INC-1', $now - g, 'used' FROM generate_series(1, 10) g"
check "no statistics yet" "0" "$(sql "SELECT count(*) FROM pg_stat_user_tables WHERE relname = 'remote_shell_requests' AND last_analyze IS NOT NULL")"
plans="$(psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" <<SQL
SET plan_cache_mode = force_generic_plan;
PREPARE consume (text, text, text, text, bigint, bigint, bigint) AS UPDATE remote_shell_requests SET state = 'used' WHERE tenant = \$1 AND request_id = \$2 AND state = 'pending' AND requester = \$3 AND kind = \$4 AND created_at > \$5::bigint - \$6::bigint AND created_at <= \$5::bigint + \$7::bigint RETURNING request_id;
PREPARE read_one (text, text) AS SELECT request_id FROM remote_shell_requests WHERE tenant = \$1 AND request_id = \$2;
PREPARE count_requester (text, text, bigint, bigint) AS SELECT count(*) FROM remote_shell_requests r WHERE r.tenant = \$1 AND r.requester = \$2 AND r.state = 'pending' AND r.created_at > \$3 - \$4;
PREPARE count_tenant (text, bigint, bigint) AS SELECT count(*) FROM remote_shell_requests r WHERE r.tenant = \$1 AND r.state = 'pending' AND r.created_at > \$2 - \$3;
PREPARE count_day (text, bigint, bigint) AS SELECT count(*) FROM remote_shell_requests r WHERE r.tenant = \$1 AND r.created_at > \$2 - \$3;
BEGIN;
\echo -- consume
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE consume('p', '$(printf 'e%.0s' $(seq 32))', 'pat', 'shell', $now, 900, 5);
\echo -- read
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE read_one('p', '$(printf 'e%.0s' $(seq 32))');
\echo -- count requester
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE count_requester('p', 'pat', $now, 900);
\echo -- count tenant
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE count_tenant('p', $now, 900);
\echo -- count day
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE count_day('p', $now, 86400);
ROLLBACK;
SQL
)"
echo "$plans"
check "no sequential scan in any plan" "0" "$(grep -c 'Seq Scan' <<<"$plans" || true)"
check "read uses the primary key" "1" "$(grep -c 'remote_shell_requests_pkey' <<<"$plans" || true)"
check "consume uses an index of the table" "1" "$(grep -c 'Index Scan using remote_shell_requests_' <<<"$plans" || true)"

echo "failures: $failures"
exit "$failures"
