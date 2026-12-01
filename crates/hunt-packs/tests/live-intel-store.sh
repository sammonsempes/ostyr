#!/bin/bash
# Run as root on the datastore-pair client VM: live checks of the intel trigger bookkeeping (T958C).
# Usage: [SUPER_SSH="ssh ... ubuntu@<datastore>"] live-intel-store.sh <bin-dir with hunt_intel_store>
# SUPER_SSH reaches the datastore VM: the scratch database is created there as the postgres superuser.
set -euo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
set -a
# shellcheck source=/dev/null
. "$ENV_FILE"
set +a
umask 077
cd "$WORK"
printf '%s' "$POSTGRES_PASSWORD" >pg.pw
SCRATCH=t958c_live
sql() { PGPASSWORD=$POSTGRES_PASSWORD PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$SCRATCH" -v ON_ERROR_STOP=1 -At "$@"; }
admin_db() { ${SUPER_SSH:-} sudo -u postgres psql -v ON_ERROR_STOP=1 -q -At -d postgres "$@"; }
admin_db <<<"DROP DATABASE IF EXISTS $SCRATCH; CREATE DATABASE $SCRATCH OWNER $POSTGRES_USER;"
printf 'host: %s\nport: %s\ndatabase: %s\nuser: %s\npassword_file: %s/pg.pw\nca_file: %s\n' "$DATASTORE_DOMAIN" "$POSTGRES_PORT" "$SCRATCH" "$POSTGRES_USER" "$WORK" "$DATASTORE_CA" >pg.yaml
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
NOW=1700000000
round() { "$BIN/hunt_intel_store" pg.yaml "$1" "$2" "$NOW" "${3:-1000}" "${4:-0}"; }
printf 'ipv4\t1.1.1.1\nipv4\t2.2.2.2\ncidr\t10.0.0.0/8\n' >three.tsv
printf 'ipv4\t2.2.2.2\n' >one.tsv
: >empty.tsv

echo "--- 1. a first round stores three pending rows and lists them"
check "first round" "new=3 pending=0 deleted=0 inserted=3 stored=3 budget_left=1000" "$(round ta three.tsv | awk 'NR==1')"
check "rows pending" "3|0" "$(sql -c "SELECT count(*), count(hunted_at) FROM hunt_intel_hunted WHERE tenant = 'ta'")"
check "first_live_at" "$NOW" "$(sql -c "SELECT DISTINCT first_live_at FROM hunt_intel_hunted WHERE tenant = 'ta'")"

echo "--- 2. a hunted value is not new, max_new splits new and pending"
sql -c "UPDATE hunt_intel_hunted SET hunted_at = $NOW, outcome = 'complete' WHERE tenant = 'ta' AND value = '1.1.1.1'" >/dev/null
check "hunted excluded" "new=2 pending=0 deleted=0 inserted=0 stored=3 budget_left=1000" "$(round ta three.tsv | awk 'NR==1')"
check "max_new 1" "new=1 pending=1 deleted=0 inserted=0 stored=3 budget_left=1000" "$(round ta three.tsv 1 | awk 'NR==1')"

echo "--- 3. a value that leaves is deleted, and is new again when it returns; another tenant's same value is separate"
check "other tenant same values" "new=3 pending=0 deleted=0 inserted=3 stored=3 budget_left=1000" "$(round tb three.tsv | awk 'NR==1')"
check "leave" "new=1 pending=0 deleted=2 inserted=0 stored=1 budget_left=1000" "$(round ta one.tsv | awk 'NR==1')"
check "tb untouched" "3" "$(sql -c "SELECT count(*) FROM hunt_intel_hunted WHERE tenant = 'tb'")"
check "return" "new=3 pending=0 deleted=0 inserted=2 stored=3 budget_left=1000" "$(round ta three.tsv | awk 'NR==1')"
check "returned value hunted_at is null" "3" "$(sql -c "SELECT count(*) FROM hunt_intel_hunted WHERE tenant = 'ta' AND hunted_at IS NULL")"
check "empty live set deletes every row of ta only" "new=0 pending=0 deleted=3 inserted=0 stored=0 budget_left=1000" "$(round ta empty.tsv | awk 'NR==1')"
check "tb still" "3" "$(sql -c "SELECT count(*) FROM hunt_intel_hunted WHERE tenant = 'tb'")"

echo "--- 4. the daily budget row"
check "spent 5" "new=3 pending=0 deleted=0 inserted=3 stored=3 budget_left=995" "$(round tc three.tsv 1000 5 | awk 'NR==1')"
check "spent 995 more" "budget_left=0" "$(round tc three.tsv 1000 995 | awk 'NR==1' | grep -o 'budget_left=.*')"
check "budget row" "1000" "$(sql -c "SELECT used FROM hunt_intel_alert_budget WHERE tenant = 'tc'")"
sql -c "INSERT INTO hunt_intel_alert_budget VALUES ('tc', 1, 7)" >/dev/null
round tc three.tsv >/dev/null
check "old day pruned" "0" "$(sql -c "SELECT count(*) FROM hunt_intel_alert_budget WHERE tenant = 'tc' AND day = 1")"

echo "--- 5. the lock is per tenant on its 64-bit key: a held lock for tenant td stalls td and not te"
sql -c "SELECT 1" >/dev/null
{ sql -c "BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('hunt_intel_hunted/td', 0)); SELECT pg_sleep(6); COMMIT" >/dev/null; } &
holder=$!
sleep 2
start=$(date +%s)
round te three.tsv >/dev/null
other=$(($(date +%s) - start))
start=$(date +%s)
round td three.tsv >/dev/null
held=$(($(date +%s) - start))
wait "$holder"
echo "te took ${other}s while td's lock was held; td waited ${held}s"
check "te not blocked" "1" "$([[ $other -le 2 ]] && echo 1 || echo 0)"
check "td waited for the lock" "1" "$([[ $held -ge 3 ]] && echo 1 || echo 0)"
check "td rows" "3" "$(sql -c "SELECT count(*) FROM hunt_intel_hunted WHERE tenant = 'td'")"

echo "--- 6. two processes on one tenant at once: no duplicate, the count is exact"
awk 'BEGIN { for (i = 0; i < 2000; i++) printf "ipv4\t10.%d.%d.1\n", int(i / 250), i % 250 }' >two-thousand.tsv
round tf two-thousand.tsv >p1.out &
first=$!
round tf two-thousand.tsv >p2.out &
second=$!
wait "$first"
wait "$second"
check "rows once" "2000|2000" "$(sql -c "SELECT count(*), count(DISTINCT (ioc_type, value)) FROM hunt_intel_hunted WHERE tenant = 'tf'")"
echo "inserted by the two: $(head -1 p1.out | grep -o 'inserted=[0-9]*') $(head -1 p2.out | grep -o 'inserted=[0-9]*')"
check "inserted sum" "2000" "$(( $(head -1 p1.out | sed 's/.*inserted=\([0-9]*\).*/\1/') + $(head -1 p2.out | sed 's/.*inserted=\([0-9]*\).*/\1/') ))"

echo "--- 7. 250000 live values for one tenant (plans under stale statistics, a new tenant, before ANALYZE)"
sql -c "ALTER TABLE hunt_intel_hunted SET (autovacuum_enabled = false)" >/dev/null
awk 'BEGIN { for (i = 0; i < 250000; i++) printf "ipv4\t%d.%d.%d.%d\n", 20 + int(i / 16777216), int(i / 65536) % 256, int(i / 256) % 256, i % 256 }' >big.tsv
start=$(date +%s)
big=$(round tbig big.tsv 1000 | awk 'NR==1')
echo "250000-value round took $(($(date +%s) - start))s: $big"
check "big round" "new=1000 pending=249000 deleted=0 inserted=250000 stored=250000 budget_left=1000" "$big"
check "big rows" "250000" "$(sql -c "SELECT count(*) FROM hunt_intel_hunted WHERE tenant = 'tbig'")"
start=$(date +%s)
second_big=$(round tbig big.tsv 1000 | awk 'NR==1')
echo "second 250000-value round took $(($(date +%s) - start))s: $second_big"
check "big rerun" "new=1000 pending=249000 deleted=0 inserted=0 stored=250000 budget_left=1000" "$second_big"
sql -c "SELECT relname, n_live_tup, last_analyze, last_autoanalyze FROM pg_stat_user_tables WHERE relname = 'hunt_intel_hunted'"
"$BIN/hunt_intel_store" sql >statements.tsv
awk -F'\t' '$1 == "delete" || $1 == "new" { print > ("stmt-" $1 ".sql") }' statements.tsv
sed -i 's/^[a-z]*\t//' stmt-delete.sql stmt-new.sql
explain() {
    local name=$1 tenant=$2 extra=$3 signature=$4
    local statement
    statement=$(cat "stmt-$name.sql")
    sql <<SQL | grep -v '^BEGIN$\|^PREPARE$\|^ROLLBACK$\|^SET$' | cut -c1-200
SELECT array_agg(ioc_type ORDER BY value) AS types, array_agg(value ORDER BY value) AS vals FROM hunt_intel_hunted WHERE tenant = 'tbig' \gset
BEGIN;
PREPARE p_$name($signature) AS $statement;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE p_$name('$tenant', :'types'::text[], :'vals'::text[]$extra);
ROLLBACK;
SQL
}
echo "--- EXPLAIN ANALYZE delete, a NEW tenant (about one estimated row), 250000 live values, stale statistics"
explain delete tnew "" "text, text[], text[]"
echo "--- EXPLAIN ANALYZE delete, the tenant that owns the 250000 rows"
explain delete tbig "" "text, text[], text[]"
echo "--- EXPLAIN ANALYZE new, a NEW tenant, 250000 live values, stale statistics"
explain new tnew ", 1000" "text, text[], text[], bigint"
echo "--- EXPLAIN ANALYZE new, the tenant that owns the 250000 rows"
explain new tbig ", 1000" "text, text[], text[], bigint"

echo "--- 8. a tenant with 250000 rows whose live set shrinks to one value (delete of 249999 rows) and another tenant unaffected"
start=$(date +%s)
shrink=$(round tbig one.tsv 1000 | awk 'NR==1')
echo "shrink round took $(($(date +%s) - start))s: $shrink"
check "shrink" "new=1 pending=0 deleted=250000 inserted=1 stored=1 budget_left=1000" "$shrink"
check "tf untouched" "2000" "$(sql -c "SELECT count(*) FROM hunt_intel_hunted WHERE tenant = 'tf'")"
admin_db <<<"DROP DATABASE $SCRATCH;"
echo "failures=$failures"
exit "$failures"
