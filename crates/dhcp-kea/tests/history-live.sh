#!/usr/bin/env bash
# Usage: crates/dhcp-kea/tests/history-live.sh <lab-state-dir>
# Live check of the dhcp_history_store SQL on the PostgreSQL of a datastore-pair lab (lab/up.sh <task> with LAB_PROFILE=datastore-pair):
# the migration over legacy rows, the per-source caps at commit, the eviction order, the counters, tenant and source isolation, the end clamp,
# the source grammar, the source count cap, the tenant total cap and the advisory lock under parallel callers, and the plans under stale statistics.
# MIGRATION_007_FILE and MIGRATION_008_FILE replace the 007 and 008 migration texts (a mutant run).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lab_state="${1:?usage: history-live.sh <lab-state-dir>}"
migration_007="${MIGRATION_007_FILE:-$here/migrations/007_dhcp_history_per_source.sql}"
migration_008="${MIGRATION_008_FILE:-$here/migrations/008_dhcp_history_expiry_cap.sql}"
read -r _ user address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$address" ]] || { echo "no datastore VM in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

scp "${ssh_options[@]}" "$here/migrations/002_dhcp_lease_history.sql" "$here/migrations/003_dhcp_history_eviction.sql" "$here/migrations/004_dhcp_history_lock_64.sql" \
    "$here/migrations/005_dhcp_history_search_path_temp.sql" "$here/migrations/006_dhcp_hostname_refused.sql" "$user@$address:/tmp/"
scp "${ssh_options[@]}" "$migration_007" "$user@$address:/tmp/007_dhcp_history_per_source.sql"
remote_008="/tmp/008_dhcp_history_expiry_cap_$$.sql"
scp "${ssh_options[@]}" "$migration_008" "$user@$address:$remote_008"
ssh "${ssh_options[@]}" "$user@$address" "REMOTE_008=$remote_008 bash -s" <<'REMOTE'
set -euo pipefail
database=history_live_$$
rollback_database=history_roll_$$
big_database=history_big_$$
sudo -u postgres createdb "$database"
sudo -u postgres createdb "$rollback_database"
sudo -u postgres createdb "$big_database"
trap 'sudo -u postgres dropdb --if-exists "$database"; sudo -u postgres dropdb --if-exists "$rollback_database"; sudo -u postgres dropdb --if-exists "$big_database"' EXIT
run() { sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$database" "$@"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected $2 got $3"; failures=$((failures + 1)); fi
}
for version in 002_dhcp_lease_history 003_dhcp_history_eviction 004_dhcp_history_lock_64 005_dhcp_history_search_path_temp 006_dhcp_hostname_refused; do
    run -f "/tmp/$version.sql"
    sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$rollback_database" -f "/tmp/$version.sql"
    sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$big_database" -f "/tmp/$version.sql"
done

NOW=1700000000
DAY=86400
LEASE=315360000
TENANT_CAP=5000000
docs() {
    echo "(SELECT jsonb_agg(jsonb_build_object('identity', 'k$2-' || g, 'address', '10.0.0.5', 'mac', '${3:-AA-BB-CC-DD-EE-01}', 'hostname', NULL, 'starts', $2 + g, 'ends', $2 + g + 100, 'action', 'lease-assigned', 'subnet_id', 1)) FROM generate_series(1, $1) g)"
}
call() { echo "dhcp_history_store('$1', '$2', $3, $4, ${7:-$TENANT_CAP}, ${8:-20}, $LEASE, 400, $5)"; }
store() { run -c "SELECT n_expired, n_inserted, n_duplicate, n_refused_full, n_stale, n_evicted, n_pressure FROM $(call "$1" "${5:-.local}" "coalesce(${4:-NULL}, '[]'::jsonb)" "$2" "$3" "" "${6:-}" "${7:-}")"; }
storex() { run -c "SELECT n_expired, n_inserted, n_duplicate, n_refused_full, n_stale, n_evicted, n_pressure, n_clamped_end, n_refused_source, n_refused_late FROM $(call "$1" "$2" "$3" "$4" "$5" "" "${6:-}" "${7:-}")"; }
rows() { run -c "SELECT count(*) FROM dhcp_lease_history WHERE tenant = '$1' AND source = '${2:-.local}'"; }
tenant_rows() { run -c "SELECT count(*) FROM dhcp_lease_history WHERE tenant = '$1'"; }
counter() { run -c "SELECT coalesce((SELECT total FROM dhcp_history_source_rows WHERE tenant = '$1' AND source = '${2:-.local}'), -1)"; }
bounds() { run -c "SELECT extract(epoch FROM min(ends))::bigint || ':' || extract(epoch FROM max(ends))::bigint FROM dhcp_lease_history WHERE tenant = '$1' AND source = '${2:-.local}'"; }

echo "--- migration 007 over legacy rows"
OLD_HASH="sha256(convert_to('%s', 'UTF8'))"
run -c "SELECT n_expired FROM dhcp_history_store('legacy', jsonb_build_array(jsonb_build_object('identity', 'old1', 'address', '10.1.0.1', 'mac', 'AA-BB-CC-DD-EE-01', 'starts', $NOW, 'ends', $((NOW + 100)), 'action', 'lease-assigned', 'subnet_id', 1), jsonb_build_object('identity', 'old2', 'address', '10.1.0.2', 'mac', 'AA-BB-CC-DD-EE-01', 'starts', $NOW, 'ends', $((NOW + 100)), 'action', 'lease-assigned', 'subnet_id', 1)), 100, 400, $NOW)" >/dev/null
run -c "SELECT n_expired FROM dhcp_history_store('legacy2', jsonb_build_array(jsonb_build_object('identity', 'old3', 'address', '10.1.0.3', 'mac', 'AA-BB-CC-DD-EE-02', 'starts', $NOW, 'ends', $((NOW + 100)), 'action', 'lease-assigned', 'subnet_id', 1)), 100, 400, $NOW)" >/dev/null
run -c "INSERT INTO dhcp_lease_history (tenant, lease_key, address, starts, ends, action, subnet_id) VALUES ('legacy', sha256('forever'), '10.1.0.9', now(), '9999-12-31 00:00:00+00', 'lease-assigned', 1), ('legacy', sha256('farstart'), '10.1.0.8', '9999-01-01 00:00:00+00', '9999-12-31 00:00:00+00', 'lease-assigned', 1), ('legacy', sha256('inf'), '10.1.0.7', now(), 'infinity', 'lease-assigned', 1)"
run -c "UPDATE dhcp_history_rows SET total = total + 3 WHERE tenant = 'legacy'"
check "legacy counters equal the rows before 007" "5|1" "$(run -c "SELECT (SELECT total FROM dhcp_history_rows WHERE tenant = 'legacy') || '|' || (SELECT total FROM dhcp_history_rows WHERE tenant = 'legacy2')")"
run -f /tmp/007_dhcp_history_per_source.sql
run -f "$REMOTE_008"
check "legacy rows keep the source .local" "4|1" "$(run -c "SELECT (SELECT count(*) FROM dhcp_lease_history WHERE tenant = 'legacy' AND source = '.local') || '|' || (SELECT count(*) FROM dhcp_lease_history WHERE tenant = 'legacy2' AND source = '.local')")"
check "the far start row is deleted, the year 9999 and infinity ends are clamped" "t" "$(run -c "SELECT count(*) = 4 AND max(ends) <= now() + interval '$LEASE seconds' AND bool_and(starts <= ends) FROM dhcp_lease_history WHERE tenant = 'legacy'")"
check "the migration leaves its counts readable: refused late, trimmed, kept" "1|0|5" "$(run -c "SELECT refused_late || '|' || trimmed || '|' || kept FROM dhcp_history_migration_007")"
check "counters rebuilt per tenant and source" "4|1" "$(counter legacy)|$(counter legacy2)"
check "the old counter table is gone" "f" "$(run -c "SELECT to_regclass('public.dhcp_history_rows') IS NOT NULL")"
check "the old 5-argument function is gone" "f" "$(run -c "SELECT to_regprocedure('dhcp_history_store(text, jsonb, bigint, bigint, bigint)') IS NOT NULL")"
check "the source column has no default" "t" "$(run -c "SELECT column_default IS NULL FROM information_schema.columns WHERE table_name = 'dhcp_lease_history' AND column_name = 'source'")"
check "the source column is NOT NULL" "NO" "$(run -c "SELECT is_nullable FROM information_schema.columns WHERE table_name = 'dhcp_lease_history' AND column_name = 'source'")"
check "primary key is tenant, source, lease_key" "tenant,source,lease_key" "$(run -c "SELECT string_agg(a.attname, ',' ORDER BY k.ord) FROM pg_index i JOIN LATERAL unnest(i.indkey) WITH ORDINALITY k(attnum, ord) ON true JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum WHERE i.indrelid = 'dhcp_lease_history'::regclass AND i.indisprimary")"
check "a row without a source is refused (no default)" 'null value in column "source"' "$(run -c "INSERT INTO dhcp_lease_history (tenant, lease_key, address, starts, ends, action, subnet_id) VALUES ('x', sha256('x'), '10.0.0.1', now(), now(), 'a', 1)" 2>&1 | grep -m1 -o 'null value in column "source"')"
check "the function pins the search path with pg_temp" "t" "$(run -c "SELECT proconfig::text LIKE '%pg_temp%' FROM pg_proc WHERE proname = 'dhcp_history_store'")"

sudo -u postgres psql -X -q -tA -d "$rollback_database" -c "INSERT INTO dhcp_lease_history (tenant, lease_key, address, starts, ends, action, subnet_id) VALUES ('r', sha256('a'), '10.0.0.1', now(), now(), 'a', 1)" >/dev/null
sudo -u postgres psql -X -q -tA -d "$rollback_database" --single-transaction -f /tmp/007_dhcp_history_per_source.sql -c "SELECT 1/0" >/dev/null 2>&1 || true
check "a failure at the end of 007 rolls the whole migration back" "false|true|1" "$(sudo -u postgres psql -X -q -tA -d "$rollback_database" -c "SELECT (SELECT count(*) > 0 FROM information_schema.columns WHERE table_name = 'dhcp_lease_history' AND column_name = 'source') || '|' || (to_regclass('public.dhcp_history_rows') IS NOT NULL) || '|' || (SELECT count(*) FROM dhcp_lease_history)")"

echo "--- migration 007 on 5 000 000 legacy rows of one tenant (trim to the per-source cap, then the first store under a 30 s statement timeout)"
runbig() { sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$big_database" "$@"; }
runbig -c "INSERT INTO dhcp_lease_history (tenant, lease_key, address, mac, starts, ends, action, subnet_id) SELECT 'legacy5m', sha256(convert_to('l5m' || g, 'UTF8')), ('10.' || (g % 250) || '.' || (g / 250 % 250) || '.1')::inet, 'AA-BB-CC-DD-' || to_hex(g % 256), to_timestamp($NOW + g), to_timestamp($NOW + g + 100), 'lease-assigned', 1 FROM generate_series(1, 5000000) g"
runbig -c "INSERT INTO dhcp_history_rows VALUES ('legacy5m', 5000000)"
runbig -c "ANALYZE dhcp_lease_history"
check "5 000 000 legacy rows loaded" 5000000 "$(runbig -c "SELECT count(*) FROM dhcp_lease_history")"
migration_start=$(date +%s)
runbig -f /tmp/007_dhcp_history_per_source.sql 2>&1 | grep -i "notice" || true
migration_seconds=$(( $(date +%s) - migration_start ))
echo "MIGRATION 007 on 5 000 000 rows: ${migration_seconds} s (MIGRATION_DEADLINE 3600 s)"
check "007 finished under MIGRATION_DEADLINE" t "$([[ "$migration_seconds" -lt 3600 ]] && echo t || echo f)"
runbig -f "$REMOTE_008"
check "the migration counts: refused late, trimmed, kept" "0|4750000|250000" "$(runbig -c "SELECT refused_late || '|' || trimmed || '|' || kept FROM dhcp_history_migration_007")"
check "the .local counter equals the kept rows, the rows are the newest by ends" "250000|250000|$((NOW + 4750001 + 100))" "$(runbig -c "SELECT (SELECT total FROM dhcp_history_source_rows WHERE tenant = 'legacy5m' AND source = '.local') || '|' || count(*) || '|' || extract(epoch FROM min(ends))::bigint FROM dhcp_lease_history WHERE tenant = 'legacy5m'")"
store_start=$(date +%s)
first_store="$(runbig -c "SET statement_timeout = '30s'" -c "SELECT n_inserted || '|' || n_evicted FROM dhcp_history_store('legacy5m', '.local', $(docs 1 $((NOW + 6000000))), 250000, $TENANT_CAP, 20, $LEASE, 400, $((NOW + 6000000)))" 2>&1 | tail -1)"
echo "FIRST STORE after 007 on the trimmed tenant: $(( $(date +%s) - store_start )) s"
check "the first store of one lease finishes under a 30 s statement timeout, evicting one row" "1|1" "$first_store"
check "the counter still equals the rows" "250000|250000" "$(runbig -c "SELECT (SELECT total FROM dhcp_history_source_rows WHERE tenant = 'legacy5m') || '|' || count(*) FROM dhcp_lease_history WHERE tenant = 'legacy5m'")"

echo "--- one source"
check "fill to the cap: expired|inserted|duplicate|refused_full|stale|evicted|pressure" "0|100|0|0|0|0|0" "$(store acme 100 $NOW "$(docs 100 $NOW)")"
check "rows after fill" 100 "$(rows acme)"
check "counter after fill" 100 "$(counter acme)"
check "10 newer rows evict the 10 oldest" "0|10|0|0|0|10|10" "$(store acme 100 $((NOW + 1000)) "$(docs 10 $((NOW + 1000)))")"
check "cap holds at commit" 100 "$(rows acme)"
check "counter follows eviction" 100 "$(counter acme)"
check "oldest survivor is the 11th, newest is the new batch" "$((NOW + 111)):$((NOW + 1110))" "$(bounds acme)"
check "replay is all duplicate" "0|0|10|0|0|0|0" "$(store acme 100 $((NOW + 1000)) "$(docs 10 $((NOW + 1000)))")"
check "tenant isolation: other tenant starts empty" 0 "$(rows globex)"
check "same identities in another tenant insert" "0|5|0|0|0|0|0" "$(store globex 100 $NOW "$(docs 5 $NOW)")"
check "other tenant did not touch acme" 100 "$(rows acme)"
check "evicting in acme leaves globex whole" "0|10|0|0|0|10|10" "$(store acme 100 $((NOW + 2000)) "$(docs 10 $((NOW + 2000)))")"
check "globex still 5" 5 "$(rows globex)"
check "lowering the cap shrinks to it at the next call" "0|0|0|0|0|50|50" "$(store acme 50 $((NOW + 3000)) "")"
check "acme at the lowered cap" 50 "$(rows acme)"
check "counter at the lowered cap" 50 "$(counter acme)"
check "a batch over the whole cap keeps its newest rows" "0|5|0|5|0|0|0" "$(store tiny 5 $NOW "$(docs 10 $NOW)")"
check "tiny newest rows kept" "$((NOW + 106)):$((NOW + 110))" "$(bounds tiny)"
check "old rows evicted without pressure" "0|5|0|0|0|5|0" "$(store tiny 5 $((NOW + 300 * DAY)) "$(docs 5 $((NOW + 300 * DAY)))")"

BASE=$((NOW + 10000))
check "full tenant of recent rows" "0|100|0|0|0|0|0" "$(store oldt 100 $NOW "$(docs 100 $BASE)")"
check "a batch older than every stored row is refused, nothing evicted" "0|0|0|10|0|0|0" "$(store oldt 100 $NOW "$(docs 10 $NOW)")"
check "old batch left the recent rows" "$((BASE + 101)):$((BASE + 200))" "$(bounds oldt)"
check "old replay again refused" "0|0|0|10|0|0|0" "$(store oldt 100 $NOW "$(docs 10 $NOW)")"
check "recent replay is duplicate" "0|0|10|0|0|0|0" "$(store oldt 100 $NOW "$(docs 10 $BASE)")"
check "old replay refused after the recent one" "0|0|0|10|0|0|0" "$(store oldt 100 $NOW "$(docs 10 $NOW)")"
check "alternating replays leave the recent rows" "100|$((BASE + 101)):$((BASE + 200))" "$(rows oldt)|$(bounds oldt)"
mixed="(SELECT jsonb_agg(x) FROM (SELECT jsonb_array_elements($(docs 5 $NOW)) x UNION ALL SELECT jsonb_array_elements($(docs 3 $((BASE + 1000)))) x) m)"
check "mixed batch: 3 newest stored, 5 old refused, 3 oldest stored evicted" "0|3|0|5|0|3|3" "$(store oldt 100 $NOW "$mixed")"
check "mixed batch keeps the newest of stored plus fresh" "100|$((BASE + 104)):$((BASE + 1103))" "$(rows oldt)|$(bounds oldt)"
check "counter after mixed" 100 "$(counter oldt)"

echo "--- two sources of one tenant"
check "source A fills its cap" "0|100|0|0|0|0|0" "$(store two 100 $NOW "$(docs 100 $NOW)" site-a)"
check "source B fills its cap with the same identities" "0|100|0|0|0|0|0" "$(store two 100 $NOW "$(docs 100 $NOW AA-BB-CC-DD-EE-02)" site-b)"
check "B's flood evicts only B's rows" "0|50|0|0|0|50|50" "$(store two 100 $((NOW + 5000)) "$(docs 50 $((NOW + 5000)))" site-b)"
check "A kept every row, B is at its cap" "100|100|200" "$(rows two site-a)|$(rows two site-b)|$(tenant_rows two)"
check "A's oldest row is untouched" "$((NOW + 101)):$((NOW + 200))" "$(bounds two site-a)"
check "counters per source" "100|100" "$(counter two site-a)|$(counter two site-b)"
check "A's replay is all duplicate while B holds the same identities" "0|0|100|0|0|0|0" "$(store two 100 $NOW "$(docs 100 $NOW)" site-a)"
check "a forged copy of A's lease sent as B with another MAC is B's own row" "0|5|0|0|0|0|0" "$(store forge 100 $NOW "$(docs 5 $NOW AA-BB-CC-DD-EE-02)" site-b)"
check "the forged copy left no row under A" "0" "$(rows forge site-a)"
check "A then stores its own genuine lease with the same key" "0|5|0|0|0|0|0" "$(store forge 100 $NOW "$(docs 5 $NOW AA-BB-CC-DD-EE-01)" site-a)"
check "both rows exist, A's keeps its MAC" "5|5|AA-BB-CC-DD-EE-01|AA-BB-CC-DD-EE-02" "$(rows forge site-a)|$(rows forge site-b)|$(run -c "SELECT min(mac) FROM dhcp_lease_history WHERE tenant = 'forge' AND source = 'site-a'")|$(run -c "SELECT min(mac) FROM dhcp_lease_history WHERE tenant = 'forge' AND source = 'site-b'")"
check ".local and an agent id never collide" "0|5|0|0|0|0|0" "$(store forge 100 $NOW "$(docs 5 $NOW)" .local)"
check ".local rows are its own" "5|5|5|15" "$(rows forge .local)|$(rows forge site-a)|$(rows forge site-b)|$(tenant_rows forge)"
echo "--- the tenant total is a hard cap, never a cross-source eviction"
check "A holds 10 rows under a tenant cap of 12" "0|10|0|0|0|0|0" "$(store full 100 $NOW "$(docs 10 $NOW)" site-a 12)"
check "B gets the 2 rows left, 8 are refused_full, nothing evicted" "0|2|0|8|0|0|0" "$(store full 100 $((NOW + 1000)) "$(docs 10 $((NOW + 1000)))" site-b 12)"
check "A kept its 10 rows" "10|2|12" "$(rows full site-a)|$(rows full site-b)|$(tenant_rows full)"
check "B's newest rows were the ones kept" "$((NOW + 1000 + 109)):$((NOW + 1000 + 110))" "$(run -c "SELECT string_agg(extract(epoch FROM ends)::bigint::text, ':' ORDER BY ends) FROM dhcp_lease_history WHERE tenant = 'full' AND source = 'site-b'")"
check "a newer row of A at the tenant total evicts only A's own oldest row" "0|1|0|0|0|1|1" "$(store full 10 $((NOW + 2000)) "$(docs 1 $((NOW + 2000)))" site-a 12)"
check "counters after the tenant cap" "10|2" "$(counter full site-a)|$(counter full site-b)"

echo "--- source grammar"
bad_source() {
    local out
    out="$(run -c "SELECT n_inserted FROM $(call grammar "$1" "$(docs 1 $NOW)" 100 $NOW)" 2>&1 | grep -m1 '^ERROR' || true)"
    check "source refused: $2" "ERROR:  dhcp_history_store: invalid source" "$out"
}
bad_source 'a.b' "dot"
bad_source '-x' "leading dash"
bad_source '' "empty"
bad_source '.localx' "local prefix"
bad_source '.' "dot alone"
bad_source 'a|b' "pipe"
bad_source '*' "NATS wildcard"
bad_source '>' "NATS full wildcard"
bad_source 'a b' "space"
bad_source "$(printf 'a\nb')" "newline inside"
bad_source "$(printf 'x%.0s' $(seq 1 65))" "65 characters"
check "NULL source is refused" "ERROR:  dhcp_history_store: invalid source" "$(run -c "SELECT n_inserted FROM dhcp_history_store('grammar', NULL, $(docs 1 $NOW), 100, $TENANT_CAP, 20, $LEASE, 400, $NOW)" 2>&1 | grep -m1 '^ERROR' || true)"
check "a trailing newline reaches the function and is refused" "ERROR:  dhcp_history_store: invalid source" "$(run -c "SELECT n_inserted FROM dhcp_history_store('grammar', E'site\\n', $(docs 1 $NOW), 100, $TENANT_CAP, 20, $LEASE, 400, $NOW)" 2>&1 | grep -m1 '^ERROR' || true)"
check "a refused source stored nothing and created no counter" "0|0" "$(tenant_rows grammar)|$(run -c "SELECT count(*) FROM dhcp_history_source_rows WHERE tenant = 'grammar'")"
check "64 characters, underscore and leading underscore are accepted" "1|1|1" "$(store grammar 100 $NOW "$(docs 1 $NOW)" "$(printf 'x%.0s' $(seq 1 64))" | cut -d'|' -f2)|$(store grammar 100 $NOW "$(docs 1 $NOW)" _a-b_1 | cut -d'|' -f2)|$(store grammar 100 $NOW "$(docs 1 $NOW)" Site9 | cut -d'|' -f2)"

echo "--- end clamp and late start"
forever="(SELECT jsonb_build_array(jsonb_build_object('identity', 'forever', 'address', '10.2.0.1', 'mac', 'AA-BB-CC-DD-EE-01', 'starts', $NOW, 'ends', 253402300799, 'action', 'lease-assigned', 'subnet_id', 1)))"
check "a year 9999 end is stored clamped and counted" "0|1|0|0|0|0|0|1|0|0" "$(storex clamp .local "$forever" 100 $NOW)"
check "the stored end is now plus the maximum lease" "$((NOW + LEASE))" "$(run -c "SELECT extract(epoch FROM ends)::bigint FROM dhcp_lease_history WHERE tenant = 'clamp'")"
check "the replay keeps the original identity: a duplicate, not clamped again" "0|0|1|0|0|0|0|0|0|0" "$(storex clamp .local "$forever" 100 $NOW)"
late="(SELECT jsonb_build_array(jsonb_build_object('identity', 'late', 'address', '10.2.0.2', 'mac', 'AA-BB-CC-DD-EE-01', 'starts', 253402300000, 'ends', 253402300799, 'action', 'lease-assigned', 'subnet_id', 1)))"
check "a start beyond now plus the maximum lease is refused and counted" "0|0|0|0|0|0|0|0|0|1" "$(storex clamp .local "$late" 100 $NOW)"
epoch0="(SELECT jsonb_build_array(jsonb_build_object('identity', 'epoch0', 'address', '10.2.0.3', 'mac', 'AA-BB-CC-DD-EE-01', 'starts', 0, 'ends', 0, 'action', 'lease-assigned', 'subnet_id', 1)))"
check "a 1970 end is stale" "0|0|0|0|1|0|0|0|0|0" "$(storex clamp .local "$epoch0" 100 $NOW)"
check "starts never exceed ends after the clamp" "t" "$(run -c "SELECT bool_and(starts <= ends) FROM dhcp_lease_history WHERE tenant = 'clamp'")"

echo "--- source count cap"
check "source one" "0|3|0|0|0|0|0|0|0|0" "$(storex srcs site-1 "$(docs 3 $NOW)" 100 $NOW "" 2)"
check "source two" "0|3|0|0|0|0|0|0|0|0" "$(storex srcs site-2 "$(docs 3 $NOW)" 100 $NOW "" 2)"
check "a third source is refused whole and counted" "0|0|0|0|0|0|0|0|3|0" "$(storex srcs site-3 "$(docs 3 $NOW)" 100 $NOW "" 2)"
check "the refused source left no row and no counter" "0|2" "$(rows srcs site-3)|$(run -c "SELECT count(*) FROM dhcp_history_source_rows WHERE tenant = 'srcs'")"
check "an existing source still stores" "0|1|0|0|0|0|0|0|0|0" "$(storex srcs site-1 "$(docs 1 $((NOW + 50)))" 100 $NOW "" 2)"
check "another tenant has its own source budget" "0|3|0|0|0|0|0|0|0|0" "$(storex srcs-other site-3 "$(docs 3 $NOW)" 100 $NOW "" 2)"
check "expiry of every row of a source frees its slot (and deletes its counter)" "7|3|0|0|0|0|0|0|0|0" "$(storex srcs site-3 "$(docs 3 $((NOW + 500 * DAY)))" 100 $((NOW + 500 * DAY)) "" 2)"
check "counters after expiry are read back against the rows" "-1|-1|3" "$(counter srcs site-1)|$(counter srcs site-2)|$(counter srcs site-3)"
check "an empty batch from a new source at the limit creates nothing" "0|0|0|0|0|0|0|0|0|0" "$(storex srcs site-4 "'[]'::jsonb" 100 $NOW "" 1)"
check "an empty batch from a new source below the limit leaves no zero counter" "0" "$(storex srcs2 site-1 "'[]'::jsonb" 100 $NOW "" 2 >/dev/null; run -c "SELECT count(*) FROM dhcp_history_source_rows WHERE tenant = 'srcs2'")"

echo "--- expiry decreases each source's own counter"
check "A holds old rows, B holds recent rows" "0|5|0|0|0|0|0" "$(store exp 100 $NOW "$(docs 5 $NOW)" site-a)"
check "B stores recent" "0|5|0|0|0|0|0" "$(store exp 100 $((NOW + 399 * DAY)) "$(docs 5 $((NOW + 399 * DAY)))" site-b)"
check "a call as B expires A's rows" "5|0|0|0|0|0|0" "$(store exp 100 $((NOW + 401 * DAY)) "" site-b)"
check "B's counter is untouched, A's row is deleted" "5|-1|5|0" "$(counter exp site-b)|$(counter exp site-a)|$(rows exp site-b)|$(rows exp site-a)"

echo "--- parallel callers"
for caller in 1 2 3 4 5 6 7 8; do
    store par 100 $NOW "$(docs 30 $((NOW + caller * 1000)))" >"/tmp/par-$caller.out" &
done
wait
check "8 parallel callers: rows at the cap" 100 "$(rows par)"
check "8 parallel callers: counter at the cap" 100 "$(counter par)"
check "8 parallel callers: inserted plus refused_full sum" 240 "$(cat /tmp/par-?.out | awk -F"|" '{s += $2 + $4} END {print s}')"
check "8 parallel callers: inserted minus evicted" 100 "$(cat /tmp/par-?.out | awk -F"|" '{s += $2 - $6} END {print s}')"
for caller in 1 2 3 4 5 6 7 8; do
    if (( caller % 2 )); then source=site-a; else source=site-b; fi
    store parsrc 100 $NOW "$(docs 30 $((NOW + caller * 1000)))" "$source" >"/tmp/parsrc-$caller-$source.out" &
done
wait
for source in site-a site-b; do
    check "2 sources in parallel, $source: rows and counter at its cap" "100|100" "$(rows parsrc $source)|$(counter parsrc $source)"
    check "2 sources in parallel, $source: inserted plus refused_full, inserted minus evicted" "120|100" "$(cat /tmp/parsrc-?-$source.out | awk -F"|" '{s += $2 + $4; t += $2 - $6} END {print s "|" t}')"
done
check "2 sources in parallel: the tenant holds both caps" 200 "$(tenant_rows parsrc)"

lock_held() { echo "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND ((classid::bigint << 32) | objid::bigint) = hashtextextended('dhcp_history_store/$1', 0) AND $2)"; }
MAX_POLLS=600
wait_until() {
    local query="$1" attempt
    for attempt in $(seq 1 "$MAX_POLLS"); do
        [[ "$(run -c "$query")" == "t" ]] && return 0
        sleep 0.1
    done
    echo "FAIL timed out waiting for: $query"
    failures=$((failures + 1))
    return 0
}
run -c "CREATE TABLE lock_gate (open boolean NOT NULL); INSERT INTO lock_gate VALUES (false)"
sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$database" -c "BEGIN; SELECT $(call lock .local "$(docs 3 $NOW)" 100 $NOW); DO \$\$ BEGIN FOR i IN 1..$MAX_POLLS LOOP EXIT WHEN (SELECT open FROM lock_gate); PERFORM pg_sleep(0.1); END LOOP; END \$\$; COMMIT" >/dev/null &
holder=$!
wait_until "$(lock_held lock granted)"
store lock 100 $NOW "$(docs 3 $((NOW + 500)))" site-z >/tmp/lock-second.out &
second=$!
wait_until "$(lock_held lock "NOT granted")"
check "second caller (another source) waits on the advisory lock of the first" "advisory" "$(run -c "SELECT wait_event FROM pg_stat_activity WHERE datname = '$database' AND wait_event_type = 'Lock' LIMIT 1")"
run -c "UPDATE lock_gate SET open = true"
wait "$holder" "$second"
check "both callers stored under the lock" 6 "$(tenant_rows lock)"
check "lock counters" "3|3" "$(counter lock)|$(counter lock site-z)"

check "t1481 and t45040 share the old 32-bit hash" "t" "$(run -c "SELECT hashtext('t1481') = hashtext('t45040')")"
run -c "UPDATE lock_gate SET open = false"
sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$database" -c "BEGIN; SELECT $(call t1481 .local "$(docs 3 $NOW)" 100 $NOW); DO \$\$ BEGIN FOR i IN 1..$MAX_POLLS LOOP EXIT WHEN (SELECT open FROM lock_gate); PERFORM pg_sleep(0.1); END LOOP; END \$\$; COMMIT" >/dev/null &
holder=$!
wait_until "$(lock_held t1481 granted)"
other="$(run -c "SET lock_timeout = '20s'; SELECT n_inserted FROM $(call t45040 .local "$(docs 3 $NOW)" 100 $NOW)" 2>&1 | tail -1)"
check "a holder of t1481 does not block t45040" 3 "$other"
check "t45040 waited on no lock" "f" "$(run -c "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted)")"
run -c "UPDATE lock_gate SET open = true"
wait "$holder"
check "slash and quote in a tenant name" 3 "$(run -c "SELECT n_inserted FROM $(call "a/b''c" .local "$(docs 3 $NOW)" 100 $NOW)")"

refused_doc="'[{\"identity\":\"r1\",\"address\":\"10.9.0.1\",\"mac\":\"AA-BB-CC-DD-EE-09\",\"hostname\":null,\"hostname_refused\":true,\"starts\":$NOW,\"ends\":$((NOW + 100)),\"action\":\"lease-assigned\",\"subnet_id\":1},{\"identity\":\"r2\",\"address\":\"10.9.0.2\",\"mac\":\"AA-BB-CC-DD-EE-09\",\"hostname\":\"pc1.example\",\"hostname_refused\":false,\"starts\":$NOW,\"ends\":$((NOW + 100)),\"action\":\"lease-assigned\",\"subnet_id\":1},{\"identity\":\"r3\",\"address\":\"10.9.0.3\",\"mac\":\"AA-BB-CC-DD-EE-09\",\"hostname\":null,\"starts\":$NOW,\"ends\":$((NOW + 100)),\"action\":\"lease-assigned\",\"subnet_id\":1}]'::jsonb"
check "hostname_refused batch inserts three rows" 3 "$(run -c "SELECT n_inserted FROM $(call marked .local "$refused_doc" 100 $NOW)")"
check "refused, valid and absent mark" "10.9.0.1|true|;10.9.0.2|false|pc1.example;10.9.0.3|false|" "$(run -c "SELECT string_agg(host(address) || '|' || hostname_refused::text || '|' || coalesce(hostname, ''), ';' ORDER BY address) FROM dhcp_lease_history WHERE tenant = 'marked'")"

echo "--- a temporary table never shadows the store"
check "a temp table of the same name is not written by the function" "3|0|0" "$(printf '%s\n' "CREATE TEMP TABLE dhcp_lease_history (LIKE public.dhcp_lease_history);" "CREATE TEMP TABLE dhcp_history_source_rows (LIKE public.dhcp_history_source_rows);" "SELECT n_inserted FROM $(call tempt .local "$(docs 3 $NOW)" 100 $NOW);" "SELECT count(*) FROM pg_temp.dhcp_lease_history;" "SELECT count(*) FROM pg_temp.dhcp_history_source_rows;" | run | paste -sd'|')"
check "the rows are in the public table" 3 "$(run -c "SELECT count(*) FROM public.dhcp_lease_history WHERE tenant = 'tempt'")"

echo "--- plans under stale statistics (autovacuum off, no ANALYZE after the load)"
run -c "ALTER TABLE dhcp_lease_history SET (autovacuum_enabled = false); ALTER TABLE dhcp_history_source_rows SET (autovacuum_enabled = false)"
run -c "INSERT INTO dhcp_lease_history (tenant, source, lease_key, address, mac, starts, ends, action, subnet_id) SELECT 'big', 'site-a', sha256(convert_to('big' || g, 'UTF8')), ('10.' || (g % 250) || '.' || (g / 250 % 250) || '.1')::inet, 'AA-BB-CC-DD-' || to_hex(g % 256), to_timestamp($NOW + g), to_timestamp($NOW + g + 100), 'lease-assigned', 1 FROM generate_series(1, 1000000) g"
run -c "INSERT INTO dhcp_history_source_rows VALUES ('big', 'site-a', 1000000)"
plan() {
    sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$database" -c "LOAD 'auto_explain'" -c "SET auto_explain.log_min_duration = 0" -c "SET auto_explain.log_nested_statements = on" \
        -c "SET auto_explain.log_analyze = on" -c "SET auto_explain.log_timing = off" -c "SET client_min_messages = log" -c "$1" 2>&1
}
big_b="$(plan "SELECT * FROM $(call big site-b "$(docs 1000 $((NOW + 5000000)))" 250000 $((NOW + 5000000)))")"
echo "$big_b" | grep -E "Query Text|Seq Scan|Index|Execution|Rows Removed" | cut -c1-220 | sed -n 1,60p
check "a new source B beside a 1M-row source A: no sequential scan of the history table in any inner statement" "0" "$(echo "$big_b" | grep -c "Seq Scan on dhcp_lease_history" || true)"
check "the expiry DELETE ranges on tenant, source and ends together" "1" "$(echo "$big_b" | grep -m1 -c "Index Cond: ((tenant = 'big'::text) AND (source = .*(ends < " || true)"
check "the new source stored its rows beside the big one" "1000|1000000" "$(rows big site-b)|$(rows big site-a)"
new_tenant="$(plan "SELECT * FROM $(call fresh-tenant site-b "$(docs 1000 $NOW)" 250000 $NOW)")"
echo "$new_tenant" | grep -E "Query Text|Seq Scan|Index|Execution" | cut -c1-220 | sed -n 1,40p
check "a brand new tenant before any ANALYZE: no sequential scan of the history table" "0" "$(echo "$new_tenant" | grep -c "Seq Scan on dhcp_lease_history" || true)"
echo "--- expiry plan of a 4 000 000-row, 20-source tenant before any ANALYZE (one DELETE per known source)"
WIDE_NOW=$((NOW + 1000 + 400 * DAY))
run -c "INSERT INTO dhcp_lease_history (tenant, source, lease_key, address, mac, starts, ends, action, subnet_id) SELECT 'wide', 'w' || (g % 20), sha256(convert_to('wide' || g, 'UTF8')), ('10.' || (g % 250) || '.' || (g / 250 % 250) || '.1')::inet, 'AA-BB-CC-DD-' || to_hex(g % 256), to_timestamp($NOW + g), to_timestamp($NOW + g + 100), 'lease-assigned', 1 FROM generate_series(1, 4000000) g"
run -c "INSERT INTO dhcp_history_source_rows SELECT 'wide', 'w' || s, 200000 FROM generate_series(0, 19) s"
wide_expiry="$(plan "SELECT * FROM $(call wide w0 "$(docs 10 $WIDE_NOW)" 250000 $WIDE_NOW "" 5000000 20)")"
echo "$wide_expiry" | grep -E "Query Text|Seq Scan|Index|Execution" | cut -c1-200 | sed -n 1,40p
check "wide tenant: the expiry DELETE of each source ranges on tenant, source and ends together" "1" "$(echo "$wide_expiry" | grep -m1 -c "Index Cond: ((tenant = 'wide'::text) AND (source = .*(ends < " || true)"
check "wide tenant: no sequential scan of the history table in any inner statement" "0" "$(echo "$wide_expiry" | grep -c "Seq Scan on dhcp_lease_history" || true)"
wide_start=$(date +%s)
wide_store="$(run -c "SET statement_timeout = '30s'" -c "SELECT n_expired FROM $(call wide w1 "'[]'::jsonb" 250000 $((WIDE_NOW + 10)) "" 5000000 20)" 2>&1 | tail -1)"
echo "WIDE expiry store: $(( $(date +%s) - wide_start )) s"
check "wide tenant: a second expiry call finishes under a 30 s statement timeout" "t" "$([[ "$wide_store" =~ ^[0-9]+$ ]] && echo t || echo "$wide_store")"
run -c "DELETE FROM dhcp_lease_history WHERE tenant = 'wide'; DELETE FROM dhcp_history_source_rows WHERE tenant = 'wide'"
for lookup in "WHERE tenant = 'big' AND address = '10.1.0.1'::inet AND starts <= to_timestamp($((NOW + 9000000))) ORDER BY starts DESC LIMIT 101" "WHERE tenant = 'big' AND mac = 'AA-BB-CC-DD-1' AND starts < to_timestamp($((NOW + 9000000))) ORDER BY starts DESC LIMIT 101"; do
    echo "EXPLAIN lookup: $(run -c "EXPLAIN SELECT host(address), coalesce(mac, ''), source FROM dhcp_lease_history $lookup" | head -3 | tr '\n' ' ')"
    check "lookup uses an index, not a sequential scan" "0" "$(run -c "EXPLAIN SELECT source FROM dhcp_lease_history $lookup" | grep -c "Seq Scan" || true)"
done

echo "--- capped expiry of a 20-source tenant (20 x 250 000 expired rows) beside a 1 000 000-row tenant: plans under stale statistics, 8 calls in one session"
CAP_NOW=$((NOW + 5000000 + 100 + 400 * DAY + 1))
EXPIRE_CAP=$(grep -o 'max_expire constant bigint := [0-9]*' "$REMOTE_008" | grep -o '[0-9]*$')
run -c "INSERT INTO dhcp_lease_history (tenant, source, lease_key, address, mac, starts, ends, action, subnet_id) SELECT 'cap20', 'c' || (g % 20), sha256(convert_to('cap20' || g, 'UTF8')), ('10.' || (g % 250) || '.' || (g / 250 % 250) || '.1')::inet, 'AA-BB-CC-DD-' || to_hex(g % 256), to_timestamp($NOW + g), to_timestamp($NOW + g + 100), 'lease-assigned', 1 FROM generate_series(1, 5000000) g"
run -c "INSERT INTO dhcp_history_source_rows SELECT 'cap20', 'c' || s, 250000 FROM generate_series(0, 19) s"
run -c "INSERT INTO dhcp_lease_history (tenant, source, lease_key, address, mac, starts, ends, action, subnet_id) SELECT 'other1m', 'o0', sha256(convert_to('other1m' || g, 'UTF8')), ('10.' || (g % 250) || '.' || (g / 250 % 250) || '.1')::inet, 'AA-BB-CC-DD-' || to_hex(g % 256), to_timestamp($NOW + g), to_timestamp($NOW + g + 100), 'lease-assigned', 1 FROM generate_series(1, 1000000) g"
run -c "INSERT INTO dhcp_history_source_rows VALUES ('other1m', 'o0', 1000000)"
check "the cap20 tenant holds 20 x 250 000 rows, none analysed" "5000000|20" "$(run -c "SELECT count(*) || '|' || count(DISTINCT source) FROM dhcp_lease_history WHERE tenant = 'cap20'")"
cap_script=/tmp/cap-session-$database.sql
{
    echo "LOAD 'auto_explain';"
    echo "SET auto_explain.log_min_duration = 0; SET auto_explain.log_nested_statements = on; SET auto_explain.log_analyze = on; SET auto_explain.log_timing = off;"
    echo "SET client_min_messages = log; SET statement_timeout = '30s';"
    for call_number in 1 2 3 4 5 6 7 8; do
        echo "SELECT clock_timestamp() AS started \\gset"
        echo "SELECT 'CALL $call_number ' || n_expired || ' ' || n_expire_capped FROM $(call cap20 c0 "'[]'::jsonb" 250000 $CAP_NOW "" 5000000 20);"
        echo "SELECT 'SECONDS $call_number ' || round(extract(epoch FROM clock_timestamp() - :'started'::timestamptz)::numeric, 2);"
        echo "SELECT 'MISMATCH $call_number ' || count(*) FROM (SELECT source, count(*) AS n FROM dhcp_lease_history WHERE tenant = 'cap20' GROUP BY source) c FULL JOIN (SELECT source, total FROM dhcp_history_source_rows WHERE tenant = 'cap20') r USING (source) WHERE coalesce(r.total, 0) <> coalesce(c.n, 0);"
    done
} > "$cap_script"
sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$database" -f "$cap_script" > /tmp/cap-session-$database.out 2>&1
grep -E "^(CALL|SECONDS|MISMATCH) " /tmp/cap-session-$database.out
expiry_plans="$(awk '/Query Text: (SELECT e.ends|DELETE FROM dhcp_lease_history WHERE tenant = tenant_name AND source = known_source)/ {on = 1} /LOG:  duration|^(CALL|SECONDS|MISMATCH) / {on = 0} on' /tmp/cap-session-$database.out)"
echo "$expiry_plans" | grep -E "Query Text|Delete|Index|Limit|Sort|Seq Scan|Hash|Nested|Rows Removed" | cut -c1-200 | sed -n 1,16p
cap_total=$((EXPIRE_CAP * 20))
check "every call deleted at most the cap per source and capped all 20 sources while rows remained" "$cap_total 20" "$(grep -E '^CALL 1 ' /tmp/cap-session-$database.out | awk '{print $3, $4}')"
check "the last call still deleted the cap per source (250 000 rows hold more than 8 caps)" "$cap_total 20" "$(grep -E '^CALL 8 ' /tmp/cap-session-$database.out | awk '{print $3, $4}')"
check "no call deleted more than the cap per source" 0 "$(grep -E '^CALL ' /tmp/cap-session-$database.out | awk -v max="$cap_total" '$3 > max' | wc -l)"
check "each of the 8 calls ends under 10 s" 0 "$(grep -E '^SECONDS ' /tmp/cap-session-$database.out | awk '$3 > 10' | wc -l)"
check "the counters equal count(*) per source after each of the 8 calls" 0 "$(grep -E '^MISMATCH ' /tmp/cap-session-$database.out | awk '$3 != 0' | wc -l)"
check "the cap20 tenant lost exactly 8 calls of 20 caps" "$((5000000 - 8 * cap_total))" "$(tenant_rows cap20)"
check "the edge query was planned and logged for every source of every call (8 x 20 plans)" 160 "$(echo "$expiry_plans" | grep -c "Query Text: SELECT e.ends")"
check "the range DELETE was planned and logged for every source of every call (8 x 20 plans)" 160 "$(echo "$expiry_plans" | grep -c "Query Text: DELETE FROM dhcp_lease_history")"
check "every edge query and every DELETE is an index scan on the source ends index" 320 "$(echo "$expiry_plans" | grep -c "Index \(Only \)\?Scan using dhcp_lease_history_source_ends")"
check "the edge query runs under a Limit in every call" 160 "$(echo "$expiry_plans" | grep -c "^Limit")"
check "the cutoff or the row comparison is an Index Cond in every expiry plan" 320 "$(echo "$expiry_plans" | grep -c "Index Cond: .*\(ends < \|ROW(ends, starts, lease_key) <= \)")"
check "no Sort, Seq Scan, Hash or Nested Loop join on dhcp_lease_history in any expiry plan" 0 "$(echo "$expiry_plans" | grep -c "Sort\|Seq Scan\|Hash\|Nested Loop\|Join" || true)"
check "a counter row never reaches zero while rows remain" 0 "$(run -c "SELECT count(*) FROM dhcp_history_source_rows WHERE total <= 0")"
rm -f "$cap_script" /tmp/cap-session-$database.out
run -c "DELETE FROM dhcp_lease_history WHERE tenant IN ('cap20', 'other1m'); DELETE FROM dhcp_history_source_rows WHERE tenant IN ('cap20', 'other1m')"
run -c "INSERT INTO dhcp_lease_history (tenant, source, lease_key, address, mac, starts, ends, action, subnet_id) SELECT 'cap_small', 's' || (g % 3), sha256(convert_to('cap_small' || g, 'UTF8')), '10.0.0.5'::inet, 'AA-BB-CC-DD-EE-01', to_timestamp($NOW + g), to_timestamp($NOW + g + 100), 'lease-assigned', 1 FROM generate_series(1, 15) g"
run -c "INSERT INTO dhcp_history_source_rows SELECT 'cap_small', 's' || s, 5 FROM generate_series(0, 2) s"
check "three sources below the cap expire whole and none is counted capped" "15 0" "$(run -c "SELECT n_expired || ' ' || n_expire_capped FROM $(call cap_small s0 "'[]'::jsonb" 250000 $CAP_NOW "" 5000000 20)")"
check "the small tenant is empty and its counters are gone" "0|0" "$(tenant_rows cap_small)|$(run -c "SELECT count(*) FROM dhcp_history_source_rows WHERE tenant = 'cap_small'")"

mismatch="$(run -c "SELECT count(*) FROM (SELECT tenant, source, count(*) AS n FROM dhcp_lease_history GROUP BY tenant, source) c FULL JOIN dhcp_history_source_rows r USING (tenant, source) WHERE coalesce(r.total, 0) <> coalesce(c.n, 0)")"
check "every counter equals its row count per tenant and source, and no counter is left at 0" 0 "$mismatch"
check "no counter row at zero" 0 "$(run -c "SELECT count(*) FROM dhcp_history_source_rows WHERE total <= 0")"
rm -f /tmp/par-?.out /tmp/parsrc-*.out /tmp/lock-second.out
echo "failures=$failures"
exit "$failures"
REMOTE
