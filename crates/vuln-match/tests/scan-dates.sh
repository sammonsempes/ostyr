#!/usr/bin/env bash
# Usage: PGHOST=... PGPORT=... PGUSER=... PGDATABASE=<empty scratch database> crates/vuln-match/tests/scan-dates.sh [migrations dir]
# Checks the look dates of vuln_0008.sql on a real PostgreSQL through psql alone: the date of a clean and of a dirty asset, the two kinds of incomplete look,
# a failed look, a clock set back, the cap at commit and its fixed order, two looks at once, tenants, the names at the grammar's bounds and the plans.
# PLANS=1 adds the plans of 50 000 rows under stale statistics (needs a superuser for auto_explain).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
migrations="${1:-$here/migrations}"
failures=0
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -c "$1"; }
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
doc() { printf '{"ecosystem":"Debian:12","package":"%s","record_id":"R1","installed_version":"1","fixed_version":null,"cvss":1,"epss":0.1,"kev":false,"priority":%s,"aliases_omitted":0}' "$1" "${2:-1}"; }
# look <tenant> <asset> <docs> <now> [refused before] [open cap] [dated cap]: inserted|resolved|no room|dates evicted
look() {
    sql "SELECT n_inserted || '|' || n_resolved || '|' || n_refused_no_room || '|' || n_scans_evicted
        FROM vuln_scan_store('$1', '$2', '$3'::jsonb, ${6:-2000000}, $4, 1000000, 3600000000, 100000, ${5:-0}, ${7:-10000})"
}
date_of() { sql "SELECT coalesce(scanned_micros::text, 'none') FROM vuln_asset_scanned('$1', '$2')"; }
summary() { sql "SELECT n_assets || '|' || coalesce(oldest_micros::text, '-') || '|' || coalesce(last_micros::text, '-') FROM vuln_scan_summary('$1')"; }
dated() { sql "SELECT coalesce(string_agg(asset, ',' ORDER BY asset COLLATE \"C\"), '-') FROM vuln_asset_scans WHERE tenant = '$1'"; }
open_rows() { sql "SELECT count(*) FROM vuln_open_of_asset('$1', '$2', 1000)"; }

for number in 1 2 3 4 5 6 7; do psql -X -q -1 -v ON_ERROR_STOP=1 -f "$migrations/vuln_000$number.sql" >/dev/null; done
sql "SELECT vuln_counters_rebuild(t) FROM unnest(ARRAY['old','a','b','cap','capb','race','grow','stale','other','held','free']) t" >/dev/null
sql "SELECT 1 FROM vuln_scan_store('old', 'h1', '[$(doc curl)]'::jsonb, 100, 50, 100, 1, 100)" >/dev/null
psql -X -q -1 -v ON_ERROR_STOP=1 -f "$migrations/vuln_0008.sql" >/dev/null

echo "--- the migration on a store with findings"
check "no date is invented" "none" "$(date_of old h1)"
check "its finding is still open" "1" "$(open_rows old h1)"
check "a tenant without a date has an empty summary" "0|-|-" "$(summary old)"

echo "--- the date of a look"
check "a clean look" "0|0|0|0" "$(look a clean '[]' 100)"
check "a clean asset is dated" "100" "$(date_of a clean)"
check "a look with a finding" "1|0|0|0" "$(look a dirty "[$(doc curl)]" 200)"
check "it is dated too" "200" "$(date_of a dirty)"
check "an asset never seen has none" "none" "$(date_of a unseen)"
check "the same name in another tenant has none" "none" "$(date_of b clean)"
look b clean '[]' 900 >/dev/null
check "each tenant has its own date of one name" "100 900" "$(date_of a clean) $(date_of b clean)"
check "the summary counts one tenant, the oldest first" "2|100|200" "$(summary a)"
look a clean '[]' 9999 >/dev/null
look a clean '[]' 150 >/dev/null
check "after a clock set back the date is that of the last look" "150" "$(date_of a clean)"

echo "--- a look that is not complete or fails"
look a dirty "[$(doc curl)]" 300 1 >/dev/null
check "findings refused before the store leave the old date" "200" "$(date_of a dirty)"
check "a first look with refused findings gives none" "0|0|0|0 none" "$(look a partial '[]' 300 2) $(date_of a partial)"
check "a finding refused for room" "0|0|1|0" "$(look a dirty "[$(doc curl), $(doc wget)]" 400 0 1)"
check "leaves the old date" "200" "$(date_of a dirty)"
if sql "SELECT 1 FROM vuln_scan_store('a', 'dirty', '[$(doc 'b d')]'::jsonb, 100, 500, 100, 1, 100, 0, 100)" >/dev/null 2>&1; then echo "FAIL a bad row was stored"; failures=$((failures + 1)); fi
check "a look that fails leaves the date and the findings" "200 1" "$(date_of a dirty) $(open_rows a dirty)"
sql "BEGIN; SELECT 1 FROM vuln_scan_store('a', 'clean', '[]'::jsonb, 100, 600, 100, 1, 100, 0, 100); ROLLBACK;" >/dev/null
check "a look rolled back leaves the date" "150" "$(date_of a clean)"
check "a tenant without counters is not dated" "1 none" "$(sql "SELECT n_counters_missing FROM vuln_scan_store('new', 'h1', '[]'::jsonb, 100, 1, 100, 1, 100, 0, 100)") $(date_of new h1)"

echo "--- the cap at commit"
for name in d c b a; do look cap "$name" "[$(doc curl)]" 10 0 100 3 >/dev/null; done
check "over the cap the first name of the oldest date leaves" "b,c,d" "$(dated cap)"
check "its findings stay open" "1" "$(open_rows cap a)"
check "the date evicted is counted" "0|0|0|1" "$(look cap e '[]' 20 0 100 3)"
check "in the fixed order" "c,d,e" "$(dated cap)"
check "a look at a dated asset evicts nothing" "0|0|0|0" "$(look cap c "[$(doc curl)]" 30 0 100 3)"
check "the oldest date leaves, whatever its name" "0|0|0|1 c,e,f" "$(look cap f '[]' 40 0 100 3) $(dated cap)"
check "a lower cap takes every excess date at once" "0|0|0|3 g" "$(look cap g '[]' 50 0 100 1) $(dated cap)"
for name in a b c; do look capb "$name" '[]' 1 0 100 3 >/dev/null; done
look cap h '[]' 60 0 100 1 >/dev/null
check "another tenant is untouched" "a,b,c" "$(dated capb)"
sql "SELECT count(n) FROM generate_series(1, 10000) i, LATERAL vuln_scan_store('grow', 'm' || i, '[]'::jsonb, 100, i, 100, 1, 100, 0, 10000) n" >/dev/null
check "10 000 assets are dated" "10000|1|10000" "$(summary grow)"
check "one more evicts one" "0|0|0|1" "$(look grow extra '[]' 20000)"
check "the oldest is gone and the count is the cap" "10000|2|20000 none" "$(summary grow) $(date_of grow m1)"

echo "--- two looks at once"
coproc HOLDER { psql -X -q -tA -v ON_ERROR_STOP=1; }
holder_in="${HOLDER[1]}"
printf '%s\n' "BEGIN;" "SELECT n_inserted FROM vuln_scan_store('held', 'first', '[]'::jsonb, 100, 1, 100, 1, 100, 0, 1);" >&"$holder_in"
IFS= read -r -t 60 held_reply <&"${HOLDER[0]}"
second="SET lock_timeout = '300ms'; SELECT n_scans_evicted FROM vuln_scan_store('held', 'second', '[]'::jsonb, 100, 2, 100, 1, 100, 0, 1)"
check "a look waits for the one of its tenant still open" "0 1" "$held_reply $(sql "$second" 2>&1 | grep -c 'lock timeout')"
check "and not for one of another tenant" "0" "$(sql "SET lock_timeout = '300ms'; SELECT n_scans_evicted FROM vuln_scan_store('free', 'second', '[]'::jsonb, 100, 2, 100, 1, 100, 0, 1)")"
printf '%s\n' "COMMIT;" "SELECT 'committed';" >&"$holder_in"
IFS= read -r -t 60 held_reply <&"${HOLDER[0]}"
exec {holder_in}>&-
check "once it commits the cap holds and the oldest leaves" "committed 1 second" "$held_reply $(sql "$second") $(dated held)"
for index in $(seq 1 20); do look race "r$index" '[]' "$index" 0 100 5 >/dev/null & done
wait
check "twenty looks at once keep the cap" "5" "$(sql "SELECT count(*) FROM vuln_asset_scans WHERE tenant = 'race'")"
for index in $(seq 1 10); do look race same '[]' "$((100 + index))" 0 100 5 >/dev/null & done
wait
check "ten looks at one asset keep one row" "1" "$(sql "SELECT count(*) FROM vuln_asset_scans WHERE tenant = 'race' AND asset = 'same'")"

echo "--- names at the bounds of the grammar"
longest="$(printf 'x%.0s' $(seq 1 128))"
for name in "$longest" '~' '!' "a''b"; do look other "$name" '[]' 1 >/dev/null; done
check "128 bytes, both ends of printable ASCII and a quote are dated" "4|1|1" "$(summary other)"
for name in "${longest}x" '' '-a' 'a b' $'a\tb' 'é'; do
    if look other "$name" '[]' 1 >/dev/null 2>&1; then echo "FAIL a name outside the grammar was dated"; failures=$((failures + 1)); fi
done
check "a name outside the grammar is not" "4|1|1" "$(summary other)"

echo "--- the pins"
check "every function keeps its pins" "3" "$(sql "SELECT count(*) FROM pg_proc WHERE proname IN ('vuln_scan_store', 'vuln_asset_scanned', 'vuln_scan_summary')
    AND array_to_string(proconfig, ',') = 'search_path=pg_catalog, public, pg_temp,enable_seqscan=off,enable_bitmapscan=off,jit=off'")"
check "a temporary table does not shadow the dates" "none" "$(sql "CREATE TEMP TABLE vuln_asset_scans (tenant text, asset text, scanned_micros bigint);
    INSERT INTO vuln_asset_scans VALUES ('a', 'unseen', 7); SELECT coalesce(scanned_micros::text, 'none') FROM vuln_asset_scanned('a', 'unseen')")"

if [[ "${PLANS:-0}" == 1 ]]; then
    echo "--- the plans, 40 000 rows of other tenants and 10 000 of one added after the last ANALYZE"
    sql "ALTER TABLE vuln_asset_scans SET (autovacuum_enabled = false); ANALYZE vuln_asset_scans;
        INSERT INTO vuln_asset_scans SELECT 'fill' || i % 4, 'm' || i, i FROM generate_series(1, 40000) i;
        INSERT INTO vuln_asset_scans SELECT 'stale', 'm' || i, i FROM generate_series(1, 10000) i"
    psql -X -q -v ON_ERROR_STOP=1 2>&1 <<'SQL'
LOAD 'auto_explain';
SET auto_explain.log_min_duration = 0;
SET auto_explain.log_analyze = on;
SET auto_explain.log_buffers = on;
SET auto_explain.log_nested_statements = on;
SET client_min_messages = log;
PREPARE one(text, text) AS SELECT * FROM vuln_asset_scanned($1, $2);
PREPARE whole(text) AS SELECT * FROM vuln_scan_summary($1);
PREPARE store(text, text) AS SELECT * FROM vuln_scan_store($1, $2, '[]'::jsonb, 100, 99999, 100, 1, 100, 0, 10000);
EXECUTE one('stale', 'm77');
EXECUTE whole('stale');
EXECUTE store('stale', 'm77');
EXECUTE store('stale', 'one-more');
SQL
fi
echo "failures=$failures"
exit "$((failures > 0))"
