#!/usr/bin/env bash
# Usage: PGHOST=... PGPORT=... PGUSER=... PGDATABASE=<empty scratch database, LC_COLLATE en_US.utf8> crates/vuln-match/tests/systems.sh [migrations dir]
# Checks the systems of vuln_0009.sql on a real PostgreSQL through psql alone: the migration on a store with findings and its rerun, the newest run wins, a text outside
# the grammar takes the row away, tenants, the cap at commit, two rounds at once, the pins and the plans; then the list of the machines of vuln_0010.sql.
# PLANS=1 adds the plans of 50 000 rows under stale statistics (needs a superuser for auto_explain).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
migrations="${1:-$here/migrations}"
failures=0
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -c "$1"; }
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
row() { printf '{"asset":"%s","platform":"%s","version":"%s","end_date":%s,"seen_micros":%s}' "$1" "$2" "$3" "${5:-null}" "$4"; }
gone() { printf '{"asset":"%s","seen_micros":%s}' "$1" "$2"; }
# keep <tenant> <docs> [cap]: rows evicted
keep() { sql "SELECT n_evicted FROM vuln_systems_store('$1', '$2'::jsonb, ${3:-10000})"; }
system_of() { sql "SELECT coalesce(platform, '-') || ' ' || coalesce(version, '-') || ' ' || coalesce(end_date::text, '-') FROM vuln_asset_system('$1', '$2')"; }
held() { sql "SELECT coalesce(string_agg(asset, ',' ORDER BY asset COLLATE \"C\"), '-') FROM vuln_asset_systems WHERE tenant = '$1'"; }
dated() { sql "SELECT vuln_counters_rebuild('$1'); SELECT 1 FROM vuln_scan_store('$1', '$2', '[]'::jsonb, 100, $3, 100, 1, 100, 0, 20000)" >/dev/null; }
# machines <tenant> [rows]: every machine as the list gives it, in its order
machines() {
    sql "SELECT coalesce(string_agg(concat_ws(' ', asset, coalesce(platform, '-'), coalesce(version, '-'), coalesce(end_date::text, '-'), coalesce(scanned_micros::text, '-')), ','), '-')
        FROM vuln_machines('$1', ${2:-501})"
}
names() { sql "SELECT coalesce(string_agg(asset, ','), '-') FROM vuln_machines('$1', ${2:-501})"; }
refused() {
    if keep other "$2" >/dev/null 2>&1; then echo "FAIL $1 was stored"; failures=$((failures + 1)); else echo "PASS $1 is refused by the table"; fi
}

for number in 1 2 3 4 5 6 7 8; do psql -X -q -1 -v ON_ERROR_STOP=1 -f "$migrations/vuln_000$number.sql" >/dev/null; done
sql "SELECT vuln_counters_rebuild('old')" >/dev/null
finding='{"ecosystem":"Debian:12","package":"curl","record_id":"R1","installed_version":"1","fixed_version":null,"cvss":1,"epss":0.1,"kev":false,"priority":1,"aliases_omitted":0}'
sql "SELECT 1 FROM vuln_scan_store('old', 'h1', '[$finding]'::jsonb, 100, 50, 100, 1, 100, 0, 100)" >/dev/null
psql -X -q -1 -v ON_ERROR_STOP=1 -f "$migrations/vuln_0009.sql" >/dev/null

echo "--- the migration on a store with findings"
check "no system is invented" "- - -" "$(system_of old h1)"
check "its finding and its date are still there" "1 50" "$(sql "SELECT count(*) FROM vuln_open_of_asset('old', 'h1', 10)") $(sql "SELECT scanned_micros FROM vuln_asset_scanned('old', 'h1')")"
keep old "[$(row h1 debian 12 1)]" >/dev/null
if psql -X -q -1 -v ON_ERROR_STOP=1 -f "$migrations/vuln_0009.sql" >/dev/null 2>&1; then rerun=accepted; else rerun=refused; fi
check "a second run by hand fails whole and loses nothing" "refused debian 12 -" "$rerun $(system_of old h1)"

echo "--- the newest run wins"
check "two machines in one statement" "0" "$(keep a "[$(row pc debian 12 100 '"2028-06-30"'), $(row pc2 fedora 41 100)]")"
check "the system and its end" "debian 12 2028-06-30" "$(system_of a pc)"
check "a system without an end" "fedora 41 -" "$(system_of a pc2)"
keep a "[$(row pc debian 13 200 '"2030-06-30"')]" >/dev/null
check "an upgrade replaces the old system" "debian 13 2030-06-30" "$(system_of a pc)"
keep a "[$(row pc debian 12 150 '"2028-06-30"')]" >/dev/null
check "an older run after a newer one changes nothing" "debian 13 2030-06-30" "$(system_of a pc)"
keep a "[$(gone pc 150)]" >/dev/null
check "an older run outside the grammar takes nothing away" "debian 13 2030-06-30" "$(system_of a pc)"
keep a "[$(row pc debian 13 200 '"2031-01-01"')]" >/dev/null
check "the same run takes a new end from the table" "debian 13 2031-01-01" "$(system_of a pc)"
keep a "[$(row twice debian 11 1), $(row twice debian 12 2), $(row twice debian 10 1)]" >/dev/null
check "one machine named three times keeps its newest" "debian 12 -" "$(system_of a twice)"
before="$(sql "SELECT xmin FROM vuln_asset_systems WHERE tenant = 'a' AND asset = 'pc'")"
keep a "[$(row pc debian 13 200 '"2031-01-01"')]" >/dev/null
check "a round that says nothing new writes no row" "$before" "$(sql "SELECT xmin FROM vuln_asset_systems WHERE tenant = 'a' AND asset = 'pc'")"
for index in $(seq 1 30); do keep flip "[$(row pc debian "$index" "$index")]" >/dev/null; done
check "a machine that changes its version each round has one row" "pc debian 30 -" "$(held flip) $(system_of flip pc)"

echo "--- a text outside the grammar"
keep a "[$(gone pc 300), $(row pc2 fedora 42 300)]" >/dev/null
check "takes the row away, the others are stored" "- - - fedora 42 -" "$(system_of a pc) $(system_of a pc2)"
keep a "[$(gone never 300)]" >/dev/null
check "of a machine never seen is nothing" "pc2,twice" "$(held a)"
longest="$(printf '1%.0s' $(seq 1 32))"
keep other "[$(row edge "$longest" "$longest" 1)]" >/dev/null
check "32 characters are stored" "$longest $longest -" "$(system_of other edge)"
for bad in '<script>' '../' "${longest}1" '-a' '.a' '_a' '' 'a b' $'12\u202e' 'é'; do
    refused "platform [$bad]" "[$(row x "$bad" 12 1)]"
    refused "version [$bad]" "[$(row x debian "$bad" 1)]"
done
refused "a machine with a space" "[$(row 'a b' debian 12 1)]"
check "nothing of them is held" "edge" "$(held other)"

echo "--- tenants"
keep b "[$(row pc2 ubuntu 24.04 900)]" >/dev/null
check "one name in two tenants is two systems" "fedora 42 - ubuntu 24.04 -" "$(system_of a pc2) $(system_of b pc2)"
keep b "[$(gone pc2 901)]" >/dev/null
check "a removal in one leaves the other" "fedora 42 - - - -" "$(system_of a pc2) $(system_of b pc2)"

echo "--- the cap at commit"
keep capb "[$(row a debian 12 1), $(row b debian 12 1), $(row c debian 12 1)]" >/dev/null
check "one over: the first name of the oldest leaves" "1 b,c,d" "$(keep cap "[$(row d debian 12 5), $(row c debian 12 5), $(row b debian 12 5), $(row a debian 12 5)]" 3) $(held cap)"
check "the oldest leaves, whatever its name" "1 c,d,e" "$(keep cap "[$(row e debian 12 9), $(row d debian 12 9)]" 3) $(held cap)"
check "a round of the same machines evicts nothing" "0 c,d,e" "$(keep cap "[$(row c debian 13 10)]" 3) $(held cap)"
check "another tenant is untouched" "a,b,c" "$(held capb)"
sql "SELECT vuln_systems_store('grow', jsonb_agg(jsonb_build_object('asset', 'm' || i, 'platform', 'debian', 'version', '12', 'seen_micros', i)), 10000) FROM generate_series(1, 10000) i" >/dev/null
check "10 000 machines and one more" "1 10000 - - - debian 12 -" "$(keep grow "[$(row extra debian 12 20000)]") $(sql "SELECT count(*) FROM vuln_asset_systems WHERE tenant = 'grow'") $(system_of grow m1) $(system_of grow extra)"

echo "--- two rounds at once"
coproc HOLDER { psql -X -q -tA -v ON_ERROR_STOP=1; }
holder_in="${HOLDER[1]}"
printf '%s\n' "BEGIN;" "SELECT n_evicted FROM vuln_systems_store('held', '[$(row first debian 12 1)]'::jsonb, 1);" >&"$holder_in"
IFS= read -r -t 60 held_reply <&"${HOLDER[0]}"
second="SET lock_timeout = '300ms'; SELECT n_evicted FROM vuln_systems_store('held', '[$(row second debian 12 2)]'::jsonb, 1)"
check "a round waits for the one of its tenant still open" "0 1" "$held_reply $(sql "$second" 2>&1 | grep -c 'lock timeout')"
check "and not for one of another tenant" "0" "$(sql "SET lock_timeout = '300ms'; SELECT n_evicted FROM vuln_systems_store('free', '[$(row x debian 12 1)]'::jsonb, 1)")"
printf '%s\n' "COMMIT;" "SELECT 'committed';" >&"$holder_in"
IFS= read -r -t 60 held_reply <&"${HOLDER[0]}"
exec {holder_in}>&-
check "once it commits the cap holds" "committed 1 second" "$held_reply $(sql "$second") $(held held)"
for index in $(seq 1 20); do keep race "[$(row "r$index" debian 12 "$index"), $(row same debian "$index" "$index")]" 5 >/dev/null & done
wait
check "twenty rounds at once keep the cap and the newest system" "5 debian 20 -" "$(sql "SELECT count(*) FROM vuln_asset_systems WHERE tenant = 'race'") $(system_of race same)"

echo "--- the machines seen"
psql -X -q -1 -v ON_ERROR_STOP=1 -f "$migrations/vuln_0010.sql" >/dev/null
check "a store from before the migration lists its machine" "h1 debian 12 - 50" "$(machines old)"
check "the names are ordered as in an en_US.utf8 database" "en_US.utf8" "$(sql "SELECT datcollate FROM pg_database WHERE datname = current_database()")"
keep seen "[$(row B debian 12 1 '"2028-06-30"'), $(row ab fedora 41 1)]" >/dev/null
dated seen a 7
dated seen ab 8
dated seen a-b 9
keep theirs "[$(row a ubuntu 24.04 1), $(row a-b ubuntu 24.04 1), $(row z ubuntu 24.04 1)]" >/dev/null
dated theirs B 70
dated theirs z 71
order="$(sql "SELECT string_agg(name, ',' ORDER BY name) FROM (VALUES ('B'), ('a'), ('a-b'), ('ab')) v (name)")"
check "one item each: a system alone, a date alone, both" "B debian 12 2028-06-30 -|a - - - 7|a-b - - - 9|ab fedora 41 - 8" "$(machines seen | tr ',' '\n' | LC_ALL=C sort | paste -sd'|')"
check "in the order of the key, not of the bytes" "$order yes" "$(names seen) $([[ "$order" != 'B,a,a-b,ab' ]] && echo yes)"
for cut in 1 2 3 4; do
    check "the first $cut of both tables together" "$(cut -d, -f"1-$cut" <<<"$order")" "$(names seen "$cut")"
done
keep syscut "[$(row B debian 12 1), $(row a debian 12 1)]" >/dev/null
dated datecut B 1
dated datecut a 1
check "each table is cut in the order of its key" "a a" "$(names syscut 1) $(names datecut 1)"
check "the other tenant has its own" "B - - - 70|a ubuntu 24.04 - -|a-b ubuntu 24.04 - -|z ubuntu 24.04 - 71" "$(machines theirs | tr ',' '\n' | LC_ALL=C sort | paste -sd'|')"
check "a tenant without a machine" "-" "$(machines nobody)"
sql "INSERT INTO vuln_asset_systems SELECT 'cut', 'm' || i, 'debian', '12', NULL, i FROM generate_series(1, 300) i;
    INSERT INTO vuln_asset_scans SELECT 'cut', 'm' || i, i FROM generate_series(201, 500) i"
check "500 machines, 100 of them in both tables" "500 500" "$(sql "SELECT count(*), count(DISTINCT asset) FROM vuln_machines('cut', 501)" | tr '|' ' ')"
dated cut m501 501
check "501 machines" "501 501" "$(sql "SELECT count(*), count(DISTINCT asset) FROM vuln_machines('cut', 501)" | tr '|' ' ')"
dated cut m502 502
check "502 machines are cut at 501" "501 501" "$(sql "SELECT count(*), count(DISTINCT asset) FROM vuln_machines('cut', 501)" | tr '|' ' ')"
check "a temporary table does not shadow the machines" "-" "$(sql "CREATE TEMP TABLE vuln_asset_scans (tenant text, asset text, scanned_micros bigint);
    INSERT INTO vuln_asset_scans VALUES ('nobody', 'unseen', 7); SELECT coalesce(max(asset), '-') FROM vuln_machines('nobody', 501)")"

echo "--- the pins"
check "the three functions keep their pins" "3" "$(sql "SELECT count(*) FROM pg_proc WHERE proname IN ('vuln_systems_store', 'vuln_asset_system', 'vuln_machines')
    AND array_to_string(proconfig, ',') = 'search_path=pg_catalog, public, pg_temp,enable_seqscan=off,enable_bitmapscan=off,jit=off'")"
check "a temporary table does not shadow the systems" "-" "$(sql "CREATE TEMP TABLE vuln_asset_systems (tenant text, asset text, platform text, version text, end_date date, seen_micros bigint);
    INSERT INTO vuln_asset_systems VALUES ('a', 'unseen', 'x', 'y', NULL, 7); SELECT coalesce(max(platform), '-') FROM vuln_asset_system('a', 'unseen')")"

if [[ "${PLANS:-0}" == 1 ]]; then
    echo "--- the plans, 40 000 rows of other tenants and 10 000 of one added after the last ANALYZE"
    sql "ALTER TABLE vuln_asset_systems SET (autovacuum_enabled = false); ANALYZE vuln_asset_systems;
        INSERT INTO vuln_asset_systems SELECT 'fill' || i % 4, 'm' || i, 'debian', '12', NULL, i FROM generate_series(1, 40000) i;
        INSERT INTO vuln_asset_systems SELECT 'stale', 'm' || i, 'debian', '12', NULL, i FROM generate_series(1, 10000) i;
        ALTER TABLE vuln_asset_scans SET (autovacuum_enabled = false); ANALYZE vuln_asset_scans;
        INSERT INTO vuln_asset_scans SELECT 'fill' || i % 4, 'm' || i, i FROM generate_series(1, 40000) i;
        INSERT INTO vuln_asset_scans SELECT 'stale', 'm' || i, i FROM generate_series(5001, 15000) i"
    psql -X -q -v ON_ERROR_STOP=1 2>&1 <<'SQL'
LOAD 'auto_explain';
SET auto_explain.log_min_duration = 0;
SET auto_explain.log_analyze = on;
SET auto_explain.log_buffers = on;
SET auto_explain.log_nested_statements = on;
SET client_min_messages = log;
PREPARE one(text, text) AS SELECT * FROM vuln_asset_system($1, $2);
PREPARE machines(text, bigint) AS SELECT * FROM vuln_machines($1, $2);
PREPARE upgraded(text) AS SELECT * FROM vuln_systems_store($1, (SELECT jsonb_agg(jsonb_build_object('asset', 'm' || i, 'platform', 'debian', 'version', '13', 'seen_micros', 20000 + i)) FROM generate_series(1, 10000) i), 10000);
PREPARE removed(text) AS SELECT * FROM vuln_systems_store($1, (SELECT jsonb_agg(jsonb_build_object('asset', 'm' || i, 'seen_micros', 40000 + i)) FROM generate_series(1, 9999) i), 10000);
PREPARE more(text) AS SELECT * FROM vuln_systems_store($1, (SELECT jsonb_agg(jsonb_build_object('asset', 'n' || i, 'platform', 'debian', 'version', '13', 'seen_micros', 90000 + i)) FROM generate_series(1, 10000) i), 10000);
EXECUTE one('stale', 'm77');
EXECUTE machines('stale', 501);
EXECUTE upgraded('stale');
EXECUTE removed('stale');
EXECUTE more('stale');
SQL
fi
echo "failures=$failures"
exit "$((failures > 0))"
