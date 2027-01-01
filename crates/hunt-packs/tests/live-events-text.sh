#!/bin/bash
# Live checks of the text of `GET /events/search` (R01LG1A) against a real, throwaway ClickHouse that holds the shipped `ostyr.events` table.
# The server must have its `part_log` on: the kind of each merge is read there.
# Usage: CLICKHOUSE_ADMIN=user:password live-events-text.sh <plain HTTP URL of the server> <file: `events_statement none 0`> <file: `events_statement ip 0`>
set -euo pipefail
URL=${1:?usage: live-events-text.sh <url> <statement file> <statement file of an address>}
STATEMENT=$(cat "${2:?usage: live-events-text.sh <url> <statement file> <statement file of an address>}")
ADDRESS_STATEMENT=$(cat "${3:?usage: live-events-text.sh <url> <statement file> <statement file of an address>}")
TENANT="lg1a-text"
OTHER="lg1a-other"
TIES="lg1a_ties"
failures=0

sql() { curl --fail-with-body --silent --show-error --noproxy '*' --max-time 60 --user "$CLICKHOUSE_ADMIN" --data-binary "$1" "$URL/?database=ostyr"; }
page() {
    curl --fail-with-body --silent --show-error --noproxy '*' --max-time 60 --user "$CLICKHOUSE_ADMIN" \
        --data-binary "${STATEMENT/OFFSET 0 /OFFSET $2 }" "$URL/?database=ostyr&readonly=2&param_tenant=$TENANT&param_from_ms=$1&param_before_ms=$1"
}
check() {
    if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got $(cut -c1-200 <<<"$2"), wanted $(cut -c1-200 <<<"$3")"; failures=$((failures + 1)); fi
}
insert() {
    sql "INSERT INTO events (\`@timestamp\`, tenant, \`event.id\`, \`host.name\`, message) SELECT fromUnixTimestamp64Milli(toInt64($1), 'UTC'), '$2', $3, 'h1', $4 FROM numbers($5)"
}

sql "DELETE FROM events WHERE tenant IN ('$TENANT', '$OTHER')"
NOW=$(($(date +%s%3N) - 60000))
step=0
for size in 0 511 512 513 4096; do
    at=$((NOW + step))
    insert "$at" "$TENANT" "'e'" "repeat('m', $size)" 1
    left=$((size > 512 ? size - 512 : 0))
    check "a text of $size bytes" "$(page "$at" 0 | jq -r '"\(.out_message | utf8bytelength) \(.out_message_omitted)"')" "$((size - left)) $left"
    step=$((step + 1))
done

at=$((NOW + 10))
insert "$at" "$TENANT" "'e'" "concat(repeat('m', 511), 'é', 'z')" 1
page "$at" 0 >"/tmp/$TENANT.cut"
check "a cut inside a character is valid UTF-8" "$(iconv -f UTF-8 -t UTF-8 "/tmp/$TENANT.cut" >/dev/null 2>&1 && echo valid)" valid
check "a cut inside a character counts the bytes left out" "$(jq -r '"\(.out_message | length) \(.out_message[511:] | @uri) \(.out_message_omitted)"' "/tmp/$TENANT.cut")" "512 %EF%BF%BD 2"

at=$((NOW + 20))
insert "$at" "$TENANT" "'e'" "concat('x\"}', char(10), '{\"out_time\":\"1\"}', char(10), ' FORMAT TabSeparated', char(27))" 1
check "a line that imitates a row is one row" "$(page "$at" 0 | wc -l) $(page "$at" 0 | jq -r '.out_message | @base64')" \
    "1 $(printf 'x"}\n{"out_time":"1"}\n FORMAT TabSeparated\033' | base64 -w0)"

twins() {
    sql "INSERT INTO events (\`@timestamp\`, tenant, \`event.sequence\`, \`event.id\`, \`host.name\`, message) SELECT fromUnixTimestamp64Milli(toInt64($1), 'UTC'), '$TENANT', $2, $3, 'h1', concat('twin ', toString(1000 * $4 + number)) FROM numbers(400)"
}
walk() {
    for offset in $(seq 0 50 1150); do page "$1" "$offset" | head -n 50 | jq -r .out_message; done
}
at=$((NOW + 30))
for part in 1 2 3; do twins "$at" "1000 * $part + number" "''" "$part"; done
check "1 200 events that differ by their text and sequence only, each once over the page borders" "$(walk "$at" | sort -u | wc -l)" 1200
at=$((NOW + 31))
for part in 1 2 3; do twins "$at" "1000 * $part + number" "concat('id-', toString(9000 - 1000 * $part - number))" "$part"; done
check "the sequence alone decides, whatever the id" "$(walk "$at" | sha256sum)" "$(walk "$at" | sort -u | sha256sum)"

check "the two last keys of the sort are fixed-size numbers" \
    "$(sql "SELECT DISTINCT toTypeName(\`_block_number\`), toTypeName(\`_part_offset\`) FROM events WHERE tenant = '$TENANT' FORMAT TabSeparated")" "$(printf 'UInt64\tUInt64')"

on_ties() { curl --fail-with-body --silent --show-error --noproxy '*' --max-time 60 --user "$CLICKHOUSE_ADMIN" --data-binary "$1" "$URL/?database=$TIES"; }
# The place of a line in the list, from its insert alone: its sequence, then its part, then its place in the part.
SEQUENCE='if(number % 3 = 0, 0, (7 * part + number) % 40)'
VERTICAL='min_bytes_for_wide_part = 0, min_rows_for_wide_part = 0, vertical_merge_algorithm_min_rows_to_activate = 1, vertical_merge_algorithm_min_bytes_to_activate = 0'
HORIZONTAL='vertical_merge_algorithm_min_rows_to_activate = 1000000000'
new_table() { # settings
    on_ties "DROP TABLE IF EXISTS events SYNC"
    on_ties "CREATE TABLE events AS ostyr.events"
    on_ties "ALTER TABLE events MODIFY SETTING $1"
    on_ties "SYSTEM STOP MERGES events"
}
tied_parts() { # time settings
    new_table "$2"
    for part in $(seq 1 12); do
        on_ties "INSERT INTO events (\`@timestamp\`, \`event.ingested\`, tenant, \`event.sequence\`, \`event.dataset\`, \`host.name\`, \`host.ip\`, message)
            WITH $part AS part SELECT fromUnixTimestamp64Milli(toInt64($1), 'UTC') AS at, at, '$TENANT', $SEQUENCE, concat('d', toString((number + part) % 4)), concat('h', toString((7 * number + part) % 12)), ['192.0.2.1'],
            concat('tied ', toString(1000 * part + number)) FROM numbers(80)"
    done
}
tied_list() {
    sql "SELECT concat('tied ', toString(1000 * part + number)) FROM (SELECT arrayJoin(range(1, 13)) AS part, number, $SEQUENCE AS sequence FROM numbers(80)) ORDER BY sequence, part, number LIMIT $1 FORMAT TabSeparated"
}
merge_parts() {
    on_ties "SYSTEM START MERGES events"
    on_ties "OPTIMIZE TABLE events FINAL"
}
merge_kinds() {
    on_ties "SYSTEM FLUSH LOGS"
    on_ties "SELECT DISTINCT merge_algorithm FROM system.part_log WHERE event_type = 'MergeParts' AND error = 0 AND table_uuid = (SELECT uuid FROM system.tables WHERE database = '$TIES' AND name = 'events') FORMAT TabSeparated"
}
lines_of() { # time first-sequence host text rows
    on_ties "INSERT INTO events (\`@timestamp\`, tenant, \`event.sequence\`, \`host.name\`, message) SELECT fromUnixTimestamp64Milli(toInt64($1), 'UTC'), '$TENANT', if($2 = 0, 0, $2 + number), '$3', concat('$4 ', toString(number)) FROM numbers($5)"
}
late_lines() { lines_of "$at" 0 a0 late 20; }
# The cursor of the service: the last time shown, and the rows already shown at that time. tied_walk <time> <page> <what happens before that page>
tied_walk() {
    local before=$1 skip=0 rows=51 last same page
    for page in $(seq 0 39); do
        [[ "$rows" -gt 50 ]] || continue
        [[ "$page" -ne "$2" ]] || "$3"
        curl --fail-with-body --silent --show-error --noproxy '*' --max-time 60 --user "$CLICKHOUSE_ADMIN" --data-binary "${STATEMENT/OFFSET 0 /OFFSET $skip }" \
            "$URL/?database=$TIES&readonly=2&param_tenant=$TENANT&param_from_ms=0&param_before_ms=$before" >"/tmp/$TENANT.page"
        rows=$(wc -l <"/tmp/$TENANT.page")
        head -n 50 "/tmp/$TENANT.page" | jq -r .out_message
        last=$(head -n 50 "/tmp/$TENANT.page" | tail -n 1 | jq -r .out_time)
        same=$(head -n 50 "/tmp/$TENANT.page" | jq -r .out_time | grep -cx "$last")
        [[ "$last" != "$before" ]] || same=$((same + skip))
        before=$last
        skip=$same
    done
}
address_page() {
    curl --fail-with-body --silent --show-error --noproxy '*' --max-time 60 --user "$CLICKHOUSE_ADMIN" --data-binary "$ADDRESS_STATEMENT" \
        "$URL/?database=$TIES&readonly=2&param_tenant=$TENANT&param_from_ms=$1&param_before_ms=$1&param_upper_ms=$1&param_ip=192.0.2.1" | jq -r .out_message
}
shown() { sort "$@" | uniq -c | awk '{ if ($1 > 1) twice += $1 - 1 } END { print "distinct " NR " twice " twice + 0 }'; }
at=$((NOW + 32))
sql "CREATE DATABASE IF NOT EXISTS $TIES"
tied_list 960 >"/tmp/$TENANT.list"
for kind in Vertical Horizontal; do
    settings=$VERTICAL
    [[ "$kind" == Vertical ]] || settings=$HORIZONTAL
    tied_parts "$at" "$settings"
    check "$kind: 960 tied lines of 12 hosts and 4 sources, with and without a sequence, are in parts 1 to 12" \
        "$(on_ties "SELECT count(), min(min_block_number), max(max_block_number) FROM system.parts WHERE database = '$TIES' AND active FORMAT TabSeparated")" "$(printf '12\t1\t12')"
    tied_walk "$at" 99 true >"/tmp/$TENANT.walk"
    check "$kind: 960 tied lines, each once over the page borders" "$(shown "/tmp/$TENANT.walk")" "distinct 960 twice 0"
    check "$kind: in the order of their insert" "$(sha256sum <"/tmp/$TENANT.walk")" "$(sha256sum <"/tmp/$TENANT.list")"
    check "$kind: the page of an address is the one of the insert" "$(address_page "$at" | sha256sum)" "$(tied_list 51 | sha256sum)"
    tied_walk "$at" 5 merge_parts >"/tmp/$TENANT.walk"
    check "$kind: the parts are one after the fifth page" "$(on_ties "SELECT count() FROM system.parts WHERE database = '$TIES' AND active")" 1
    check "$kind: that is the kind of the merge" "$(merge_kinds)" "$kind"
    check "$kind: 960 tied lines, each once though the parts merge between two pages" "$(shown "/tmp/$TENANT.walk")" "distinct 960 twice 0"
    check "$kind: in the order of their insert after the merge too" "$(sha256sum <"/tmp/$TENANT.walk")" "$(sha256sum <"/tmp/$TENANT.list")"
    check "$kind: the page of an address is the same after the merge" "$(address_page "$at" | sha256sum)" "$(tied_list 51 | sha256sum)"
done

new_table "$VERTICAL"
lines_of "$at" 0 h5 older 400
tied_walk "$at" 1 late_lines >"/tmp/$TENANT.walk"
check "20 late lines among lines without a sequence come last, whatever their host: no line twice, none lost" "$(shown "/tmp/$TENANT.walk")" "distinct 420 twice 0"
new_table "$VERTICAL"
lines_of "$at" 1 h5 older 400
tied_walk "$at" 1 late_lines >"/tmp/$TENANT.walk"
check "20 late lines without a sequence among lines with one come first: 20 older lines twice, none lost, the late ones not shown" \
    "$(shown "/tmp/$TENANT.walk") late $(grep -c '^late' "/tmp/$TENANT.walk")" "distinct 400 twice 20 late 0"
sql "DROP DATABASE $TIES SYNC"

at=$((NOW + 40))
sql "INSERT INTO events (\`@timestamp\`, tenant, \`event.id\`, \`host.name\`, \`event.kind\`, \`event.category\`, \`event.action\`, \`event.outcome\`, \`event.dataset\`, \`user.name\`, \`source.ip\`, \`destination.ip\`, \`destination.port\`, \`process.name\`, message)
    WITH repeat(char(1), 4096) AS wide SELECT fromUnixTimestamp64Milli(toInt64($at), 'UTC'), '$TENANT', toString(number), wide, wide, arrayMap(entry -> wide, range(9)), wide, wide, wide, wide, wide, wide, 65535, wide, wide FROM numbers(51)"
check "51 rows of control characters, longest line under 16 384 bytes" \
    "$(LC_ALL=C page "$at" 0 | LC_ALL=C awk '{ if (length($0) > most) most = length($0) } END { print NR, (most <= 16384 ? "fits" : "too long: " most) }')" "51 fits"
LC_ALL=C page "$at" 0 | LC_ALL=C awk '{ if (length($0) > most) most = length($0) } END { print "     longest line: " most " bytes" }'

at=$((NOW + 50))
insert "$at" "$OTHER" "'e'" "'text of the other tenant'" 1
check "another tenant's line is not read" "$(page "$at" 0 | wc -l)" 0

plan="EXPLAIN ${STATEMENT% FORMAT JSONEachRow}"
check "the text is read lazily at the last offset" "$(curl --fail-with-body --silent --noproxy '*' --user "$CLICKHOUSE_ADMIN" --data-binary "${plan/OFFSET 0 /OFFSET 1000 }" \
    "$URL/?database=ostyr&param_tenant=$TENANT&param_from_ms=0&param_before_ms=$at" | grep -c LazilyReadFromMergeTree)" 1

sql "DELETE FROM events WHERE tenant IN ('$TENANT', '$OTHER')"
rm -f "/tmp/$TENANT.cut" "/tmp/$TENANT.page" "/tmp/$TENANT.walk" "/tmp/$TENANT.list"
echo "failures: $failures"
[[ "$failures" -eq 0 ]]
