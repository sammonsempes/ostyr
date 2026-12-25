#!/bin/bash
# Live checks of the text of `GET /events/search` (R01LG1A) against a real, throwaway ClickHouse that holds the shipped `ostyr.events` table.
# Usage: CLICKHOUSE_ADMIN=user:password live-events-text.sh <plain HTTP URL of the server> <file: the output of `events_statement none 0`>
set -euo pipefail
URL=${1:?usage: live-events-text.sh <url> <statement file>}
STATEMENT=$(cat "${2:?usage: live-events-text.sh <url> <statement file>}")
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
tied_parts() {
    on_ties "DROP TABLE IF EXISTS events SYNC"
    on_ties "CREATE TABLE events AS ostyr.events"
    on_ties "SYSTEM STOP MERGES events"
    for part in $(seq 1 12); do
        on_ties "INSERT INTO events (\`@timestamp\`, tenant, \`host.name\`, message) SELECT fromUnixTimestamp64Milli(toInt64($1), 'UTC'), '$TENANT', 'h1', concat('tied ', toString(1000 * $part + number)) FROM numbers(80)"
    done
}
merge_parts() {
    on_ties "SYSTEM START MERGES events"
    on_ties "OPTIMIZE TABLE events FINAL"
}
# The cursor of the service: the last time shown, and the rows already shown at that time.
tied_walk() {
    local before=$1 skip=0 rows=51 last same page
    for page in $(seq 0 39); do
        [[ "$rows" -gt 50 ]] || continue
        [[ "$page" -ne "$2" ]] || merge_parts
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
shown() { sort "$1" | uniq -c | awk '{ if ($1 > 1) twice++ } END { print "distinct " NR " twice " twice + 0 }'; }
at=$((NOW + 32))
sql "CREATE DATABASE IF NOT EXISTS $TIES"
tied_parts "$at"
check "960 tied lines without a sequence are in parts 1 to 12" \
    "$(on_ties "SELECT count(), min(min_block_number), max(max_block_number) FROM system.parts WHERE database = '$TIES' AND active FORMAT TabSeparated")" "$(printf '12\t1\t12')"
tied_walk "$at" 99 >"/tmp/$TENANT.walk"
check "960 tied lines without a sequence, each once over the page borders" "$(shown "/tmp/$TENANT.walk")" "distinct 960 twice 0"
tied_walk "$at" 5 >"/tmp/$TENANT.walk"
check "the parts are one after the fifth page" "$(on_ties "SELECT count() FROM system.parts WHERE database = '$TIES' AND active")" 1
check "960 tied lines, each once though the parts merge between two pages" "$(shown "/tmp/$TENANT.walk")" "distinct 960 twice 0"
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
rm -f "/tmp/$TENANT.cut" "/tmp/$TENANT.page" "/tmp/$TENANT.walk"
echo "failures: $failures"
[[ "$failures" -eq 0 ]]
