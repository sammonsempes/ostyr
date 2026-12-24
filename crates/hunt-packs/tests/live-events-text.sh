#!/bin/bash
# Live checks of the text of `GET /events/search` (R01LG1A) against a real, throwaway ClickHouse that holds the shipped `ostyr.events` table.
# Usage: CLICKHOUSE_ADMIN=user:password live-events-text.sh <plain HTTP URL of the server> <file: the output of `events_statement none 0`>
set -euo pipefail
URL=${1:?usage: live-events-text.sh <url> <statement file>}
STATEMENT=$(cat "${2:?usage: live-events-text.sh <url> <statement file>}")
TENANT="lg1a-text"
OTHER="lg1a-other"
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
for part in 1 2 3; do twins "$at" 0 "concat('id-', toString(1000 * $part + number))" "$part"; done
check "1 200 events that differ by their text and id only, each once over the page borders" "$(walk "$at" | sort -u | wc -l)" 1200
at=$((NOW + 32))
for part in 1 2 3; do twins "$at" "1000 * $part + number" "concat('id-', toString(9000 - 1000 * $part - number))" "$part"; done
check "the sequence decides before the id" "$(walk "$at" | sha256sum)" "$(walk "$at" | sort -u | sha256sum)"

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
rm -f "/tmp/$TENANT.cut"
echo "failures: $failures"
[[ "$failures" -eq 0 ]]
