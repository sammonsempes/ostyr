#!/bin/bash
# Live checks of the filters of `/events/search` (R01LG2A) against a real, throwaway ClickHouse that holds the shipped `ostyr.events` table.
# Usage: CLICKHOUSE_ADMIN=user:password live-events-search.sh <HTTP URL of the server> <the built example `events_statement`>
set -euo pipefail
URL=${1:?usage: live-events-search.sh <url> <events_statement>}
STATEMENT=${2:?usage: live-events-search.sh <url> <events_statement>}
TENANT="lg2a-search"
OTHER="lg2a-other"
failures=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

post() { curl --fail-with-body --silent --show-error --noproxy '*' --max-time 60 --user "$CLICKHOUSE_ADMIN" "$@"; }
sql() { post --data-binary "$1" "$URL/?database=ostyr"; }
# search <parts of the statement> <offset> [<name of a parameter>=<value>]...
search() {
    local parts=$1 offset=$2 values=() value
    shift 2
    for value in "$@"; do values+=(--url-query "param_$value"); done
    "$STATEMENT" "$parts" "$offset" >"$work/statement"
    post --dump-header "$work/head" --data-binary "@$work/statement" --url-query database=ostyr --url-query readonly=2 --url-query wait_end_of_query=1 \
        --url-query "param_tenant=$TENANT" --url-query "param_from_ms=$FROM" --url-query "param_before_ms=$NOW" --url-query "param_upper_ms=$NOW" "${values[@]}" "$URL/"
}
found() { search "$@" | jq -r .out_message | sort | paste -sd'|'; }
read_rows() { search "$@" >/dev/null && sed -n 's/^X-ClickHouse-Summary: //p' "$work/head" | tr -d '\r' | jq -r .read_rows; }
check() {
    if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got $(cut -c1-200 <<<"$2"), wanted $(cut -c1-200 <<<"$3")"; failures=$((failures + 1)); fi
}
insert() { # tenant host address dataset text [rows]
    sql "INSERT INTO events (\`@timestamp\`, \`event.ingested\`, tenant, \`event.id\`, \`host.name\`, \`host.ip\`, \`event.dataset\`, message)
        SELECT fromUnixTimestamp64Milli(toInt64($NOW - 1000 - intDiv(number, 7)), 'UTC') AS at, at, '$1', 'e', '$2', ['$3'], '$4', $5 FROM numbers(${6:-1})"
}

NOW=$(date +%s%3N)
FROM=$((NOW - 3600000))
sql "DELETE FROM events WHERE tenant IN ('$TENANT', '$OTHER')"

for text in 'pct 100%_a' 'pct 100xya' 'pct 100%ba' 'dot a.c' 'dot abc' 'star x*z' 'star xyz' 'Case MiXed'; do insert "$TENANT" h1 192.0.2.1 plain "'$text'"; done
insert "$TENANT" h1 192.0.2.1 plain "concat(repeat('m', 4000), ' deep-word')"
insert "$TENANT" h1 192.0.2.1 plain "'accent École'"
insert "$TENANT" h1 192.0.2.1 plain "'quote '' OR 1=1 {tenant:String} back\\\\slash'"
check "a percent sign and an underscore mean themselves" "$(found text 0 'text=100%_a')" 'pct 100%_a'
check "a dot means itself" "$(found text 0 'text=a.c')" 'dot a.c'
check "a star means itself" "$(found text 0 'text=x*z')" 'star x*z'
check "the case of ASCII letters is ignored" "$(found text 0 'text=cAsE mixed')" 'Case MiXed'
check "the case of an accented letter is not" "$(found text 0 'text=école')" ''
check "an accented letter is found as written" "$(found text 0 'text=École')" 'accent École'
check "a quote, a condition and a parameter are text" "$(found text 0 "text=' OR 1=1 {tenant:String}" | wc -l)" 1
check "a backslash is text" "$(found text 0 'text=back\\slash' | wc -c)" "$(printf '%s\n' "quote ' OR 1=1 {tenant:String} back\\slash" | wc -c)"
check "a word past byte 512 is found, the line shown up to 512" "$(search text 0 text=deep-word | jq -r '"\(.out_message | length) \(.out_message_omitted)"')" '512 3498'

for row in 'h2 192.0.2.2 src word' 'h3 192.0.2.3 src word' 'h2 192.0.2.2 oth word' 'h2 192.0.2.2 src none'; do
    read -r host address dataset word <<<"$row"
    insert "$TENANT" "$host" "$address" "$dataset" "'and $host $dataset $word'"
done
insert "$OTHER" h2 192.0.2.2 src "'and h2 src word of the other tenant'"
insert "$OTHER" h2 192.0.2.2 src "'only-the-other-tenant'" 20000
check "a machine, a source and a text are all needed, of this tenant" "$(found host+dataset+text 0 host=h2 dataset=src text=word)" 'and h2 src word'
check "an address, a source and a text are all needed, of this tenant" "$(found ip+dataset+text 0 ip=192.0.2.2 dataset=src text=word)" 'and h2 src word'
check "a source and a text" "$(found dataset+text 0 dataset=src text=word)" 'and h2 src word|and h3 src word'
check "a source is compared whole" "$(found dataset 0 dataset=sr)" ''
check "a text of the other tenant is not found" "$(found text 0 text=only-the-other-tenant)" ''
check "it costs the same rows as a text nobody has, each asked once: the server remembers the answer of a condition" "$(read_rows text 0 text=y-the-other-tenan)" "$(read_rows text 0 text=nobody-has-this-text)"
check "a source of the other tenant costs the same rows as one nobody has" "$(read_rows dataset+text 0 dataset=src-x text=abc)" "$(read_rows dataset+text 0 dataset=src-y text=abc)"

insert "$TENANT" h4 192.0.2.4 pages "concat(if(number % 3 = 0, 'keep ', 'drop '), toString(1000 + number))" 390
for offset in 0 50 100; do search dataset+text "$offset" dataset=pages text=keep | head -n 50 | jq -r .out_message; done >"$work/pages"
check "130 lines among 390, each once over three pages" "$(sort "$work/pages" | uniq -c | awk '{ rows += 1; lines += $1 } END { print rows, lines }') $(grep -c drop "$work/pages")" '130 130 0'

sql "DELETE FROM events WHERE tenant IN ('$TENANT', '$OTHER')"
echo "failures: $failures"
[[ "$failures" -eq 0 ]]
