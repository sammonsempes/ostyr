#!/bin/bash
# Live checks of the two readers of the heartbeats (R02G5) against the ClickHouse of a throwaway compose stack.
# Usage: live-agents.sh <the built example `agents_probe`>   (as root in the compose directory of the server VM; each run plants rows under names of its own)
set -euo pipefail
PROBE=$(realpath "${1:?usage: live-agents.sh <agents_probe>}")
WAIT_MS=15000
RUN=$(date +%s)
DAY_MS=86400000
PLATFORM=$(docker compose ps -q platform)
failures=0

address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(docker compose ps -q clickhouse)" | cut -d' ' -f1)
sql() { # as the user that stores the events
    curl --fail-with-body -sS --noproxy '*' --max-time 60 --cacert secrets/ca.crt --resolve "clickhouse:8443:$address" \
        -K <(printf 'user = "ingest:%s"\n' "$(cat secrets/clickhouse_ingest_password)") --data-binary "$1" 'https://clickhouse:8443/?database=ostyr'
}
probe() { # tenant now [agent]...
    docker run --rm --network "container:$PLATFORM" --volumes-from "$PLATFORM:ro" --user 65532:65532 -v "$PROBE:/probe:ro" --entrypoint /probe ostyr-platform:local \
        /etc/ostyr/events-fetch.yaml "$1" "$2" "$WAIT_MS" "${@:3}" </dev/null
}
check() {
    if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got $(cut -c1-300 <<<"$2"), wanted $3"; failures=$((failures + 1)); fi
}
beat() { # tenant agent time-ms ingested-ms version [dataset] [package]
    sql "INSERT INTO events (\`@timestamp\`, \`event.ingested\`, tenant, \`agent.id\`, \`event.dataset\`, \`package.name\`, \`package.version\`)
        SELECT fromUnixTimestamp64Milli(toInt64($3), 'UTC'), fromUnixTimestamp64Milli(toInt64($4), 'UTC'), '$1', '$2', '${6:-ostyr.agent.beat}', '${7:-ostyr-agent}', '$5'"
}
seen() { probe "$1" "$2" | grep "^$3 " | cut -d' ' -f3 || true; }
present() { probe default "$1" "$2" | sed -n 1p | cut -d' ' -f2; }

# Each group reads around a moment of its own, days ago, so the real heartbeats and the groups never meet.
NOW=$(((RUN * 1000) - 20 * DAY_MS))
beat default "a$RUN" $((NOW - 5000)) $((NOW - 4000)) 1.0.0
beat default "a$RUN" $((NOW - 9000)) $((NOW - 1000)) 9.0.0
beat default "a$RUN" $((NOW - 7000)) $((NOW - 1000)) 5.0.0
check "the newest line wins, whatever its version and receipt" "$(seen default $NOW "a$RUN")" 1.0.0
beat default "b$RUN" $((NOW - 5000)) $((NOW - 1000)) 1.0.0
beat default "b$RUN" $((NOW - 5000)) $((NOW - 2000)) 9.0.0
check "of one time, the last received wins" "$(seen default $NOW "b$RUN")" 1.0.0
beat default "c$RUN" $((NOW - 5000)) $((NOW - 1000)) 2.0.0
beat default "c$RUN" $((NOW - 5000)) $((NOW - 1000)) 1.0.0
beat default "d$RUN" $((NOW - 5000)) $((NOW - 1000)) 1.0.0
beat default "d$RUN" $((NOW - 5000)) $((NOW - 1000)) 2.0.0
check "of one time and one receipt, the same version in both orders" "$(seen default $NOW "c$RUN") $(seen default $NOW "d$RUN")" "2.0.0 2.0.0"
beat default "e$RUN" $((NOW - 5000)) $NOW 1.0.0 linux.exec
beat default "n$RUN" $((NOW - 5000)) $NOW 1.0.0 ostyr.agent.beat openssl
check "another dataset is no heartbeat, another package is not in the list" "$(seen default $NOW "e$RUN") $(present $NOW "e$RUN") $(seen default $NOW "n$RUN")" " NotHeard "
beat default "f$RUN" $((NOW - DAY_MS)) $NOW 1.0.0
beat default "g$RUN" $((NOW - DAY_MS - 1)) $NOW 1.0.0
beat default "h$RUN" $((NOW + 60000)) $NOW 1.0.0
beat default "i$RUN" $((NOW + 60001)) $NOW 1.0.0
check "24 hours back and 60 s ahead, to the millisecond" "$(for name in f g h i; do seen default $NOW "$name$RUN"; done | wc -l)" 2
beat default "j$RUN" $((NOW - 1000)) $NOW '<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<'
check "a version outside the grammar" "$(seen default $NOW "j$RUN")" invalid
beat default "k$RUN" $((NOW - 120000)) $NOW 1.0.0
beat default "l$RUN" $((NOW - 120001)) $NOW 1.0.0
check "there at 120 s, not a millisecond later, there 60 s ahead" \
    "$(present $NOW "k$RUN") $(present $NOW "l$RUN") $(present $NOW "h$RUN") $(present $NOW "i$RUN")" "There NotHeard There NotHeard"
check "an id nobody has is in the answer" "$(present $NOW "z$RUN")" NotHeard
beat b "m$RUN" $((NOW - 1000)) $NOW 1.0.0
check "a machine of another tenant" "$(seen default $NOW "m$RUN") $(present $NOW "m$RUN")" " NotHeard"

long=$(printf 'x%.0s' $(seq 60))
readarray -t many < <(seq -f "$long%04g" 256)
check "256 ids of 64 bytes in one read" "$(probe default $NOW "${many[@]}" | tail -n 1 | cut -d' ' -f2)" 256

# Two runs that follow each other fill two different days: the list of a full day has no room for a second run.
FULL=$(((RUN * 1000) - (25 + RUN / 60 % 30 * 2) * DAY_MS))
fleet() { sql "INSERT INTO events (\`@timestamp\`, tenant, \`agent.id\`, \`event.dataset\`, \`package.name\`, \`package.version\`)
    SELECT fromUnixTimestamp64Milli(toInt64($FULL - 1000), 'UTC'), 'default', concat('$RUN-', toString(number)), 'ostyr.agent.beat', 'ostyr-agent', '1.0.0' FROM numbers($1, $2)"; }
fleet 0 1000
check "1 000 machines are listed" "$(probe default $FULL | tail -n 1 | cut -d' ' -f2)" 1000
fleet 1000 1
check "1 001 are refused by name" "$(probe default $FULL | sed 's/.*: //')" 'ReadLimit(Rows)'

printf '%s failure(s)\n' "$failures"
[[ "$failures" -eq 0 ]]
