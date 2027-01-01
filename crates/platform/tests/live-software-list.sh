#!/bin/bash
# Live checks of GET /agents/{agent}/software (R02G10) against the ClickHouse and the platform of a throwaway compose stack.
# Usage: live-software-list.sh <host name of the platform> <file with the Authorization header of an analyst>   (as root in the compose directory of the server VM; each run plants rows under names of its own)
# Five checks need the 8 days: over 10 000 000 events of the tenant in 8 days they answer "not_read" and fail here, as they must.
set -euo pipefail
NAME="${1:?usage: live-software-list.sh <host name> <header file>}"
HEADER=$(realpath "${2:?usage: live-software-list.sh <host name> <header file>}")
RUN=$(date +%s)
NOW=$((RUN * 1000))
MINUTE=60000
HOUR=3600000
failures=0
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(docker compose ps -q clickhouse)" | cut -d' ' -f1)
sql() { # as the user that stores the events
    curl --fail-with-body -sS --noproxy '*' --max-time 60 --cacert secrets/ca.crt --resolve "clickhouse:8443:$address" \
        -K <(printf 'user = "ingest:%s"\n' "$(cat secrets/clickhouse_ingest_password)") --data-binary "$1" 'https://clickhouse:8443/?database=ostyr'
}
get() { # agent: the reply in $WORK/reply, the status on the output
    curl -sS --noproxy '*' --max-time 30 --cacert secrets/ca.crt --resolve "$NAME:8443:127.0.0.1" -H "@$HEADER" -o "$WORK/reply" -w '%{http_code}' \
        "https://$NAME:8443/agents/$1/software"
}
ask() { # agent filter
    local status
    status=$(get "$1")
    if [[ "$status" == 200 ]]; then jq -c "$2" "$WORK/reply"; else echo "status $status"; fi
}
check() {
    if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got $(cut -c1-400 <<<"$2"), wanted $3"; failures=$((failures + 1)); fi
}
at() { printf "fromUnixTimestamp64Milli(toInt64(%s), 'UTC')" "$1"; }
summary() { # tenant agent time run count [outcome] [more columns] [more values]
    sql "INSERT INTO events (\`@timestamp\`, tenant, \`agent.id\`, \`event.dataset\`, \`ostyr.package.run_id\`, \`ostyr.package.count\`, \`ostyr.package.outcome\`${7:-})
        SELECT $(at "$3"), '$1', '$2', 'ostyr.packages.summary', $4, $5, '${6:-ok}'${8:-}"
}
package() { # tenant agent time run name-expression version [architecture] [rows]
    sql "INSERT INTO events (\`@timestamp\`, tenant, \`agent.id\`, \`event.dataset\`, \`ostyr.package.run_id\`, \`package.name\`, \`package.version\`, \`package.architecture\`)
        SELECT $(at "$3"), '$1', '$2', 'ostyr.packages', $4, $5, '$6', '${7:-amd64}' FROM numbers(${8:-1})"
}
updates() { # tenant agent time run count [origin]
    sql "INSERT INTO events (\`@timestamp\`, tenant, \`agent.id\`, \`event.dataset\`, \`ostyr.update.run_id\`, \`ostyr.update.count\`, \`ostyr.update.outcome\`, \`ostyr.update.origin\`, \`ostyr.update.lists_age_seconds\`)
        SELECT $(at "$3"), '$1', '$2', 'ostyr.updates.summary', $4, $5, 'ok', '${6:-}', 77"
}
first=$(get "z$RUN")
[[ "$first" == 200 ]] || { echo "the session of $HEADER is not accepted: status $first" >&2; exit 1; }
names='[.programs.items[]? | .name + "@" + .version]'

package default "a$RUN" $((NOW - HOUR)) 3 "'curl'" 1.0
summary default "a$RUN" $((NOW - HOUR)) 3 1
summary default "a$RUN" $((NOW - MINUTE)) 4 0 timed_out
check "a complete run, then a failed one" "$(ask "a$RUN" "[$names, .programs.newest_failed]")" '[["curl@1.0"],"timed_out"]'

package default "b$RUN" $((NOW - HOUR)) 3 "'curl'" 1.0
package default "b$RUN" $((NOW - HOUR)) 4 "'wget'" 2.0
summary default "b$RUN" $((NOW - HOUR)) 4 1
check "two runs of one moment: the lines of one only" "$(ask "b$RUN" "$names")" '["wget@2.0"]'

package default "c$RUN" $((NOW - 2 * HOUR)) 1 "'curl'" 1.0
summary default "c$RUN" $((NOW - 2 * HOUR)) 1 1
package default "c$RUN" $((NOW - HOUR)) 1 "'curl'" 2.0
summary default "c$RUN" $((NOW - HOUR)) 1 1
check "the same run id at two moments: the newer only" "$(ask "c$RUN" "$names")" '["curl@2.0"]'

updates default "d$RUN" $((NOW - HOUR)) 1 0
check "no list of programs, nothing to update" "$(ask "d$RUN" '[.programs, .updates.items, .updates.lists_age_seconds]')" '[null,[],77]'
check "a machine nobody has" "$(ask "z$RUN" 'del(.agent)')" '{"programs":null,"updates":null}'

package default "e$RUN" $((NOW - HOUR)) 1 "'libc6'" 1.0 amd64 2
package default "e$RUN" $((NOW - HOUR)) 1 "'libc6'" 1.0 i386
summary default "e$RUN" $((NOW - HOUR)) 1 2
summary default "e$RUN" $((NOW - HOUR)) 1 2
check "delivered twice is shown once, two architectures are two lines" \
    "$(ask "e$RUN" '[[.programs.items[].architecture], .programs.missing]')" '[["amd64","i386"],0]'
summary default "e$RUN" $((NOW - MINUTE)) 2 10
package default "e$RUN" $((NOW - MINUTE)) 2 "concat('p', toString(number))" 1.0 amd64 9
check "nine lines of ten" "$(ask "e$RUN" '[(.programs.items | length), .programs.missing]')" '[9,1]'

package b "f$RUN" $((NOW - HOUR)) 1 "'curl'" 1.0
summary b "f$RUN" $((NOW - HOUR)) 1 1
updates b "f$RUN" $((NOW - HOUR)) 1 0
check "a machine of another tenant is one that does not exist" "$(ask "f$RUN" 'del(.agent)')" '{"programs":null,"updates":null}'

package default "g$RUN" $((NOW - HOUR)) 1 "'curl'" 1.0
summary default "g$RUN" $((NOW - HOUR)) 1 1
summary default "g$RUN" $((NOW + 12 * MINUTE)) 2 1
summary default "g$RUN" 4070908800000 3 1
check "a run dated twelve minutes ahead or in 2099 hides nothing" "$(ask "g$RUN" "[$names, .programs.newest_failed]")" '[["curl@1.0"],null]'
package default "g$RUN" $((NOW + 9 * MINUTE)) 4 "'curl'" 9.0
summary default "g$RUN" $((NOW + 9 * MINUTE)) 4 1
check "one dated nine minutes ahead is taken" "$(ask "g$RUN" "$names")" '["curl@9.0"]'

package default "h$RUN" $((NOW - 72 * HOUR)) 1 "'curl'" 1.0
summary default "h$RUN" $((NOW - 72 * HOUR)) 1 1
summary default "h$RUN" $((NOW - HOUR)) 2 1 ok ', `ostyr.sent_at`' ", $(at $((NOW - 900 * HOUR)))"
check "a complete run of three days ago, a newer one whose date was refused" "$(ask "h$RUN" "[$names, .programs.newest_failed]")" '[["curl@1.0"],"moved"]'
summary default "i$RUN" $((NOW - 193 * HOUR)) 1 1
check "a run of more than eight days ago" "$(ask "i$RUN" .programs)" null

summary default "j$RUN" $((NOW - HOUR)) 1 1 ok ', `ostyr.package.skipped.malformed`, `ostyr.package.skipped.not_installed`, `ostyr.package.truncated`' ', 2, 40, 3'
check "lines not read and left out are told, removed packages are not" "$(ask "j$RUN" '.programs | [.skipped, .truncated, .missing]')" '[2,3,1]'

summary default "k$RUN" $((NOW - HOUR)) 1 5000
package default "k$RUN" $((NOW - HOUR)) 1 "concat('package', toString(number))" 1.0 amd64 5000
updates default "k$RUN" $((NOW - HOUR)) 1 0
check "5 000 programs" "$(ask "k$RUN" '[(.programs.items | length), .programs.missing]')" '[5000,0]'
package default "k$RUN" $((NOW - HOUR)) 1 "'one-more'" 1.0
check "5 001 programs, the updates still shown" "$(ask "k$RUN" '[.programs.refused, .programs.count, .updates.items]')" '["too_many",5001,[]]'
summary default "k$RUN" $((NOW - MINUTE)) 2 20000
package default "k$RUN" $((NOW - MINUTE)) 2 "concat('package', toString(number))" 1.0 amd64 20000
check "20 000 programs" "$(ask "k$RUN" '[.programs.refused, .programs.count]')" '["too_many",20000]'

summary default "l$RUN" $((NOW - HOUR)) 1 4
package default "l$RUN" $((NOW - HOUR)) 1 "arrayElement(['<script>', 'a\nb', repeat('x', 10000), 'curl'], number + 1)" 1.0 amd64 4
check "a tag is a text, a line feed and 10 000 bytes are refused alone" \
    "$(ask "l$RUN" '[[.programs.items[] | [.name, .refused_by_deploy]], .programs.refused]')" '[[["<script>",true],["curl",false]],2]'

sql "INSERT INTO events (\`@timestamp\`, tenant, \`agent.id\`, \`event.dataset\`, \`ostyr.software.run_id\`, \`ostyr.software.count\`, \`ostyr.software.outcome\`, \`ostyr.software.skipped.duplicate\`)
    SELECT $(at $((NOW - HOUR))), 'default', 'm$RUN', 'ostyr.software.summary', 9, 2, 'ok', 1"
sql "INSERT INTO events (\`@timestamp\`, tenant, \`agent.id\`, \`event.dataset\`, \`ostyr.software.run_id\`, \`package.name\`, \`package.version\`)
    SELECT $(at $((NOW - HOUR))), 'default', 'm$RUN', 'ostyr.software', 9, arrayElement(['Mozilla.Firefox', '{0A1B}'], number + 1), '1.0' FROM numbers(2)"
updates default "m$RUN" $((NOW - HOUR)) 9 1 winget
sql "INSERT INTO events (\`@timestamp\`, tenant, \`agent.id\`, \`event.dataset\`, \`ostyr.update.run_id\`, \`ostyr.update.candidate_version\`, \`ostyr.update.origin\`, \`package.name\`, \`package.version\`)
    SELECT $(at $((NOW - HOUR))), 'default', 'm$RUN', 'ostyr.updates', 9, '2.0', 'winget', 'Mozilla.Firefox', '1.0'"
check "a Windows machine" "$(ask "m$RUN" '[.programs.source, .programs.skipped, [.programs.items[].refused_by_deploy], .updates.items[0].candidate, .updates.items[0].security]')" \
    '["winget",1,[false,true],"2.0",null]'

check "an id outside the grammar" "$(get 'a%27b')$(get '%2e')$(get "$(printf 'x%.0s' $(seq 65))")" 400400400

printf '%s failure(s)\n' "$failures"
[[ "$failures" -eq 0 ]]
