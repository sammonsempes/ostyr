#!/usr/bin/env bash
# Usage: cd compose && sudo bash -s -- <curl-image> <intel-clickhouse-proof.sh   (run by compose-lab.sh inside the VM, never on the host)
# The threat intelligence users of ClickHouse and its loopback TLS port: prints one "key value" line per proof; the caller compares the values. Passwords go to curl on its standard input, never in an argument.
set -uo pipefail

IMAGE="${1:?usage: intel-clickhouse-proof.sh <curl-image>}"
CA="$PWD/secrets/ca.crt"
readonly IMAGE CA
readonly CURL=(curl -sS --max-time 20 --cacert /ca.crt)
readonly DICTIONARY_PORT_HEX=24E0
docker pull --quiet "$IMAGE" >/dev/null

ch() {
    local user="$1" statement="$2" extra="${3:-}"
    printf 'user = "%s:%s"\n' "$user" "$(cat "secrets/clickhouse_${user}_password")" \
        | docker run --rm -i --network ostyr_default -v "$CA:/ca.crt:ro" "$IMAGE" "${CURL[@]}" --config - --data-binary "$statement" "https://clickhouse:8443/?database=ostyr$extra" 2>&1
}

outside() {
    docker run --rm --network ostyr_default -v "$CA:/ca.crt:ro" "$IMAGE" "${CURL[@]}" --data-binary 'SELECT 1' "$@" 2>&1
}

inside() {
    docker compose exec -T clickhouse wget --content-on-error -qO- --no-check-certificate --header 'X-ClickHouse-User: ostyr_dict' --post-data "$1" https://127.0.0.1:8443/ </dev/null 2>/dev/null
}

code_of() {
    sed -n 's/^Code: \([0-9]*\).*/\1/p' | head -n 1
}

printf 'dictionary_listeners %s\n' "$(docker compose exec -T clickhouse cat /proc/net/tcp /proc/net/tcp6 </dev/null | tr -s ' ' | cut -d' ' -f3,5 | sed -n "s/^\([0-9A-F]*:$DICTIONARY_PORT_HEX\) 0A\$/\1/p" | xargs)"
printf 'intelread_events %s\n' "$(ch intelread "SELECT count() FROM events WHERE tenant != 'default'")"
printf 'intelread_insert_code %s\n' "$(ch intelread "INSERT INTO events (tenant) VALUES ('default')" | code_of)"
printf 'intelread_lift_readonly_code %s\n' "$(ch intelread 'SELECT 1' '&readonly=0' | code_of)"
printf 'intelread_metrics_code %s\n' "$(ch intelread 'SELECT tenant FROM metric_samples' | code_of)"
printf 'intelload_login %s\n' "$(ch intelload 'SELECT currentUser()')"
printf 'intelload_events_select_code %s\n' "$(ch intelload 'SELECT tenant FROM events' | code_of)"
printf 'intelload_events_insert_code %s\n' "$(ch intelload "INSERT INTO events (tenant) VALUES ('default')" | code_of)"
printf 'intelload_events_drop_code %s\n' "$(ch intelload 'DROP TABLE events' | code_of)"
printf 'intelload_other_table_code %s\n' "$(ch intelload 'CREATE TABLE other (a String) ENGINE = MergeTree ORDER BY a' | code_of)"
printf 'dict_outside_code %s\n' "$(outside -u ostyr_dict: https://clickhouse:8443/ | code_of)"
printf 'dict_outside_header_code %s\n' "$(outside -H 'X-ClickHouse-User: ostyr_dict' https://clickhouse:8443/ | code_of)"
printf 'dict_outside_parameter_code %s\n' "$(outside 'https://clickhouse:8443/?user=ostyr_dict' | code_of)"
printf 'dict_forwarded_code %s\n' "$(outside -H 'X-Forwarded-For: 127.0.0.1' -H 'X-ClickHouse-User: ostyr_dict' https://clickhouse:8443/ | code_of)"
printf 'dict_forwarded_password_code %s\n' "$(outside -H 'X-Forwarded-For: 127.0.0.1' -u ostyr_dict:forged https://clickhouse:8443/ | code_of)"
printf 'dict_inside %s\n' "$(inside 'SELECT currentUser()')"
printf 'dict_inside_events_code %s\n' "$(inside 'SELECT tenant FROM ostyr.events' | code_of)"
printf 'dict_inside_lift_readonly_code %s\n' "$(inside 'SELECT 1 SETTINGS readonly = 0' | code_of)"
